//! 複数スレッドのプロセスから制御チャネルと seccomp の拒否を期限付きで永続化する中継（Linux・macOS。SEC-4・REPAIR-5・SUP-1・SEC-1）。
//!
//! [`FileAuditSink`] は主経路を fork した使い捨ての子で実行するため、
//! 複数スレッドのプロセスでは主経路を試行できず（`isolation_unavailable`）、`CAP_AUDIT_WRITE`
//! の無い非特権起動では代替経路（カーネル監査）も失敗して拒否が残らない。
//! 本中継は **スレッドを作る前の単一スレッドの時点で** 監査専用の子（helper）を fork して常駐させ、以後の `record` を socketpair
//! 越しに渡す。helper は単一スレッドのままなので、持たせた [`FileAuditSink`] の隔離（主経路 → 代替経路 → 失敗通知）が働く。
//!
//! - 構築（`ControlAuditRelay::spawn`）は呼び出しプロセスが単一スレッドのときだけ成功する（`FailedPrecondition`）。制御チャネルの listener
//!   を bind する前に呼ぶこと（helper は fd 3 以上を閉じるため listener を持たない）
//! - 段（`AuditRecord::stage`）は枠が運ばず、段つきの記録を通すと段は落ちる（REPAIR-3。試験 `sec4_err4_3209_stage_is_dropped_by_relay_frame`
//!   が固定）。拒否せず落とすのは記録そのものを失わないため（fail-closed）
//! - 運べる記録は閉じた集合: PluginPeer・ControlPeer・Seccomp・ExitSignal・Mount（理由なし、または閉じた表 `MOUNT_REASONS` の理由つき）・
//!   PastaVerify（`PASTA_VERIFY_REJECTIONS`）・PodNamespaceJoin（`PodNamespaceJoinOutcome::ALL`）・NetnsJoin（`NetnsJoinOutcome::ALL`）・
//!   ExecTarget（`ViolationReason::EXEC_TARGET_REASONS`）・PluginTrust（理由 `cdi_hook_untrusted` のみ）。
//!   理由つきの `Mount`・`PodNamespaceJoin`・`NetnsJoin`・`ExecTarget` は Linux だけが運び、macOS では壊れた枠として `InvalidArgument` で捨てる。
//!   他の層と表に無い理由も `InvalidArgument`。理由トークンは静的文字列の開いた語彙で、復号側が閉じた表へ戻せるものだけを運ぶ
//!   （それ以外の理由つきの記録は単一スレッドの launch が `FileAuditSink` へ直接出す）。時刻・PID・コンテナ ID・理由トークン
//!   （seccomp は種別トークンと syscall 番号・arch）を固定の枠で送り、helper が [`AuditRecord`] を組み直す（生のバイト列を記録として扱わない。REPAIR-2）
//! - `record` は helper の応答を [`RECORD_WAIT_LIMIT`] まで待ち、無ければ helper を SIGKILL して以後の `record` を `Unavailable`
//!   で拒否する（fail-closed）。拒否の判定自体は呼び出し側で確定しており、本中継の失敗は覆さない
//! - helper の pid は「未回収の自分の子」と確かめられなくなったら回収済みの印を立て、以後 `waitpid` も kill もしない（pid
//!   再利用で別の子を kill し得るため）。macOS（pidfd が無い）の kill は `waitpid(WNOHANG)` で未回収と確かめた直後の pid へ送る。
//!   構築は SIGCHLD が自動回収（`SIG_IGN`・`SA_NOCLDWAIT`）か独自ハンドラなら `Unavailable` で拒否する（`FileAuditSink` と同じ検査。
//!   helper が回収されるまでゾンビとして pid を保持することが前提）。構築の後に呼び出しプロセスが SIGCHLD を変えないこと
//!   （変えると helper の終了と同時に回収され、pid が自分の別の子へ再利用され得る）
//! - 親が終了すると socketpair が EOF になり helper も終了する。drop でも SIGKILL して回収を試みる
//! - 応答は成功・失敗・「主経路の fork が `EAGAIN` で失敗し代替経路も失敗」の 3 値（`ACK_OK`・`ACK_FAIL`・`ACK_FAIL_FORK_AGAIN` の doc）。
//!   停止シグナルを無視する helper は `spawn_ignoring_stop_signals` の doc。helper が死んだ後の再起動はしない（未実装。REPAIR-3）

use std::ffi::OsStr;
use std::io::{Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::sys;
use crate::traits::{ContainerId, ErrorCode, ErrorDetail, TraitError};

#[cfg(target_os = "macos")]
use super::file_sink::ChildHandle;
use super::file_sink::wait_child;
use super::{
    AUDIT_PATH_MAX_BYTES, AuditEvent, AuditPath, AuditPid, AuditRecord, AuditSignal, AuditSink,
    AuditSyscallArch, AuditSyscallNr, AuditTimestamp, ControlPeerRejection, FileAuditSink,
    PluginPeerRejection, RECORD_WAIT_LIMIT,
};

/// 枠の固定部: 理由 1・秒 8・ナノ秒 4・PID 4・コンテナ ID 長 1。
const FIXED_LEN: usize = 1 + 8 + 4 + 4 + 1;
/// helper の応答: 永続化できた。
const ACK_OK: u8 = 1;
/// helper の応答: 主経路・代替経路とも失敗した。
const ACK_FAIL: u8 = 0;
/// helper の応答: 主経路が fork の `EAGAIN`（`isolation_fork_again`）で失敗した（SEC-4・#4702）。記録では代替経路も
/// 失敗したとき、確かめ（[`ControlAuditRelay::probe`]）では主経路だけの失敗で返す。
/// 親は `Internal` に副原因 `ErrorDetail::IsolationForkAgain` を付けて返す（helper が通知 1 行を出せなかった場合も
/// 親の構造化ログに種別が残る）。
const ACK_FAIL_FORK_AGAIN: u8 = 2;
/// helper が fd 3 以上を閉じられなかったときの終了コード。
const CLOSE_FDS_FAILED_EXIT: i32 = 3;
/// helper が停止シグナル（SIGTERM・SIGINT）を無視にできなかったときの終了コード（親の `probe` が失敗として検出する）。
const IGNORE_SIGNALS_FAILED_EXIT: i32 = 4;
/// helper が起動時の `RLIMIT_NPROC` の soft を設定できなかったときの終了コード（結合試験専用の口だけが設定を求める。Linux）。
#[cfg(target_os = "linux")]
const NPROC_FAILED_EXIT: i32 = 5;
/// 回収待ちの上限（drop 時）。
const REAP_WAIT: Duration = Duration::from_secs(1);

/// seccomp の記録を示す先頭バイト（`REJECTIONS` の添字と重ならない値）。コンテナ ID の後に syscall 番号（u32）と arch（u32）が付く。
const TAG_SECCOMP: u8 = 0x80;
/// 記録先の確認要求を示す先頭バイト（本体は固定部だけ。何も書かず、helper の sink が保存先を開けるかだけを確かめる）。
const TAG_PROBE: u8 = 0x81;
/// 終了シグナル（`AuditEvent::ExitSignal`。#2236）の記録を示す先頭バイト。コンテナ ID の後に signal（u8）と target_pid（u32）が付く。
const TAG_EXIT_SIGNAL: u8 = 0x82;
/// exit_signal の枠だけが持つ追加部（signal 1・target_pid 4）。
const EXIT_SIGNAL_EXTRA_LEN: usize = 1 + 4;
/// seccomp の枠だけが持つ追加部（番号 4・arch 4）。
const SECCOMP_EXTRA_LEN: usize = 8;
/// mount（理由なし。#2481）の記録を示す先頭バイト。コンテナ ID の後に追加部（path_present 1・path_len 2・original_len 8）、
/// さらに可変長のパス本体 `path_len` バイトが付く。
const TAG_MOUNT: u8 = 0x83;
/// mount の枠の固定の追加部の長さ（path_present 1・path_len 2・original_len 8）。パス本体はこの後ろに続く。
const MOUNT_EXTRA_LEN: usize = 1 + 2 + 8;

/// plugin 境界の拒否（`AuditEvent::PluginPeer`。#2484）の記録を示す先頭バイト。コンテナ ID（接続元の拒否では空）の後に
/// 理由の添字（`PLUGIN_PEER_REJECTIONS` の位置 1）と mount と同じ追加部（`MountHeader`）、可変長のパス本体が付く。
const TAG_PLUGIN_PEER: u8 = 0x84;
/// plugin_peer の枠の固定の追加部の長さ（理由の添字 1 ＋ `MOUNT_EXTRA_LEN`）。
const PLUGIN_PEER_EXTRA_LEN: usize = 1 + MOUNT_EXTRA_LEN;

/// 理由つきの mount（`AuditEvent::Mount { reason: Some(_) }`。#2623）の記録を示す先頭バイト。コンテナ ID の後に
/// 理由の添字（`MOUNT_REASONS` の位置 1）と mount と同じ追加部（`MountHeader`）、可変長のパス本体が付く。
const TAG_MOUNT_REASON: u8 = 0x85;
/// 理由つき mount の枠の固定の追加部の長さ（理由の添字 1 ＋ `MOUNT_EXTRA_LEN`）。
const MOUNT_REASON_EXTRA_LEN: usize = 1 + MOUNT_EXTRA_LEN;

/// 理由つき mount で運べる理由（枠の添字）の閉じた表（Linux。理由の型が Linux 限定の exec にある）。
/// - 先頭 2 つ: start の作業スレッド（複数スレッド）が出す rootfs の固定（`RootfsDir::pin`）の検証後の差し替え（SEC-4・SEC-1・#2623）
/// - 続く 7 つ: overlay の組み立ての拒否（`ViolationReason::ROOTFS_OVERLAY_REASONS` の先頭 7 つ。OCI-2・SEC-4・#5395）
/// - 続く 2 つ: start が固定した overlay の層の配置の拒否（`oci_runtime::rootfs_overlay_pin`。OCI-2・SEC-1・#5395）
/// - 続く 1 つ: overlay と bind mount の併用の拒否（現在は出さない。添字を保つため残す。OCI-2・SEC-1・#5395）
/// - 続く 2 つ: overlay の upper の排他の拒否（`ROOTFS_OVERLAY_REASONS` の残り。OCI-2・SEC-1・#5468）
///
/// 理由トークンは静的文字列の開いた語彙のため、復号側はこの表から静的トークンを引き直す。
/// 添字が枠に載るので、並びを変えず末尾に足す。増やすときは表と試験を同時に更新する。
#[cfg(target_os = "linux")]
const MOUNT_REASONS: [crate::exec::ViolationReason; 14] = [
    crate::exec::ViolationReason::PathSymlinkOrNotDirectory,
    crate::exec::ViolationReason::PathMissing,
    crate::exec::ViolationReason::RootfsOverlayLayerChanged,
    crate::exec::ViolationReason::RootfsOverlayUpperOnOverlayfs,
    crate::exec::ViolationReason::RootfsOverlayUpperNoUserXattr,
    crate::exec::ViolationReason::RootfsOverlayWorkNotEmpty,
    crate::exec::ViolationReason::RootfsOverlayLayerFlagsUntrusted,
    crate::exec::ViolationReason::RootfsOverlayReadOnly,
    crate::exec::ViolationReason::RootfsOverlayTopMismatch,
    crate::exec::ViolationReason::RootfsOverlayLayersOverlap,
    crate::exec::ViolationReason::RootfsOverlayLayerOutsideBundle,
    crate::exec::ViolationReason::RootfsOverlayWithBindMounts,
    crate::exec::ViolationReason::RootfsOverlayUpperInUse,
    crate::exec::ViolationReason::RootfsOverlayUpperUseUndetectable,
];

/// plugin_peer で運べる拒否理由（枠の添字。並びを変えず末尾に足す）。`Unknown` も運ぶ（落とさず記録する）。
const PLUGIN_PEER_REJECTIONS: [PluginPeerRejection; 6] = [
    PluginPeerRejection::PeerUidMismatch,
    PluginPeerRejection::PeerUidUnavailable,
    PluginPeerRejection::PeerPidMismatch,
    PluginPeerRejection::PeerPidUnavailable,
    PluginPeerRejection::Unknown,
    PluginPeerRejection::ResponseViolation,
];

/// pasta の検証拒否（`AuditEvent::PastaVerify`。SEC-4・NET-9・PLUG-11・#3330）の記録を示す先頭バイト。コンテナ ID の後に
/// 理由の添字（`PASTA_VERIFY_REJECTIONS` の位置 1）が付く。supervisor の start が、構築済みの relay 経由で期限つきに配送する。
const TAG_PASTA_VERIFY: u8 = 0x86;
/// pasta_verify の枠だけが持つ追加部の長さ（理由の添字 1）。
const PASTA_VERIFY_EXTRA_LEN: usize = 1;

/// pasta_verify で運べる拒否理由（枠の添字）。
const PASTA_VERIFY_REJECTIONS: [super::PastaVerifyRejection; 2] = [
    super::PastaVerifyRejection::RecordChanged,
    super::PastaVerifyRejection::PermissionDenied,
];

/// pod の namespace join の結果（`AuditEvent::PodNamespaceJoin`。SEC-4・SEC-5・CORE-3・NET-3・#2872）の記録を示す先頭バイト。
/// コンテナ ID の後に結果の添字（`PodNamespaceJoinOutcome::ALL` の位置 1）が付く。start の作業スレッドが出す。
const TAG_POD_NAMESPACE_JOIN: u8 = 0x87;
/// pod_namespace_join の枠だけが持つ追加部の長さ（結果の添字 1）。
const POD_NAMESPACE_JOIN_EXTRA_LEN: usize = 1;

/// init user namespace 所有の netns への参加指定の結果（`AuditEvent::NetnsJoin`。SEC-4・NET-1・SEC-1・CORE-3・#3069）の
/// 記録を示す先頭バイト。コンテナ ID の後に結果の添字（`NetnsJoinOutcome::ALL` の位置 1）が付く。start の作業スレッドが出す。
const TAG_NETNS_JOIN: u8 = 0x88;
/// netns_join の枠だけが持つ追加部の長さ（結果の添字 1）。
const NETNS_JOIN_EXTRA_LEN: usize = 1;

/// exec の対象の拒否（`AuditEvent::ExecTarget`。SEC-4・SUP-6・CRI-2・SEC-1・#4819）の記録を示す先頭バイト。コンテナ ID の後に
/// 理由の添字（`ViolationReason::EXEC_TARGET_REASONS` の位置 1）が付く。start の作業スレッドが出す pid の TARGET の解決の拒否。
const TAG_EXEC_TARGET: u8 = 0x89;
/// exec_target の枠だけが持つ追加部の長さ（理由の添字 1）。
const EXEC_TARGET_EXTRA_LEN: usize = 1;

/// CDI の hook の実行ファイルの信頼の拒否（`AuditEvent::cdi_hook_untrusted`。SEC-4・GPU-2・#5573）の記録を示す先頭バイト。
/// 理由は `cdi_hook_untrusted` だけなので添字を持たず、コンテナ ID の後に mount と同じ追加部とパス本体が付く。
/// supervisor の start（複数スレッド）が出す。
const TAG_PLUGIN_TRUST: u8 = 0x8A;
/// plugin_trust で運べる唯一の理由トークン。
const PLUGIN_TRUST_REASON: &str = "cdi_hook_untrusted";

/// 先頭バイトから、コンテナ ID の後ろに続く追加部の長さを返す（`serve` の読み取り量を 1 か所で決める）。
const fn extra_len(tag: u8) -> usize {
    match tag {
        TAG_SECCOMP => SECCOMP_EXTRA_LEN,
        TAG_EXIT_SIGNAL => EXIT_SIGNAL_EXTRA_LEN,
        TAG_MOUNT | TAG_PLUGIN_TRUST => MOUNT_EXTRA_LEN,
        TAG_PLUGIN_PEER => PLUGIN_PEER_EXTRA_LEN,
        TAG_MOUNT_REASON => MOUNT_REASON_EXTRA_LEN,
        TAG_PASTA_VERIFY => PASTA_VERIFY_EXTRA_LEN,
        TAG_POD_NAMESPACE_JOIN => POD_NAMESPACE_JOIN_EXTRA_LEN,
        TAG_NETNS_JOIN => NETNS_JOIN_EXTRA_LEN,
        TAG_EXEC_TARGET => EXEC_TARGET_EXTRA_LEN,
        _ => 0,
    }
}

/// 運べる拒否理由（枠の先頭バイトが添字）。
const REJECTIONS: [ControlPeerRejection; 2] = [
    ControlPeerRejection::PeerUidMismatch,
    ControlPeerRejection::PeerCredentialsUnavailable,
];

fn err(code: ErrorCode, message: &'static str) -> TraitError {
    TraitError::new(code, message)
}

/// 記録を枠へ符号化する。運べる層（モジュール doc の「契約」の列挙）以外の層、運べない理由、長すぎるコンテナ ID は
/// `InvalidArgument` で拒否する。
fn encode(record: &AuditRecord) -> Result<Vec<u8>, TraitError> {
    let (tag, extra, exit_signal) = match record.event() {
        AuditEvent::Mount { path, reason: None } => {
            return encode_mount(record, TAG_MOUNT, path.as_ref());
        }
        AuditEvent::PluginTrust { path, reason } if reason.as_str() == PLUGIN_TRUST_REASON => {
            return encode_mount(record, TAG_PLUGIN_TRUST, Some(path));
        }
        #[cfg(target_os = "linux")]
        AuditEvent::Mount {
            path,
            reason: Some(reason),
        } => {
            return encode_mount_reason(record, path.as_ref(), reason.as_str());
        }
        AuditEvent::PluginPeer { path, reason } => {
            return encode_plugin_peer(record, path, reason.as_str());
        }
        AuditEvent::ControlPeer { reason } => {
            let Some(tag) = REJECTIONS
                .iter()
                .position(|r| r.as_str() == reason.as_str())
                .and_then(|i| u8::try_from(i).ok())
            else {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "the audit relay does not know this rejection reason",
                ));
            };
            (tag, None, None)
        }
        AuditEvent::PastaVerify { reason } => {
            let Some(index) = PASTA_VERIFY_REJECTIONS
                .iter()
                .position(|r| r.as_str() == reason.as_str())
                .and_then(|i| u8::try_from(i).ok())
            else {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "the audit relay does not know this pasta rejection reason",
                ));
            };
            let mut frame = Vec::with_capacity(FIXED_LEN + 1 + PASTA_VERIFY_EXTRA_LEN);
            push_head(&mut frame, TAG_PASTA_VERIFY, record)?;
            frame.push(index);
            return Ok(frame);
        }
        #[cfg(target_os = "linux")]
        AuditEvent::PodNamespaceJoin { reason } => {
            let Some(index) = super::PodNamespaceJoinOutcome::ALL
                .iter()
                .position(|r| r.as_str() == reason.as_str())
                .and_then(|i| u8::try_from(i).ok())
            else {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "the audit relay does not know this pod namespace join outcome",
                ));
            };
            let mut frame = Vec::with_capacity(FIXED_LEN + 1 + POD_NAMESPACE_JOIN_EXTRA_LEN);
            push_head(&mut frame, TAG_POD_NAMESPACE_JOIN, record)?;
            frame.push(index);
            return Ok(frame);
        }
        #[cfg(target_os = "linux")]
        AuditEvent::NetnsJoin { reason } => {
            let Some(index) = super::NetnsJoinOutcome::ALL
                .iter()
                .position(|r| r.as_str() == reason.as_str())
                .and_then(|i| u8::try_from(i).ok())
            else {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "the audit relay does not know this netns join outcome",
                ));
            };
            let mut frame = Vec::with_capacity(FIXED_LEN + 1 + NETNS_JOIN_EXTRA_LEN);
            push_head(&mut frame, TAG_NETNS_JOIN, record)?;
            frame.push(index);
            return Ok(frame);
        }
        #[cfg(target_os = "linux")]
        AuditEvent::ExecTarget { reason } => {
            let Some(index) = crate::exec::ViolationReason::EXEC_TARGET_REASONS
                .iter()
                .position(|r| r.as_str() == reason.as_str())
                .and_then(|i| u8::try_from(i).ok())
            else {
                return Err(err(
                    ErrorCode::InvalidArgument,
                    "the audit relay does not know this exec target reason",
                ));
            };
            let mut frame = Vec::with_capacity(FIXED_LEN + 1 + EXEC_TARGET_EXTRA_LEN);
            push_head(&mut frame, TAG_EXEC_TARGET, record)?;
            frame.push(index);
            return Ok(frame);
        }
        AuditEvent::Seccomp { syscall, arch } => {
            (TAG_SECCOMP, Some((syscall.get(), arch.get())), None)
        }
        AuditEvent::ExitSignal { signal, target_pid } => (
            TAG_EXIT_SIGNAL,
            None,
            Some((signal.get(), target_pid.get())),
        ),
        _ => {
            return Err(err(
                ErrorCode::InvalidArgument,
                "the audit relay only carries control channel, plugin peer, pasta verify, seccomp, exit signal, mount, pod namespace join, netns join, exec target and cdi hook trust records",
            ));
        }
    };
    let id = record.container_id().map_or("", ContainerId::as_str);
    let Ok(id_len) = u8::try_from(id.len()) else {
        return Err(err(
            ErrorCode::InvalidArgument,
            "the container id is too long for the audit relay",
        ));
    };
    let at = record.timestamp().as_unix_duration();
    let mut frame = Vec::with_capacity(FIXED_LEN + id.len());
    frame.push(tag);
    frame.extend_from_slice(&at.as_secs().to_be_bytes());
    frame.extend_from_slice(&at.subsec_nanos().to_be_bytes());
    frame.extend_from_slice(&record.pid().get().to_be_bytes());
    frame.push(id_len);
    frame.extend_from_slice(id.as_bytes());
    if let Some((nr, arch)) = extra {
        frame.extend_from_slice(&nr.to_be_bytes());
        frame.extend_from_slice(&arch.to_be_bytes());
    }
    if let Some((signal, target_pid)) = exit_signal {
        frame.push(signal);
        frame.extend_from_slice(&target_pid.to_be_bytes());
    }
    Ok(frame)
}

/// 共通の固定部（先頭バイト・時刻・PID・コンテナ ID）を `frame` へ積む。ID が長すぎれば拒否する。
fn push_head(frame: &mut Vec<u8>, tag: u8, record: &AuditRecord) -> Result<(), TraitError> {
    let id = record.container_id().map_or("", ContainerId::as_str);
    let Ok(id_len) = u8::try_from(id.len()) else {
        return Err(err(
            ErrorCode::InvalidArgument,
            "the container id is too long for the audit relay",
        ));
    };
    let at = record.timestamp().as_unix_duration();
    frame.push(tag);
    frame.extend_from_slice(&at.as_secs().to_be_bytes());
    frame.extend_from_slice(&at.subsec_nanos().to_be_bytes());
    frame.extend_from_slice(&record.pid().get().to_be_bytes());
    frame.push(id_len);
    frame.extend_from_slice(id.as_bytes());
    Ok(())
}

/// mount（理由なし。#2481）の枠の固定長の追加部（present 1・path_len 2・original_len 8）。
/// 符号化・復号・`serve` の本体読み取り量の決定をこの型へ集約し、生のバイト列を手で組まない（REPAIR-2）。
/// 値は [`MountHeader::parse`] / [`MountHeader::for_path`] を通ったものだけが持つ（保持長 ≤ 上限、
/// 存在フラグと長さ・元の長さの整合を満たす）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MountHeader {
    present: bool,
    path_len: u16,
    original_len: u64,
}

impl MountHeader {
    /// パス（無ければ `None`）から追加部とパス本体のバイト列を作る。保持長は [`AUDIT_PATH_MAX_BYTES`] 以下
    /// （`AuditPath` の不変条件）なので `u16` に収まる。
    fn for_path(path: Option<&AuditPath>) -> Result<(Self, &[u8]), TraitError> {
        let (bytes, original_len) = match path {
            Some(p) => (p.as_path().as_os_str().as_bytes(), p.original_len()),
            None => (&[][..], 0),
        };
        let too_long = || err(ErrorCode::InvalidArgument, "the audit path is too long");
        if bytes.len() > AUDIT_PATH_MAX_BYTES {
            return Err(too_long());
        }
        let header = Self {
            present: path.is_some(),
            path_len: u16::try_from(bytes.len()).map_err(|_| too_long())?,
            original_len: u64::try_from(original_len).map_err(|_| too_long())?,
        };
        Ok((header, bytes))
    }

    /// 追加部を固定長のバイト列へ符号化する。
    fn to_bytes(self) -> [u8; MOUNT_EXTRA_LEN] {
        let mut out = [0u8; MOUNT_EXTRA_LEN];
        out[0] = u8::from(self.present);
        out[1..3].copy_from_slice(&self.path_len.to_be_bytes());
        out[3..].copy_from_slice(&self.original_len.to_be_bytes());
        out
    }

    /// 追加部を復号する。長さが `MOUNT_EXTRA_LEN` でない・存在フラグ不正・上限超過・
    /// 切り詰めの有無と `original_len` の矛盾は `None`。
    fn parse(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; MOUNT_EXTRA_LEN] = bytes.try_into().ok()?;
        let present = match bytes[0] {
            0 => false,
            1 => true,
            _ => return None,
        };
        let path_len = u16::from_be_bytes([bytes[1], bytes[2]]);
        let original_len = u64::from_be_bytes(bytes[3..].try_into().ok()?);
        let kept = usize::from(path_len);
        if kept > AUDIT_PATH_MAX_BYTES {
            return None;
        }
        let original = usize::try_from(original_len).ok()?;
        let consistent = if present {
            original >= kept && (original > AUDIT_PATH_MAX_BYTES || original == kept)
        } else {
            kept == 0 && original == 0
        };
        consistent.then_some(Self {
            present,
            path_len,
            original_len,
        })
    }

    /// 追加部の後ろに続くパス本体の長さ（`serve` の読み取り量。検証済みで上限以下）。
    fn body_len(self) -> usize {
        usize::from(self.path_len)
    }

    /// パス本体から `AuditPath` を組み直す。本体の長さが `body_len` と一致しなければ `None`。
    fn into_path(self, body: &[u8]) -> Option<Option<AuditPath>> {
        if body.len() != self.body_len() {
            return None;
        }
        if !self.present {
            return Some(None);
        }
        Some(Some(AuditPath {
            path: PathBuf::from(OsStr::from_bytes(body)),
            original_len: usize::try_from(self.original_len).ok()?,
        }))
    }
}

/// 理由なしの `Mount`（#2481）と plugin_trust を `tag` の枠へ符号化する。パスは生バイトのまま運ぶ。
fn encode_mount(
    record: &AuditRecord,
    tag: u8,
    path: Option<&AuditPath>,
) -> Result<Vec<u8>, TraitError> {
    let (header, bytes) = MountHeader::for_path(path)?;
    let mut frame = Vec::with_capacity(FIXED_LEN + MOUNT_EXTRA_LEN + bytes.len());
    push_head(&mut frame, tag, record)?;
    frame.extend_from_slice(&header.to_bytes());
    frame.extend_from_slice(bytes);
    Ok(frame)
}

/// 理由つきの `Mount`（#2623。Linux）を枠へ符号化する。理由は閉じた表 `MOUNT_REASONS` の添字で運び、表に無いトークンは拒否する。
#[cfg(target_os = "linux")]
fn encode_mount_reason(
    record: &AuditRecord,
    path: Option<&AuditPath>,
    reason: &str,
) -> Result<Vec<u8>, TraitError> {
    let Some(index) = MOUNT_REASONS
        .iter()
        .position(|r| r.as_str() == reason)
        .and_then(|i| u8::try_from(i).ok())
    else {
        return Err(err(
            ErrorCode::InvalidArgument,
            "the audit relay does not carry mount records with this reason",
        ));
    };
    let (header, bytes) = MountHeader::for_path(path)?;
    let mut frame = Vec::with_capacity(FIXED_LEN + MOUNT_REASON_EXTRA_LEN + bytes.len());
    push_head(&mut frame, TAG_MOUNT_REASON, record)?;
    frame.push(index);
    frame.extend_from_slice(&header.to_bytes());
    frame.extend_from_slice(bytes);
    Ok(frame)
}

/// `PluginPeer`（#2484）を枠へ符号化する。理由は閉じた表の添字で運び、表に無いトークンは拒否する。
fn encode_plugin_peer(
    record: &AuditRecord,
    path: &AuditPath,
    reason: &str,
) -> Result<Vec<u8>, TraitError> {
    let Some(index) = PLUGIN_PEER_REJECTIONS
        .iter()
        .position(|r| r.as_str() == reason)
        .and_then(|i| u8::try_from(i).ok())
    else {
        return Err(err(
            ErrorCode::InvalidArgument,
            "the audit relay does not know this rejection reason",
        ));
    };
    let (header, bytes) = MountHeader::for_path(Some(path))?;
    let mut frame = Vec::with_capacity(FIXED_LEN + PLUGIN_PEER_EXTRA_LEN + bytes.len());
    push_head(&mut frame, TAG_PLUGIN_PEER, record)?;
    frame.push(index);
    frame.extend_from_slice(&header.to_bytes());
    frame.extend_from_slice(bytes);
    Ok(frame)
}

/// `rest`（ID の後ろ）から plugin_peer の記録の ID と事象を組み直す。壊れた枠・パスなしは `None`。
fn decode_plugin_peer(rest: &[u8], id_len: usize) -> Option<(&[u8], AuditEvent)> {
    let (id, after) = rest.split_at_checked(id_len)?;
    let rejection = PLUGIN_PEER_REJECTIONS.get(usize::from(*after.first()?))?;
    let header = MountHeader::parse(after.get(1..PLUGIN_PEER_EXTRA_LEN)?)?;
    let path = header.into_path(after.get(PLUGIN_PEER_EXTRA_LEN..)?)??;
    Some((
        id,
        AuditEvent::PluginPeer {
            path,
            reason: super::AuditReason::new(rejection.as_str()),
        },
    ))
}

/// `rest`（ID の後ろ）から理由つき mount の記録の ID と事象を組み直す。理由は表の静的トークンから作り、
/// 枠のバイト列から文字列を作らない。壊れた枠・範囲外の添字は `None`。
#[cfg(target_os = "linux")]
fn decode_mount_reason(rest: &[u8], id_len: usize) -> Option<(&[u8], AuditEvent)> {
    let (id, after) = rest.split_at_checked(id_len)?;
    let reason = MOUNT_REASONS.get(usize::from(*after.first()?))?;
    let header = MountHeader::parse(after.get(1..MOUNT_REASON_EXTRA_LEN)?)?;
    let path = header.into_path(after.get(MOUNT_REASON_EXTRA_LEN..)?)?;
    Some((
        id,
        AuditEvent::Mount {
            path,
            reason: Some(super::AuditReason::new(reason.as_str())),
        },
    ))
}

/// `rest`（ID の後ろ）から mount の記録の ID と事象を組み直す。壊れた枠は `None`。
fn decode_mount(rest: &[u8], id_len: usize) -> Option<(&[u8], AuditEvent)> {
    let (id, after) = rest.split_at_checked(id_len)?;
    let header = MountHeader::parse(after.get(..MOUNT_EXTRA_LEN)?)?;
    let path = header.into_path(after.get(MOUNT_EXTRA_LEN..)?)?;
    Some((id, AuditEvent::Mount { path, reason: None }))
}

/// Linux でしか起きない記録の種類（理由つき mount・pod の namespace join・netns join・exec の対象）の先頭バイトか。
const fn is_linux_only_tag(tag: u8) -> bool {
    matches!(
        tag,
        TAG_MOUNT_REASON | TAG_POD_NAMESPACE_JOIN | TAG_NETNS_JOIN | TAG_EXEC_TARGET
    )
}

/// `rest`（ID の後ろ）から、追加部が添字 1 バイトの枠の ID と添字を取り出す（長さは `extra` と厳密に一致させる）。
#[cfg(target_os = "linux")]
fn split_index_extra(rest: &[u8], id_len: usize, extra: usize) -> Option<(&[u8], usize)> {
    if rest.len() != id_len.checked_add(extra)? {
        return None;
    }
    let (id, extra) = rest.split_at(id_len);
    Some((id, usize::from(*extra.first()?)))
}

/// Linux でしか起きない記録の種類を組み直す。表は閉じた静的な表で、範囲外の添字・壊れた枠は `None`。
#[cfg(target_os = "linux")]
fn decode_linux_only(tag: u8, rest: &[u8], id_len: usize) -> Option<(&[u8], AuditEvent)> {
    match tag {
        TAG_MOUNT_REASON => decode_mount_reason(rest, id_len),
        TAG_POD_NAMESPACE_JOIN => {
            let (id, i) = split_index_extra(rest, id_len, POD_NAMESPACE_JOIN_EXTRA_LEN)?;
            Some((
                id,
                super::PodNamespaceJoinOutcome::ALL.get(i)?.audit_event(),
            ))
        }
        TAG_NETNS_JOIN => {
            let (id, i) = split_index_extra(rest, id_len, NETNS_JOIN_EXTRA_LEN)?;
            Some((id, super::NetnsJoinOutcome::ALL.get(i)?.audit_event()))
        }
        TAG_EXEC_TARGET => {
            let (id, i) = split_index_extra(rest, id_len, EXEC_TARGET_EXTRA_LEN)?;
            let reason = crate::exec::ViolationReason::EXEC_TARGET_REASONS.get(i)?;
            Some((id, reason.exec_target_audit_event()?))
        }
        _ => None,
    }
}

/// macOS ではこれらの記録が起きない（符号化側も拒否する）。枠が届いても壊れた枠として捨てる（記録を捏造しない）。
#[cfg(not(target_os = "linux"))]
fn decode_linux_only(_tag: u8, _rest: &[u8], _id_len: usize) -> Option<(&[u8], AuditEvent)> {
    None
}

/// 枠から記録を組み直す。壊れた枠は `None`（記録を捏造しない）。
fn decode(frame: &[u8]) -> Option<AuditRecord> {
    let tag = *frame.first()?;
    let secs = u64::from_be_bytes(frame.get(1..9)?.try_into().ok()?);
    let nanos = u32::from_be_bytes(frame.get(9..13)?.try_into().ok()?);
    let pid = u32::from_be_bytes(frame.get(13..17)?.try_into().ok()?);
    let id_len = usize::from(*frame.get(17)?);
    let rest = frame.get(FIXED_LEN..)?;
    if nanos >= 1_000_000_000 {
        return None;
    }
    let (id, event) = if tag == TAG_MOUNT {
        decode_mount(rest, id_len)?
    } else if tag == TAG_PLUGIN_TRUST {
        let (id, event) = decode_mount(rest, id_len)?;
        let AuditEvent::Mount {
            path: Some(path), ..
        } = event
        else {
            return None;
        };
        (
            id,
            AuditEvent::PluginTrust {
                path,
                reason: super::AuditReason::new(PLUGIN_TRUST_REASON),
            },
        )
    } else if tag == TAG_PLUGIN_PEER {
        decode_plugin_peer(rest, id_len)?
    } else if tag == TAG_PASTA_VERIFY {
        if rest.len() != id_len.checked_add(PASTA_VERIFY_EXTRA_LEN)? {
            return None;
        }
        let (id, extra) = rest.split_at(id_len);
        let rejection = PASTA_VERIFY_REJECTIONS.get(usize::from(*extra.first()?))?;
        (id, rejection.audit_event())
    } else if is_linux_only_tag(tag) {
        decode_linux_only(tag, rest, id_len)?
    } else if tag == TAG_SECCOMP {
        // 長さは厳密に一致させる（余りも不足も壊れた枠）。
        if rest.len() != id_len.checked_add(SECCOMP_EXTRA_LEN)? {
            return None;
        }
        let (id, extra) = rest.split_at(id_len);
        let nr = u32::from_be_bytes(extra.get(0..4)?.try_into().ok()?);
        let arch = u32::from_be_bytes(extra.get(4..8)?.try_into().ok()?);
        (
            id,
            AuditEvent::Seccomp {
                syscall: AuditSyscallNr::from_seccomp_data_nr(nr.cast_signed()),
                arch: AuditSyscallArch::from_raw(arch),
            },
        )
    } else if tag == TAG_EXIT_SIGNAL {
        if rest.len() != id_len.checked_add(EXIT_SIGNAL_EXTRA_LEN)? {
            return None;
        }
        let (id, extra) = rest.split_at(id_len);
        let signal = AuditSignal::new(i32::from(*extra.first()?)).ok()?;
        let target = u32::from_be_bytes(extra.get(1..5)?.try_into().ok()?);
        let target_pid = AuditPid::new(i32::try_from(target).ok()?).ok()?;
        (id, AuditEvent::ExitSignal { signal, target_pid })
    } else {
        if rest.len() != id_len {
            return None;
        }
        (rest, REJECTIONS.get(usize::from(tag))?.audit_event())
    };
    let at = AuditTimestamp::from_unix_duration(Duration::new(secs, nanos));
    let pid = AuditPid::new(i32::try_from(pid).ok()?).ok()?;
    let mut record = AuditRecord::new(at, pid, event);
    if !id.is_empty() {
        record = record.with_container_id(ContainerId::new(std::str::from_utf8(id).ok()?).ok()?);
    }
    Some(record)
}

/// helper の本体。枠を読んで `sink` に記録し、結果を 1 バイトで返す。EOF（親の終了）で終わる。
fn serve(mut stream: UnixStream, sink: &FileAuditSink) -> i32 {
    loop {
        let mut head = [0u8; FIXED_LEN];
        if stream.read_exact(&mut head).is_err() {
            return 0;
        }
        let id_len = usize::from(head.last().copied().unwrap_or(0));
        let extra = head.first().copied().map_or(0, extra_len);
        let mut frame = head.to_vec();
        frame.resize(FIXED_LEN + id_len + extra, 0);
        if let Some(body) = frame.get_mut(FIXED_LEN..)
            && stream.read_exact(body).is_err()
        {
            return 1;
        }
        let header_offset = match head.first() {
            Some(&TAG_MOUNT | &TAG_PLUGIN_TRUST) => Some(0),
            // plugin_peer は追加部の先頭に理由の添字 1 バイトがあり、MountHeader はその後ろ。
            Some(&TAG_PLUGIN_PEER | &TAG_MOUNT_REASON) => Some(1),
            _ => None,
        };
        if let Some(offset) = header_offset {
            // 可変長のパス本体。長さは型で検証してから確保する（壊れた枠はストリームを読み進められないので
            // helper を終え、親は応答待ちの期限で Unavailable になる。fail-closed。DoS 対策）。
            let Some(header) = frame
                .get(FIXED_LEN + id_len + offset..)
                .and_then(MountHeader::parse)
            else {
                return 1;
            };
            let start = frame.len();
            frame.resize(start + header.body_len(), 0);
            if let Some(body) = frame.get_mut(start..)
                && stream.read_exact(body).is_err()
            {
                return 1;
            }
        }
        let ack = if head.first() == Some(&TAG_PROBE) {
            if id_len == 0 {
                ack_for_probe(&sink.probe_primary())
            } else {
                ACK_FAIL
            }
        } else {
            decode(&frame).map_or(ACK_FAIL, |r| ack_for(&sink.record_detailed(&r)))
        };
        if stream.write_all(&[ack]).is_err() {
            return 1;
        }
    }
}

/// fd 0〜2 が閉じていても helper の `close_range(3, ..)` と衝突しないよう、fd を 3 以上へ移す。
fn dup_high(stream: UnixStream) -> Option<UnixStream> {
    let fd: OwnedFd = stream.into();
    sys::dup_fd_at_least(fd.as_fd(), 3)
        .ok()
        .map(UnixStream::from)
}

struct State {
    stream: UnixStream,
    broken: bool,
}

/// 単一スレッドの時点で fork した監査専用 helper へ制御チャネルの拒否を渡す [`AuditSink`]。
pub struct ControlAuditRelay {
    state: Mutex<State>,
    pid: u32,
    /// 回収済みの印（[`poll_unless_reaped`]）。真になったら `pid` へ `waitpid` も kill もしない。鍵は確認と kill の間に
    /// 別の呼び出しが回収しないよう、両者を 1 回の保持で行うためのもの（SUP-1・SEC-4・#4689）。
    reaped: Mutex<bool>,
    /// fork 直後に開いた pidfd（Linux。開けなければ `None` で pid へ送る）。macOS は pidfd が無い。
    #[cfg(target_os = "linux")]
    pidfd: Option<OwnedFd>,
}

impl std::fmt::Debug for ControlAuditRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlAuditRelay").finish_non_exhaustive()
    }
}

impl ControlAuditRelay {
    /// `sink` を持つ helper を fork する。呼び出しプロセスが複数スレッドなら `FailedPrecondition`。
    /// fork 直後に未回収の自分の子と確認できなければ `Unavailable`（pid を保持しない）。helper の fork が `EAGAIN` なら
    /// `Unavailable` に副原因 `ErrorDetail::IsolationForkAgain` を付ける（SEC-4・REPAIR-4）。
    ///
    /// 本番の呼び出し元は無い（supervisor・plugin-cri とも停止シグナルを無視する [`ControlAuditRelay::spawn_ignoring_stop_signals`]
    /// を使う。#3415）。停止シグナルで死んでよい用途（試験）向け。
    pub fn spawn(sink: FileAuditSink) -> Result<Self, TraitError> {
        Self::spawn_inner(sink, false, None)
    }

    /// [`ControlAuditRelay::spawn`] と同じだが、helper が SIGTERM・SIGINT を `SIG_IGN` にしてから動く。
    ///
    /// プロセスグループ宛ての SIGTERM や systemd の `KillMode=control-group`（cgroup 全体宛て）で helper が本体より先に死ぬと、
    /// 本体のドレイン中の拒否が `@audit.log` に届かない（SEC-4）。
    /// 本口の helper は停止シグナルでは死なず、本体の終了（socketpair の EOF）で `serve` から戻って終わる。
    /// 本体が先に死んだ後に残る時間は、処理中の 1 件を書き終えるまでで最悪 [`RECORD_WAIT_LIMIT`]（REPAIR-5）。`SIGKILL`
    /// は無視できないので最終の回収は妨げない。
    /// helper は exec しない（`SIG_IGN` はコンテナ内のコマンドへ持ち込まれない）。helper の子（`FileAuditSink` の隔離の子）
    /// も無視を継承するが、期限と SIGKILL で回収される。
    ///
    /// 呼び出し元: plugin-cri の `open_audit_relay_in` と supervisor の `open_control_audit_relay`。supervisor
    /// は本体が停止シグナルのハンドラを持たず即座に死ぬため、守れるのは到着時に helper が書いている途中の 1 件に限る。
    pub fn spawn_ignoring_stop_signals(sink: FileAuditSink) -> Result<Self, TraitError> {
        Self::spawn_inner(sink, true, None)
    }

    /// 結合試験専用: [`ControlAuditRelay::spawn`] と同じだが、helper が fork の直後に自分の `RLIMIT_NPROC` の soft だけを
    /// `soft` にしてから動く（hard は変えない。helper の中の主経路の実 fork の `EAGAIN` の再現用。
    /// `tests/audit_sink_isolation.rs`。#4702・SEC-4）。上限は起動時に決まり、リレーの通信には試験用の要求を持たない。
    /// helper が上限を変えられなければ [`NPROC_FAILED_EXIT`] で終わり、以後の記録は helper 不在の失敗になる。
    #[cfg(all(target_os = "linux", feature = "exec-test-support"))]
    #[doc(hidden)]
    pub fn spawn_with_helper_nproc_soft_for_test(
        sink: FileAuditSink,
        soft: u64,
    ) -> Result<Self, TraitError> {
        Self::spawn_inner(sink, false, Some(soft))
    }

    /// `helper_nproc_soft` は結合試験専用の口（`ControlAuditRelay::spawn_with_helper_nproc_soft_for_test`。Linux）だけが
    /// `Some` を渡す（macOS では常に `None`）。
    fn spawn_inner(
        sink: FileAuditSink,
        ignore_stop: bool,
        helper_nproc_soft: Option<u64>,
    ) -> Result<Self, TraitError> {
        let unavailable = || err(ErrorCode::Unavailable, "failed to start the audit relay");
        // macOS には pidfd が無い。SIGCHLD が自動回収か独自ハンドラだと helper が終了と同時に回収されて pid が再利用され得る
        // ため、fork の前に拒否する（`FileAuditSink` と同じ検査。検査から fork までに disposition を変えられるのは、fork が
        // 通る単一スレッドの呼び出しスレッドだけ。CORE-1・#4689）。
        #[cfg(target_os = "macos")]
        if !matches!(sys::child_signal_auto_reaps(), Ok(false)) {
            return Err(unavailable());
        }
        let (parent, child) = UnixStream::pair().map_err(|_| unavailable())?;
        let parent = dup_high(parent).ok_or_else(unavailable)?;
        let child = dup_high(child).ok_or_else(unavailable)?;
        let forked = sys::fork_single_threaded_no_flush(
            || {
                if ignore_stop && sys::ignore_stop_signals().is_err() {
                    return IGNORE_SIGNALS_FAILED_EXIT;
                }
                #[cfg(target_os = "linux")]
                if let Some(soft) = helper_nproc_soft
                    && set_own_nproc_soft(soft).is_err()
                {
                    return NPROC_FAILED_EXIT;
                }
                #[cfg(not(target_os = "linux"))]
                let _ = helper_nproc_soft;
                if sys::close_fds_from_except(3, child.as_fd()).is_err() {
                    return CLOSE_FDS_FAILED_EXIT;
                }
                serve(child, &sink)
            },
            2,
        );
        let pid = match forked {
            Ok(pid) => pid,
            Err(sys::SysError::MultiThreaded) => {
                return Err(err(
                    ErrorCode::FailedPrecondition,
                    "the audit relay must be started before any thread is created",
                ));
            }
            Err(sys::SysError::Os(errno)) if errno == sys::EAGAIN => {
                return Err(unavailable().with_detail(ErrorDetail::IsolationForkAgain));
            }
            Err(_) => return Err(unavailable()),
        };
        // 回収前に開く（以後 pid が再利用されても元の子を指す。Linux）。
        // 開いた後に未回収の自分の子だと確かめる。SIGCHLD が SIG_IGN／SA_NOCLDWAIT だと fork から
        // pidfd_open までの間に自動回収・PID 再利用が起き得る。確認できなければ helper は既に終了して
        // いる（または自分の子でない）ため、pidfd も数値 pid も保持せず起動失敗にする（どの経路でも
        // 送信・wait しない。fail-closed。回収済みなので回収の後始末は不要。SUP-1・SEC-4・CORE-1）。
        #[cfg(target_os = "linux")]
        let pidfd = sys::pidfd_open(pid).ok();
        if !is_unreaped_own_child(sys::wait_pid_nohang(pid)) {
            return Err(unavailable());
        }
        Ok(Self {
            state: Mutex::new(State {
                stream: parent,
                broken: false,
            }),
            pid,
            reaped: Mutex::new(false),
            #[cfg(target_os = "linux")]
            pidfd,
        })
    }

    /// helper の PID。呼び出し元（supervisor）が cgroup の退避で自プロセスと一緒に移す対象として宣言する
    /// （`DelegatedCgroup::with_companions`。helper が委譲 cgroup に残ると退避が拒否される。CORE-3・SUP-1）。
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// helper を SIGKILL する。どの経路でも、回収済みの印が無く、未回収の自分の子と確認できた場合だけ送る
    /// （Linux は pidfd があればそれへ、無ければ pid へ。macOS は pid へ。確認できなければ送らない。SUP-1・SEC-4・#4689）。
    /// 確認と送信は回収済みの印の鍵を持ったまま行う（間に別の呼び出しが回収して pid が再利用される窓を作らない）。
    fn kill_helper(&self) {
        // poison は確認と送信の途中の panic でしか起きない。状態が分からないので触れない（fail-closed）。
        let Ok(mut reaped) = self.reaped.lock() else {
            return;
        };
        if poll_unless_reaped(&mut reaped, || sys::wait_pid_nohang(self.pid)) {
            let _ = self.send_kill();
        }
    }

    /// 確認済みの helper へ SIGKILL を送る（Linux。pidfd があればそれへ、無ければ pid へ）。
    #[cfg(target_os = "linux")]
    fn send_kill(&self) -> Result<(), sys::SysError> {
        match &self.pidfd {
            Some(fd) => sys::pidfd_send_signal(fd.as_fd(), sys::Signal::Kill),
            None => sys::kill_pid(self.pid, sys::Signal::Kill),
        }
    }

    /// 確認済みの helper へ SIGKILL を送る（macOS。pidfd が無いので pid へ。helper は回収されるまでゾンビとして
    /// pid を保持し、確認から送信までに回収されない〔回収するのは本型だけで、鍵を持っている〕）。
    #[cfg(target_os = "macos")]
    fn send_kill(&self) -> Result<(), sys::SysError> {
        sys::kill_pid(self.pid, sys::Signal::Kill)
    }
}

/// `wait_pid_nohang` の結果が「自分の未回収の子（まだ終わっていない）」を示すか。
/// `ECHILD`（自動回収済み・他人の PID）やその他のエラー、回収済みは false（fail-closed）。
fn is_unreaped_own_child(polled: Result<Option<i32>, sys::SysError>) -> bool {
    matches!(polled, Ok(None))
}

/// 回収済みの印 `reaped` が無いときだけ `poll`（`wait_pid_nohang`）を呼び、未回収の自分の子なら true を返す。
/// それ以外（回収した・`ECHILD`・失敗）なら印を立てて false。印が立った後は `poll` を呼ばない（回収後に pid が
/// 再利用されると、同じ pid への `waitpid` と kill が別の子に当たるため。SUP-1・SEC-4・#4689）。
fn poll_unless_reaped(
    reaped: &mut bool,
    poll: impl FnOnce() -> Result<Option<i32>, sys::SysError>,
) -> bool {
    if *reaped {
        return false;
    }
    let unreaped = is_unreaped_own_child(poll());
    if !unreaped {
        *reaped = true;
    }
    unreaped
}

impl ControlAuditRelay {
    /// helper に記録先（`@audit.log`）を開けるかを期限つきで確かめさせる。記録は 1 件も書かない（SEC-4・REPAIR-5・#2027）。
    ///
    /// 呼び出し元: supervisor の `start`（記録経路を前提に起動してよいかの確認。失敗なら起動を拒否する）。応答が無ければ
    /// [`AuditSink::record`] と同じく helper を SIGKILL して `Timeout`、開けなければ `Internal` を返す。helper の fork の
    /// `EAGAIN` が原因なら、`Internal` に副原因 `ErrorDetail::IsolationForkAgain` が付く（REPAIR-4）。
    pub fn probe(&self) -> Result<(), TraitError> {
        let mut frame = vec![0u8; FIXED_LEN];
        if let Some(tag) = frame.first_mut() {
            *tag = TAG_PROBE;
        }
        self.exchange(&frame)
    }

    /// 枠を helper へ送り、応答を [`RECORD_WAIT_LIMIT`] まで待つ。
    fn exchange(&self, frame: &[u8]) -> Result<(), TraitError> {
        self.exchange_until(frame, None)
    }

    /// [`Self::exchange`] を絶対期限 `deadline`(あれば)へ絞った版(REPAIR-5・SEC-4)。
    ///
    /// ロック取得も期限内で打ち切り(別の記録が helper の応答待ちで保持している間は `try_lock` を
    /// 短い間隔で試す)、取得後に残り時間を再計算する。残りが無ければ送信せず `Timeout`。
    /// 期限なしのときは無期限にロックを待ち、応答待ちは [`RECORD_WAIT_LIMIT`] まで。
    fn exchange_until(&self, frame: &[u8], deadline: Option<Instant>) -> Result<(), TraitError> {
        let timed_out = || {
            err(
                ErrorCode::Timeout,
                "the audit record was not delivered within the deadline",
            )
        };
        let mut state = match deadline {
            None => match self.state.lock() {
                Ok(g) => g,
                Err(_) => return Err(err(ErrorCode::Internal, "the audit relay lock is poisoned")),
            },
            Some(d) => loop {
                match self.state.try_lock() {
                    Ok(g) => break g,
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        return Err(err(ErrorCode::Internal, "the audit relay lock is poisoned"));
                    }
                    Err(std::sync::TryLockError::WouldBlock) => {
                        let left = d.saturating_duration_since(Instant::now());
                        if left.is_zero() {
                            return Err(timed_out());
                        }
                        std::thread::sleep(left.min(Duration::from_millis(1)));
                    }
                }
            },
        };
        let limit = match deadline {
            None => RECORD_WAIT_LIMIT,
            Some(d) => {
                let left = d.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(timed_out());
                }
                left.min(RECORD_WAIT_LIMIT)
            }
        };
        let limit = limit.max(Duration::from_millis(1));
        if state.broken {
            return Err(err(
                ErrorCode::Unavailable,
                "the audit relay is unavailable",
            ));
        }
        let answer_by = Instant::now() + limit;
        let mut ack = [0u8; 1];
        let sent = state.stream.set_write_timeout(Some(limit)).is_ok()
            && state.stream.write_all(frame).is_ok();
        let remaining = answer_by
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        let answered = sent
            && state.stream.set_read_timeout(Some(remaining)).is_ok()
            && state.stream.read_exact(&mut ack).is_ok();
        if !answered {
            state.broken = true;
            drop(state);
            self.kill_helper();
            return Err(err(
                ErrorCode::Timeout,
                "the audit relay did not answer in time",
            ));
        }
        ack_result(ack)
    }
}

/// helper 側: 自分の `RLIMIT_NPROC` の soft だけを `soft` にする（hard は変えない。#4702・SEC-4）。呼ぶのは
/// 結合試験専用の起動口 `ControlAuditRelay::spawn_with_helper_nproc_soft_for_test` から起こした helper だけ（Linux）。
#[cfg(target_os = "linux")]
fn set_own_nproc_soft(soft: u64) -> Result<(), sys::SysError> {
    let kind = crate::rlimits::RlimitKind::Nproc;
    let (_, hard) = sys::get_rlimit_self(kind)?;
    sys::set_rlimit_self(kind, soft, hard)
}

/// helper 側: 記録の結果を応答の 1 バイトへ写す。主経路の fork の `EAGAIN` だけ別の値で返す（SEC-4・#4702）。
fn ack_for(result: &Result<(), super::AuditWriteFailure>) -> u8 {
    match result {
        Ok(()) => ACK_OK,
        Err(f) if f.primary().kind() == super::AuditWriteErrorKind::IsolationForkAgain => {
            ACK_FAIL_FORK_AGAIN
        }
        Err(_) => ACK_FAIL,
    }
}

/// helper 側: 記録先の確かめの結果を応答の 1 バイトへ写す（副原因の扱いは [`ack_for`] と同じ）。
fn ack_for_probe(result: &Result<(), TraitError>) -> u8 {
    match result {
        Ok(()) => ACK_OK,
        Err(e) if e.detail() == Some(ErrorDetail::IsolationForkAgain) => ACK_FAIL_FORK_AGAIN,
        Err(_) => ACK_FAIL,
    }
}

/// 親側: 応答の 1 バイトを結果へ写す。fork の `EAGAIN` は `Internal` に副原因を付ける（未知の値は副原因なしの失敗）。
fn ack_result(ack: [u8; 1]) -> Result<(), TraitError> {
    let primary = match ack {
        [ACK_OK] => return Ok(()),
        [ACK_FAIL_FORK_AGAIN] => Some(super::AuditWriteErrorKind::IsolationForkAgain),
        _ => None,
    };
    Err(super::file_sink::with_primary_kind(
        ErrorCode::Internal,
        "the audit record was not persisted",
        primary,
    ))
}

impl AuditSink for ControlAuditRelay {
    fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
        let frame = encode(record)?;
        self.exchange(&frame)
    }

    fn record_until(&self, record: &AuditRecord, deadline: Instant) -> Result<(), TraitError> {
        if Instant::now() >= deadline {
            return Err(err(
                ErrorCode::Timeout,
                "the audit record was not delivered within the deadline",
            ));
        }
        let frame = encode(record)?;
        self.exchange_until(&frame, Some(deadline))
    }
}

impl Drop for ControlAuditRelay {
    fn drop(&mut self) {
        self.kill_helper();
        // 回収済み・poison なら pid に触れない（[`poll_unless_reaped`]・`kill_helper` と同じ。fail-closed）。
        if !matches!(self.reaped.get_mut(), Ok(false)) {
            return;
        }
        #[cfg(target_os = "linux")]
        let handle = &self.pidfd;
        #[cfg(target_os = "macos")]
        let handle = &ChildHandle;
        // 回収・`ECHILD`・期限のどれでも、できることは残っていない（pid はこの後使わない）。
        let _ = wait_child(self.pid, handle, Instant::now() + REAP_WAIT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-4・REPAIR-2・REPAIR-4: 主経路の fork の `EAGAIN` は helper の応答の別の値で往復し、親の失敗に
    /// 副原因 `IsolationForkAgain` と文言の種別が残る。他の失敗・未知の値は副原因なしの失敗、成功は成功のまま。
    #[test]
    fn sec4_4702_fork_again_survives_relay_ack() {
        use super::super::{AuditWriteError, AuditWriteErrorKind as K, AuditWriteFailure};
        let fail = |primary| {
            Err(AuditWriteFailure::new(
                AuditWriteError::new(primary),
                AuditWriteError::new(K::Write),
            ))
        };
        let got = |ack| {
            ack_result([ack])
                .map_err(|e| format!("{:?}:{}:{:?}", e.code(), e.message(), e.detail()))
        };
        assert_eq!(ack_for(&Ok(())), ACK_OK);
        assert_eq!(got(ack_for(&Ok(()))), Ok(()));
        assert_eq!(ack_for(&fail(K::IsolationForkAgain)), ACK_FAIL_FORK_AGAIN);
        assert_eq!(
            got(ack_for(&fail(K::IsolationForkAgain))),
            Err(format!(
                "Internal:the audit record was not persisted (primary: isolation_fork_again):{:?}",
                Some(ErrorDetail::IsolationForkAgain)
            ))
        );
        assert_eq!(ack_for(&fail(K::IsolationUnavailable)), ACK_FAIL);
        // 確かめ（probe）も同じ応答へ写す（#5732）。
        let unavailable = || err(ErrorCode::Unavailable, "x");
        assert_eq!(ack_for_probe(&Ok(())), ACK_OK);
        assert_eq!(ack_for_probe(&Err(unavailable())), ACK_FAIL);
        assert_eq!(
            ack_for_probe(&Err(
                unavailable().with_detail(ErrorDetail::IsolationForkAgain)
            )),
            ACK_FAIL_FORK_AGAIN
        );
        for ack in [ACK_FAIL, 7] {
            assert_eq!(
                got(ack),
                Err("Internal:the audit record was not persisted:None".into())
            );
        }
    }

    /// REPAIR-5・SEC-4: 別の記録がロックを保持している間に短い絶対期限で呼んでも、期限 + 許容差以内に
    /// `Timeout` で戻り、helper へは何も送らない(取得後の再計算と、ロック取得自体の期限打ち切り)。
    #[test]
    fn repair5_sec4_record_until_gives_up_lock_wait_at_deadline() {
        let (parent, mut peer) = UnixStream::pair().unwrap();
        // 非実在の pid(自分の子ではないため Drop の kill は確認で止まる)。
        let relay = std::sync::Arc::new(ControlAuditRelay {
            state: Mutex::new(State {
                stream: parent,
                broken: false,
            }),
            pid: 0x3fff_fff0,
            reaped: Mutex::new(false),
            #[cfg(target_os = "linux")]
            pidfd: None,
        });
        let holder = std::sync::Arc::clone(&relay);
        let (locked_tx, locked_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let t = std::thread::spawn(move || {
            let _g = holder.state.lock().unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        locked_rx.recv().unwrap();
        let record = sample(ControlPeerRejection::PeerUidMismatch, None);
        let budget = Duration::from_millis(100);
        let start = Instant::now();
        let e = relay.record_until(&record, start + budget).unwrap_err();
        let took = start.elapsed();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert!(took >= budget, "{took:?}");
        assert!(took < budget + Duration::from_millis(300), "{took:?}");
        release_tx.send(()).unwrap();
        t.join().unwrap();
        // 何も送っていない(読み出しは即座に WouldBlock/EOF 相当)。
        peer.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 1];
        assert!(peer.read(&mut buf).is_err());
        // 期限切れなら、ロックが空いていても送信しない。
        let e = relay
            .record_until(&record, Instant::now() - Duration::from_millis(1))
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::Timeout);
        assert!(peer.read(&mut buf).is_err());
    }

    /// 実の子 `child` を helper に見立てた中継（`pidfd` は子の終了の知らせを受ける fd）。
    #[cfg(target_os = "linux")]
    fn relay_for(child: &std::process::Child, pidfd: OwnedFd) -> ControlAuditRelay {
        ControlAuditRelay {
            state: Mutex::new(State {
                stream: UnixStream::pair().unwrap().0,
                broken: false,
            }),
            pid: child.id(),
            reaped: Mutex::new(false),
            pidfd: Some(pidfd),
        }
    }

    #[cfg(target_os = "linux")]
    fn sleeper() -> std::process::Child {
        std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap()
    }

    /// CORE-10・SUP-1: drop は、すぐ終わる helper を一定間隔（5 ms）眠り切らずに回収して戻る。
    /// 混んだ機械では 1 回ごとの時間が延びるので、いちばん短い回で見る（眠り切る実装は、どの回も 5 ms 以上かかる）。
    #[cfg(target_os = "linux")]
    #[test]
    fn core10_sup1_drop_returns_as_soon_as_the_helper_exits() {
        let fastest = (0..20)
            .map(|_| {
                let mut child = sleeper();
                let relay = relay_for(&child, sys::pidfd_open(child.id()).unwrap());
                let start = Instant::now();
                drop(relay);
                let took = start.elapsed();
                // drop が回収済みなので、もう自分の子ではない。
                let again = child.wait().map_err(|e| e.raw_os_error());
                assert_eq!(again, Err(Some(sys::ECHILD)));
                took
            })
            .min()
            .unwrap();
        assert!(fastest < Duration::from_millis(5), "{fastest:?}");
    }

    /// REPAIR-5・SUP-1: helper が終わらなくても drop は [`REAP_WAIT`] で戻り、待つ間に一定間隔で起きない。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair5_sup1_drop_gives_up_at_the_deadline_without_polling() {
        let sleeps = || -> u64 {
            std::fs::read_to_string("/proc/thread-self/status")
                .unwrap()
                .lines()
                .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap()
        };
        let mut child = sleeper();
        // pidfd の代わりに、書き手を残した pipe を渡す。SIGKILL は送れず（`EBADF`）、終了の知らせも来ない。
        let (reader, writer) = std::io::pipe().unwrap();
        let relay = relay_for(&child, reader.into());
        let (start, before) = (Instant::now(), sleeps());
        drop(relay);
        let (took, slept) = (start.elapsed(), sleeps() - before);
        drop(writer);
        let alive = child.try_wait().unwrap().is_none();
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(alive, "the stand-in helper must outlive the drop");
        assert!(took >= REAP_WAIT, "{took:?}");
        assert!(took < REAP_WAIT + Duration::from_secs(2), "{took:?}");
        // 5 ms ごとの見直しなら約 200 回眠る。
        assert!(slept < 30, "slept {slept} times");
    }

    /// SUP-1・SEC-4・#4689: 未回収（`Ok(None)`）の間は毎回確かめ、印は立てない。
    #[test]
    fn poll_unless_reaped_polls_every_time_while_unreaped() {
        let mut reaped = false;
        let mut polls = 0;
        for _ in 0..3 {
            assert!(poll_unless_reaped(&mut reaped, || {
                polls += 1;
                Ok(None)
            }));
        }
        assert_eq!((reaped, polls), (false, 3));
    }

    /// SUP-1・SEC-4・#4689（点検の 2-b）: 回収した・`ECHILD`・他の失敗のどれでも印が立ち、以後は `waitpid` を
    /// 呼ばない（回収後に pid が再利用されると、同じ pid への確認と kill が別の子に当たるため）。
    #[test]
    fn poll_unless_reaped_never_touches_the_pid_after_reaping() {
        for first in [
            Ok(Some(0)),
            Err(sys::SysError::Os(10)),
            Err(sys::SysError::Os(22)),
        ] {
            let mut reaped = false;
            let mut polls = 0;
            assert!(!poll_unless_reaped(&mut reaped, || {
                polls += 1;
                first
            }));
            // 再利用された pid が未回収の子に見えても、確認そのものを呼ばない。
            for _ in 0..3 {
                assert!(!poll_unless_reaped(&mut reaped, || {
                    polls += 1;
                    Ok(None)
                }));
            }
            assert_eq!((reaped, polls), (true, 1));
        }
    }

    fn sample(rejection: ControlPeerRejection, id: Option<&str>) -> AuditRecord {
        let r = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(4242).unwrap(),
            rejection.audit_event(),
        );
        match id {
            Some(id) => r.with_container_id(ContainerId::new(id).unwrap()),
            None => r,
        }
    }

    /// SEC-4・SUP-1: 枠の往復で時刻・PID・理由・コンテナ ID が一致する。
    #[test]
    fn sec4_frame_round_trips_every_field() {
        for rejection in REJECTIONS {
            for id in [None, Some("web-1")] {
                let rec = sample(rejection, id);
                let back = decode(&encode(&rec).unwrap()).unwrap();
                assert_eq!(back.timestamp(), rec.timestamp());
                assert_eq!(back.pid(), rec.pid());
                assert_eq!(back.container_id(), rec.container_id());
                assert_eq!(
                    encode(&back).unwrap(),
                    encode(&rec).unwrap(),
                    "reason token must survive"
                );
            }
        }
    }

    /// SEC-4: まだ運ばない層（Landlock・`cdi_hook_untrusted` 以外の PluginTrust・AuditCoverageDegraded）は拒否する。
    #[test]
    fn sec4_other_layers_are_rejected() {
        for event in [
            AuditEvent::Landlock {
                path: AuditPath::new("/x"),
                syscall: None,
            },
            AuditEvent::PluginTrust {
                path: AuditPath::new("/p"),
                reason: super::super::AuditReason::new("hash_mismatch"),
            },
            AuditEvent::AuditCoverageDegraded {
                seccomp_kill: None,
                landlock: None,
            },
        ] {
            let rec = AuditRecord::new(
                AuditTimestamp::from_unix_duration(Duration::new(1, 0)),
                AuditPid::new(1).unwrap(),
                event,
            );
            assert_eq!(encode(&rec).unwrap_err().code(), ErrorCode::InvalidArgument);
        }
    }

    fn mount_sample(path: Option<AuditPath>, id: Option<&str>) -> AuditRecord {
        let r = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 3)),
            AuditPid::new(99).unwrap(),
            AuditEvent::Mount { path, reason: None },
        );
        match id {
            Some(id) => r.with_container_id(ContainerId::new(id).unwrap()),
            None => r,
        }
    }

    /// REPAIR-2・#2481: `MountHeader` は固定長で往復し、長さ違い・存在フラグ不正・上限超過・矛盾は拒否する。
    #[test]
    fn repair2_2481_mount_header_is_fixed_length_and_validated() {
        let abc = AuditPath::new("/abc");
        let (h, body) = MountHeader::for_path(Some(&abc)).unwrap();
        assert_eq!(body, b"/abc");
        let bytes = h.to_bytes();
        assert_eq!(bytes.len(), MOUNT_EXTRA_LEN);
        assert_eq!(MountHeader::parse(&bytes), Some(h));
        assert_eq!(h.body_len(), 4);
        assert!(MountHeader::parse(&bytes[..MOUNT_EXTRA_LEN - 1]).is_none());
        let mut bad = bytes;
        bad[0] = 2;
        assert!(MountHeader::parse(&bad).is_none());
        let mut over = bytes;
        over[1..3].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(MountHeader::parse(&over).is_none());
        assert!(h.into_path(b"/ab").is_none());
        let (none, _) = MountHeader::for_path(None).unwrap();
        assert_eq!(none.into_path(b""), Some(None));
    }

    /// SEC-4・#2481: mount（理由なし）の枠はパスのバイト列・切り詰め・元の長さ・ID が往復で一致する。
    #[test]
    fn sec4_2481_mount_frame_round_trips() {
        let non_utf8 = AuditPath::new(OsStr::from_bytes(&[b'/', 0xff, 0xfe, b'\n', b'a']));
        let long = AuditPath::new(&"a".repeat(AUDIT_PATH_MAX_BYTES + 10));
        let exact = AuditPath::new(&"b".repeat(AUDIT_PATH_MAX_BYTES));
        for path in [
            None,
            Some(AuditPath::new("/etc/shadow")),
            Some(AuditPath::new("")),
            Some(non_utf8),
            Some(long),
            Some(exact),
        ] {
            for id in [None, Some("web-1")] {
                let rec = mount_sample(path.clone(), id);
                let frame = encode(&rec).unwrap();
                assert_eq!(extra_len(frame[0]), MOUNT_EXTRA_LEN);
                let back = decode(&frame).unwrap();
                assert_eq!(back.event(), rec.event());
                assert_eq!(back.pid(), rec.pid());
                assert_eq!(back.timestamp(), rec.timestamp());
                assert_eq!(back.container_id(), rec.container_id());
            }
        }
        let long = AuditPath::new(&"a".repeat(AUDIT_PATH_MAX_BYTES + 10));
        let back = decode(&encode(&mount_sample(Some(long), None)).unwrap()).unwrap();
        let AuditEvent::Mount { path: Some(p), .. } = back.event() else {
            panic!("mount with a path");
        };
        assert!(p.is_truncated());
        assert_eq!(p.original_len(), AUDIT_PATH_MAX_BYTES + 10);
    }

    /// REPAIR-2・#2481: mount の壊れた枠（本体の不足・余り・長さ上限超過・存在フラグ不正・元の長さの矛盾）は記録にしない。
    #[test]
    fn repair2_2481_malformed_mount_frames_are_not_decoded() {
        let good = encode(&mount_sample(Some(AuditPath::new("/abc")), Some("ab"))).unwrap();
        assert!(decode(&good).is_some());
        assert!(decode(&good[..good.len() - 1]).is_none());
        let mut longer = good.clone();
        longer.push(0);
        assert!(decode(&longer).is_none());
        let at = FIXED_LEN + 2;
        let mut huge = good.clone();
        huge[at + 1..at + 3].copy_from_slice(&5000u16.to_be_bytes());
        assert!(decode(&huge).is_none());
        let mut bad_present = good.clone();
        bad_present[at] = 2;
        assert!(decode(&bad_present).is_none());
        let mut shorter_original = good.clone();
        shorter_original[at + 3..at + 11].copy_from_slice(&3u64.to_be_bytes());
        assert!(decode(&shorter_original).is_none());
        let mut bigger_original = good.clone();
        bigger_original[at + 3..at + 11].copy_from_slice(&9u64.to_be_bytes());
        assert!(decode(&bigger_original).is_none());
        let none = encode(&mount_sample(None, None)).unwrap();
        assert!(decode(&none).is_some());
        let mut none_with_len = none;
        none_with_len[FIXED_LEN + 1..FIXED_LEN + 3].copy_from_slice(&1u16.to_be_bytes());
        none_with_len.push(b'x');
        assert!(decode(&none_with_len).is_none());
    }

    #[cfg(target_os = "linux")]
    fn reason_sample(
        path: Option<AuditPath>,
        reason: &'static str,
        id: Option<&str>,
    ) -> AuditRecord {
        let mut rec = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(5, 6)),
            AuditPid::new(7).unwrap(),
            AuditEvent::Mount {
                path,
                reason: Some(super::super::AuditReason::new(reason)),
            },
        );
        if let Some(id) = id {
            rec = rec.with_container_id(ContainerId::new(id).unwrap());
        }
        rec
    }

    /// SEC-4・#2623: 閉じた表の理由つき mount は枠を往復し、理由・ID・PID が一致する。
    #[test]
    #[cfg(target_os = "linux")]
    fn sec4_2623_mount_with_closed_reason_round_trips() {
        for r in MOUNT_REASONS {
            for path in [None, Some(AuditPath::new("/a/b"))] {
                let rec = reason_sample(path.clone(), r.as_str(), Some("c1"));
                let frame = encode(&rec).unwrap();
                assert_eq!(frame[0], TAG_MOUNT_REASON);
                assert_eq!(extra_len(frame[0]), MOUNT_REASON_EXTRA_LEN);
                let back = decode(&frame).unwrap();
                assert_eq!(back.container_id().unwrap().as_str(), "c1");
                assert_eq!(back.pid().get(), 7);
                match back.event() {
                    AuditEvent::Mount {
                        path: p,
                        reason: Some(reason),
                    } => {
                        assert_eq!(reason.as_str(), r.as_str());
                        assert_eq!(
                            p.as_ref().map(AuditPath::as_path),
                            path.as_ref().map(AuditPath::as_path)
                        );
                    }
                    other => panic!("unexpected event: {other:?}"),
                }
            }
        }
    }

    /// SEC-4・#2623: 表に無い理由の mount は運ばない（静的トークンを復号側で戻せない）。
    #[test]
    #[cfg(target_os = "linux")]
    fn sec4_2623_mount_with_reason_outside_table_is_rejected() {
        for reason in ["x", "rootfs_is_host_root", "path_not_absolute"] {
            let rec = reason_sample(None, reason, None);
            assert_eq!(encode(&rec).unwrap_err().code(), ErrorCode::InvalidArgument);
        }
    }

    /// REPAIR-2・#2623: 範囲外の添字・長さの食い違いは復号しない（記録を捏造しない）。
    #[test]
    #[cfg(target_os = "linux")]
    fn repair2_2623_malformed_mount_reason_frames_are_not_decoded() {
        let rec = reason_sample(None, MOUNT_REASONS[0].as_str(), Some("c1"));
        let frame = encode(&rec).unwrap();
        let idx_at = FIXED_LEN + 2;
        let mut bad_index = frame.clone();
        bad_index[idx_at] = u8::try_from(MOUNT_REASONS.len()).unwrap();
        assert!(decode(&bad_index).is_none());
        let mut extra = frame.clone();
        extra.push(b'x');
        assert!(decode(&extra).is_none());
        assert!(decode(&frame[..frame.len() - 1]).is_none());
        assert!(decode(&frame).is_some());
    }

    /// 表の一貫性: 各理由はマウント層の写像（launch の記録と同じ）でパスなしの理由つき Mount になる。
    /// rootfs の固定の 2 理由は start の記録（exec worker の写像）とも一致し、overlay の組み立てと配置の理由は全部が表にある。
    #[test]
    #[cfg(target_os = "linux")]
    fn sec4_2623_reason_table_matches_mount_layer_mapping() {
        use crate::exec::ViolationReason as R;
        for r in MOUNT_REASONS {
            match r.launch_mount_audit_event() {
                Some(AuditEvent::Mount {
                    path: None,
                    reason: Some(x),
                }) => assert_eq!(x.as_str(), r.as_str()),
                other => panic!("unexpected: {other:?}"),
            }
        }
        for r in [R::PathSymlinkOrNotDirectory, R::PathMissing] {
            assert_eq!(r.exec_worker_audit_event(), r.launch_mount_audit_event());
        }
        assert_eq!(MOUNT_REASONS[2..9], R::ROOTFS_OVERLAY_REASONS[..7]);
        assert_eq!(MOUNT_REASONS[12..], R::ROOTFS_OVERLAY_REASONS[7..]);
        assert_eq!(
            MOUNT_REASONS[9..12],
            [
                R::RootfsOverlayLayersOverlap,
                R::RootfsOverlayLayerOutsideBundle,
                R::RootfsOverlayWithBindMounts
            ]
        );
    }

    fn seccomp_sample(nr: i32, arch: u32, id: Option<&str>) -> AuditRecord {
        let r = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 7)),
            AuditPid::new(77).unwrap(),
            AuditEvent::Seccomp {
                syscall: AuditSyscallNr::from_seccomp_data_nr(nr),
                arch: AuditSyscallArch::from_raw(arch),
            },
        );
        match id {
            Some(id) => r.with_container_id(ContainerId::new(id).unwrap()),
            None => r,
        }
    }

    /// SEC-4・#2025: seccomp の枠は番号・arch・PID・コンテナ ID が往復で一致する（負の番号のビット列も保つ）。
    #[test]
    fn sec4_2025_seccomp_frame_round_trips() {
        for (nr, arch, id) in [
            (312, 0xC000_003E, Some("web-1")),
            (272, 0xC000_00B7, None),
            (-1, 0xDEAD_BEEF, Some("a")),
        ] {
            let rec = seccomp_sample(nr, arch, id);
            let frame = encode(&rec).unwrap();
            assert_eq!(
                frame.len(),
                FIXED_LEN + id.map_or(0, str::len) + SECCOMP_EXTRA_LEN
            );
            let back = decode(&frame).unwrap();
            assert_eq!(
                back.syscall().map(AuditSyscallNr::get),
                Some(nr.cast_unsigned())
            );
            assert_eq!(back.seccomp_arch().map(AuditSyscallArch::get), Some(arch));
            assert_eq!(back.pid(), rec.pid());
            assert_eq!(back.timestamp(), rec.timestamp());
            assert_eq!(back.container_id(), rec.container_id());
        }
    }

    /// REPAIR-2・#2025: seccomp の壊れた枠（追加部の不足・余り・ID 長の不一致）は記録にしない。
    #[test]
    fn repair2_2025_malformed_seccomp_frames_are_not_decoded() {
        let good = encode(&seccomp_sample(312, 0xC000_003E, Some("ab"))).unwrap();
        assert!(decode(&good).is_some());
        assert!(decode(&good[..good.len() - 1]).is_none());
        let mut longer = good.clone();
        longer.push(0);
        assert!(decode(&longer).is_none());
        let mut wrong_len = good;
        wrong_len[17] = 3;
        assert!(decode(&wrong_len).is_none());
    }

    /// REPAIR-2: 壊れた枠（短い・未知の理由・不正な時刻・PID 0）は記録にしない。
    #[test]
    fn repair2_malformed_frames_are_not_decoded() {
        let good = encode(&sample(ControlPeerRejection::PeerUidMismatch, Some("a"))).unwrap();
        assert!(decode(&good).is_some());
        assert!(decode(&good[..good.len() - 1]).is_none());
        assert!(decode(&[]).is_none());
        let mut bad_tag = good.clone();
        bad_tag[0] = 9;
        assert!(decode(&bad_tag).is_none());
        let mut bad_nanos = good.clone();
        bad_nanos[9..13].copy_from_slice(&1_000_000_000u32.to_be_bytes());
        assert!(decode(&bad_nanos).is_none());
        let mut zero_pid = good;
        zero_pid[13..17].copy_from_slice(&0u32.to_be_bytes());
        assert!(decode(&zero_pid).is_none());
    }

    /// SEC-4・ERR-4・REPAIR-3・#3209: 段つきの記録を中継の枠へ通すと段は落ちる（枠は段の有無でバイト同一で、
    /// 復号後の記録は段なし・他の値は一致）。拒否ではなく落とすのは、記録そのものを失わないため。
    #[test]
    #[cfg(target_os = "linux")]
    fn sec4_err4_3209_stage_is_dropped_by_relay_frame() {
        use super::super::AuditStage;
        use crate::exec::IsolationStage;
        let stage = AuditStage::from(IsolationStage::MountBinds);
        let mut records = vec![
            sample(ControlPeerRejection::PeerUidMismatch, Some("c1")),
            exit_signal_sample(31, 4321, Some("c1")),
            mount_sample(Some(AuditPath::new("/a/b")), Some("c1")),
            plugin_peer_sample(PLUGIN_PEER_REJECTIONS[0], "/run/p/cri.sock"),
            reason_sample(None, MOUNT_REASONS[0].as_str(), Some("c1")),
            reason_sample(
                Some(AuditPath::new("/a")),
                MOUNT_REASONS[1].as_str(),
                Some("c1"),
            ),
            seccomp_sample(165, 0xC000_003E, Some("c1")),
        ];
        assert_eq!(records.len(), 7);
        for plain in records.drain(..) {
            let staged = plain.clone().with_stage(stage);
            assert_eq!(staged.stage(), Some(stage));
            let frame = encode(&staged).unwrap();
            assert_eq!(
                frame,
                encode(&plain).unwrap(),
                "frame must not carry the stage"
            );
            let back = decode(&frame).unwrap();
            assert_eq!(back.stage(), None);
            assert_eq!(back.event(), plain.event());
            assert_eq!(back.timestamp(), plain.timestamp());
            assert_eq!(back.pid(), plain.pid());
            assert_eq!(back.container_id(), plain.container_id());
        }
    }

    /// SEC-4・#4689: macOS では Linux だけの記録の種類（理由つき Mount）を符号化せず `InvalidArgument` を返し、
    /// Linux だけのタグを付けた枠は復号しない（壊れた枠として捨てる）。
    #[test]
    #[cfg(not(target_os = "linux"))]
    fn sec4_4689_linux_only_kinds_are_not_carried_off_linux() {
        let rec = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(5, 6)),
            AuditPid::new(7).unwrap(),
            AuditEvent::Mount {
                path: None,
                reason: Some(super::super::AuditReason::new("path_missing")),
            },
        );
        assert_eq!(encode(&rec).unwrap_err().code(), ErrorCode::InvalidArgument);
        let frame = encode(&mount_sample(None, Some("c1"))).unwrap();
        for tag in [
            TAG_MOUNT_REASON,
            TAG_POD_NAMESPACE_JOIN,
            TAG_NETNS_JOIN,
            TAG_EXEC_TARGET,
        ] {
            assert!(is_linux_only_tag(tag));
            let mut f = frame.clone();
            f[0] = tag;
            assert!(decode(&f).is_none(), "tag {tag}");
        }
    }

    fn exit_signal_sample(signal: i32, target: i32, id: Option<&str>) -> AuditRecord {
        let r = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 9)),
            AuditPid::new(55).unwrap(),
            AuditEvent::ExitSignal {
                signal: AuditSignal::new(signal).unwrap(),
                target_pid: AuditPid::new(target).unwrap(),
            },
        );
        match id {
            Some(id) => r.with_container_id(ContainerId::new(id).unwrap()),
            None => r,
        }
    }

    /// SEC-4・SEC-5・NET-3・#2872: pod_namespace_join の枠は 11 結果すべてで理由・コンテナ ID・PID・時刻が往復で一致し、
    /// 壊れた枠(不足・余り・表外の添字)は記録にならず、表に無い理由は符号化を拒否する。
    #[test]
    #[cfg(target_os = "linux")]
    fn sec4_2872_pod_namespace_join_frame_round_trips() {
        for outcome in super::super::PodNamespaceJoinOutcome::ALL {
            let rec = AuditRecord::new(
                AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 7)),
                AuditPid::new(77).unwrap(),
                outcome.audit_event(),
            )
            .with_container_id(ContainerId::new("pod-a").unwrap());
            let frame = encode(&rec).unwrap();
            assert_eq!(frame[0], TAG_POD_NAMESPACE_JOIN);
            assert_eq!(frame.len(), FIXED_LEN + 5 + POD_NAMESPACE_JOIN_EXTRA_LEN);
            assert_eq!(extra_len(frame[0]), POD_NAMESPACE_JOIN_EXTRA_LEN);
            let back = decode(&frame).unwrap();
            assert_eq!(
                back.reason().map(super::super::AuditReason::as_str),
                Some(outcome.as_str())
            );
            assert_eq!(back.pid(), rec.pid());
            assert_eq!(back.timestamp(), rec.timestamp());
            assert_eq!(back.container_id(), rec.container_id());
            assert!(decode(&frame[..frame.len() - 1]).is_none());
            let mut longer = frame.clone();
            longer.push(0);
            assert!(decode(&longer).is_none());
            let mut bad = frame.clone();
            *bad.last_mut().unwrap() =
                u8::try_from(super::super::PodNamespaceJoinOutcome::ALL.len()).unwrap();
            assert!(decode(&bad).is_none());
        }
        let unknown = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1, 0)),
            AuditPid::new(1).unwrap(),
            AuditEvent::PodNamespaceJoin {
                reason: super::super::AuditReason::new("pod_join_unknown"),
            },
        );
        assert_eq!(
            encode(&unknown).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }

    /// SEC-4・SUP-6・CRI-2・#4819: exec_target の枠は 12 理由すべてで理由・コンテナ ID・PID・時刻が往復で一致し、
    /// 壊れた枠（不足・余り・表外の添字）は記録にならず、表に無い理由は符号化を拒否する。
    #[test]
    #[cfg(target_os = "linux")]
    fn sec4_4819_exec_target_frame_round_trips() {
        use crate::exec::ViolationReason;
        for reason in ViolationReason::EXEC_TARGET_REASONS {
            let rec = AuditRecord::new(
                AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 7)),
                AuditPid::new(77).unwrap(),
                reason.exec_target_audit_event().unwrap(),
            )
            .with_container_id(ContainerId::new("tgt-a").unwrap());
            let frame = encode(&rec).unwrap();
            assert_eq!(frame[0], TAG_EXEC_TARGET);
            assert_eq!(frame.len(), FIXED_LEN + 5 + EXEC_TARGET_EXTRA_LEN);
            assert_eq!(extra_len(frame[0]), EXEC_TARGET_EXTRA_LEN);
            let back = decode(&frame).unwrap();
            assert_eq!(back.layer(), super::super::AuditLayer::ExecTarget);
            assert_eq!(
                back.reason().map(super::super::AuditReason::as_str),
                Some(reason.as_str())
            );
            assert_eq!(back.pid(), rec.pid());
            assert_eq!(back.timestamp(), rec.timestamp());
            assert_eq!(back.container_id(), rec.container_id());
            assert!(decode(&frame[..frame.len() - 1]).is_none());
            let mut longer = frame.clone();
            longer.push(0);
            assert!(decode(&longer).is_none());
            let mut bad = frame.clone();
            *bad.last_mut().unwrap() =
                u8::try_from(ViolationReason::EXEC_TARGET_REASONS.len()).unwrap();
            assert!(decode(&bad).is_none());
        }
        let pidfd = ViolationReason::ExecTargetPidfdMismatch;
        assert_eq!(pidfd.as_str(), "exec_target_pidfd_mismatch");
        let unknown = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1, 0)),
            AuditPid::new(1).unwrap(),
            AuditEvent::ExecTarget {
                reason: super::super::AuditReason::new("exec_target_unknown"),
            },
        );
        assert_eq!(
            encode(&unknown).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }

    /// SEC-4・NET-1・SEC-1・#3069: netns_join の枠は 8 結果すべてで理由・コンテナ ID・PID・時刻が往復で一致し、
    /// 壊れた枠(不足・余り・表外の添字)は記録にならず、表に無い理由は符号化を拒否する。
    #[test]
    #[cfg(target_os = "linux")]
    fn sec4_3069_netns_join_frame_round_trips() {
        for outcome in super::super::NetnsJoinOutcome::ALL {
            let rec = AuditRecord::new(
                AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 7)),
                AuditPid::new(77).unwrap(),
                outcome.audit_event(),
            )
            .with_container_id(ContainerId::new("net-a").unwrap());
            let frame = encode(&rec).unwrap();
            assert_eq!(frame[0], TAG_NETNS_JOIN);
            assert_eq!(frame.len(), FIXED_LEN + 5 + NETNS_JOIN_EXTRA_LEN);
            assert_eq!(extra_len(frame[0]), NETNS_JOIN_EXTRA_LEN);
            let back = decode(&frame).unwrap();
            assert_eq!(
                back.reason().map(super::super::AuditReason::as_str),
                Some(outcome.as_str())
            );
            assert_eq!(back.pid(), rec.pid());
            assert_eq!(back.timestamp(), rec.timestamp());
            assert_eq!(back.container_id(), rec.container_id());
            assert!(decode(&frame[..frame.len() - 1]).is_none());
            let mut longer = frame.clone();
            longer.push(0);
            assert!(decode(&longer).is_none());
            let mut bad = frame.clone();
            *bad.last_mut().unwrap() =
                u8::try_from(super::super::NetnsJoinOutcome::ALL.len()).unwrap();
            assert!(decode(&bad).is_none());
        }
        let unknown = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1, 0)),
            AuditPid::new(1).unwrap(),
            AuditEvent::NetnsJoin {
                reason: super::super::AuditReason::new("netns_join_unknown"),
            },
        );
        assert_eq!(
            encode(&unknown).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }

    /// SEC-4・NET-9・PLUG-11・#3330: pasta_verify の枠は理由・コンテナ ID・PID・時刻が往復で一致し、
    /// 壊れた枠(不足・余り・未知の理由の添字)は記録にしない。
    #[test]
    fn sec4_3330_pasta_verify_frame_round_trips() {
        for (rejection, token) in [
            (
                super::super::PastaVerifyRejection::RecordChanged,
                "pasta_record_changed",
            ),
            (
                super::super::PastaVerifyRejection::PermissionDenied,
                "pasta_permission_denied",
            ),
        ] {
            let rec = AuditRecord::new(
                AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 7)),
                AuditPid::new(77).unwrap(),
                rejection.audit_event(),
            )
            .with_container_id(ContainerId::new("web-1").unwrap());
            let frame = encode(&rec).unwrap();
            assert_eq!(frame.len(), FIXED_LEN + 5 + PASTA_VERIFY_EXTRA_LEN);
            assert_eq!(extra_len(frame[0]), PASTA_VERIFY_EXTRA_LEN);
            let back = decode(&frame).unwrap();
            assert_eq!(
                back.reason().map(super::super::AuditReason::as_str),
                Some(token)
            );
            assert_eq!(back.pid(), rec.pid());
            assert_eq!(back.timestamp(), rec.timestamp());
            assert_eq!(back.container_id(), rec.container_id());
            assert!(decode(&frame[..frame.len() - 1]).is_none());
            let mut longer = frame.clone();
            longer.push(0);
            assert!(decode(&longer).is_none());
            let mut unknown = frame.clone();
            *unknown.last_mut().unwrap() = 2;
            assert!(decode(&unknown).is_none());
        }
    }

    /// SEC-4・ESC-06・#2236: exit_signal の枠は signal・target_pid・PID・時刻・コンテナ ID が往復で一致する。
    #[test]
    fn sec4_2236_exit_signal_frame_round_trips() {
        for (signal, target, id) in [
            (31, 4321, Some("web-1")),
            (1, 1, None),
            (64, i32::MAX, Some("a")),
        ] {
            let rec = exit_signal_sample(signal, target, id);
            let frame = encode(&rec).unwrap();
            assert_eq!(
                frame.len(),
                FIXED_LEN + id.map_or(0, str::len) + EXIT_SIGNAL_EXTRA_LEN
            );
            assert_eq!(extra_len(frame[0]), EXIT_SIGNAL_EXTRA_LEN);
            let back = decode(&frame).unwrap();
            assert_eq!(back.exit_signal().map(AuditSignal::get), Some(signal as u8));
            assert_eq!(back.target_pid().map(AuditPid::get), Some(target as u32));
            assert_eq!(back.pid(), rec.pid());
            assert_eq!(back.timestamp(), rec.timestamp());
            assert_eq!(back.container_id(), rec.container_id());
        }
    }

    /// REPAIR-2・#2236: exit_signal の壊れた枠（不足・余り・signal 0 / 65・target_pid 0・ID 長の不一致）は記録にしない。
    #[test]
    fn repair2_2236_malformed_exit_signal_frames_are_not_decoded() {
        let good = encode(&exit_signal_sample(31, 4321, Some("ab"))).unwrap();
        assert!(decode(&good).is_some());
        assert!(decode(&good[..good.len() - 1]).is_none());
        let mut longer = good.clone();
        longer.push(0);
        assert!(decode(&longer).is_none());
        let sig_at = FIXED_LEN + 2;
        for bad in [0u8, 65, 255] {
            let mut f = good.clone();
            f[sig_at] = bad;
            assert!(decode(&f).is_none(), "signal {bad}");
        }
        let mut zero_target = good.clone();
        zero_target[sig_at + 1..sig_at + 5].copy_from_slice(&0u32.to_be_bytes());
        assert!(decode(&zero_target).is_none());
        let mut huge_target = good.clone();
        huge_target[sig_at + 1..sig_at + 5].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(decode(&huge_target).is_none());
        let mut wrong_len = good;
        wrong_len[17] = 3;
        assert!(decode(&wrong_len).is_none());
    }

    fn plugin_peer_sample(rejection: PluginPeerRejection, path: &str) -> AuditRecord {
        AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(4242).unwrap(),
            rejection.audit_event(std::path::Path::new(path)),
        )
    }

    /// SEC-4・PLUG-12・#2484: plugin_peer の枠は理由 6 種・パス（切り詰めと元の長さを含む）・コンテナ ID が往復で一致する。
    #[test]
    fn sec4_2484_plugin_peer_frame_round_trips() {
        let long = format!("/{}", "a".repeat(AUDIT_PATH_MAX_BYTES + 10));
        for rejection in PLUGIN_PEER_REJECTIONS {
            for path in ["/run/p/cri.sock", long.as_str()] {
                let rec = plugin_peer_sample(rejection, path);
                let frame = encode(&rec).unwrap();
                assert_eq!(frame[0], TAG_PLUGIN_PEER);
                assert_eq!(extra_len(frame[0]), PLUGIN_PEER_EXTRA_LEN);
                let back = decode(&frame).unwrap();
                assert_eq!(back.event(), rec.event());
                assert_eq!(back.pid(), rec.pid());
                assert_eq!(back.timestamp(), rec.timestamp());
                assert_eq!(back.container_id(), None);
                assert_eq!(back.reason().unwrap().as_str(), rejection.as_str());
            }
        }
        let back =
            decode(&encode(&plugin_peer_sample(PluginPeerRejection::Unknown, &long)).unwrap())
                .unwrap();
        let AuditEvent::PluginPeer { path, .. } = back.event() else {
            panic!("plugin_peer");
        };
        assert!(path.is_truncated());
        assert_eq!(path.original_len(), AUDIT_PATH_MAX_BYTES + 11);

        let rec = plugin_peer_sample(PluginPeerRejection::ResponseViolation, "/run/p")
            .with_container_id(ContainerId::new("c1").unwrap());
        let back = decode(&encode(&rec).unwrap()).unwrap();
        assert_eq!(back.event(), rec.event());
        assert_eq!(back.container_id().map(ContainerId::as_str), Some("c1"));
    }

    /// SEC-4・GPU-2・#5573: CDI の hook の信頼の拒否はパス・コンテナ ID が往復で一致し、パスなしの枠は記録にしない。
    #[test]
    fn sec4_5573_cdi_hook_untrusted_frame_round_trips() {
        let rec = AuditRecord::new(
            AuditTimestamp::from_unix_duration(Duration::new(1_700_000_000, 5)),
            AuditPid::new(4242).unwrap(),
            AuditEvent::cdi_hook_untrusted(std::path::Path::new("/usr/bin/hook")),
        )
        .with_container_id(ContainerId::new("c1").unwrap());
        let frame = encode(&rec).unwrap();
        assert_eq!(frame[0], TAG_PLUGIN_TRUST);
        let back = decode(&frame).unwrap();
        assert_eq!(back.event(), rec.event());
        assert_eq!(back.container_id().map(ContainerId::as_str), Some("c1"));
        assert_eq!(back.reason().unwrap().as_str(), "cdi_hook_untrusted");
        let mut absent = frame;
        absent[FIXED_LEN + 2] = 0;
        assert!(decode(&absent).is_none());
    }

    /// REPAIR-2・#2484: plugin_peer の壊れた枠（未知の理由添字・パスなし・本体の不足と余り）は記録にしない。
    #[test]
    fn repair2_2484_malformed_plugin_peer_frames_are_not_decoded() {
        let good = encode(&plugin_peer_sample(
            PluginPeerRejection::PeerUidMismatch,
            "/s.sock",
        ))
        .unwrap();
        assert!(decode(&good).is_some());
        assert!(decode(&good[..good.len() - 1]).is_none());
        let mut longer = good.clone();
        longer.push(0);
        assert!(decode(&longer).is_none());
        let mut bad_reason = good.clone();
        bad_reason[FIXED_LEN] = 6;
        assert!(decode(&bad_reason).is_none());
        let mut absent = good;
        absent[FIXED_LEN + 1] = 0;
        assert!(decode(&absent).is_none());
    }
}

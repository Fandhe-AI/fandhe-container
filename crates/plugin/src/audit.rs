//! peer 認証で拒否した接続の監査イベント（PLUG-12・SEC-4・TASK-124.5・#1388・MS-3）。
//!
//! `transport` の UDS accept / connect が peer credential（Linux は `SO_PEERCRED`、macOS は
//! `getpeereid`）の照合で接続を拒否したとき、拒否 1 件につき [`PeerAuthRejection`] を 1 件、
//! [`PeerAuthObserver`] へ同期通知する。呼び出し側へ返すエラー（UID 値を含まない固定文言）は変えず、
//! 運用者向けの詳細（拒否理由・期待 UID・観測 peer UID・socket パス）はこのイベントにのみ載せる。
//!
//! peer 認証による拒否かどうかは、返るエラーのコード（`PermissionDenied` / `Internal` / `Unimplemented`。
//! 他の原因とも共有する）でなく、本イベントの [`PeerAuthRejectReason`] で判別する。起動経路（`lifecycle` の
//! 都度起動 / 常駐の起動）の受付は UID・pid の不一致を切断して待ち受けを続けるため、1 回の呼び出しで
//! 拒否 1 件につき 1 件、最大でも `UDS_ACCEPT_PEER_REJECTION_LIMIT` + 1 件のイベントが出る（#1861）。
//!
//! # 方式（`crates/io` の `ServerObserver` / `JsonLinesServerObserver` に揃える。A4）
//! 観測フック trait・`#[non_exhaustive]` イベント・有界メモリの JSON Lines バッファ（あふれは集約）・
//! `drain_lines` を `fandhe-container-io` と同じ語彙で再現する。io crate への依存や共有 crate は
//! 作らない（依存・crate 境界の変更になるため。共有型が必要になった場合は設計判断として別途扱う）。
//!
//! # 契約
//! - 通知は拒否判定の後に行い、戻り値を持たないため判定・返却エラーに影響しない（fail-closed 維持）。
//! - 拒否した stream は通知より前に drop 済み（通知が遅くても拒否済み接続を保持しない）。
//! - フックはブロックする I/O をしない（REPAIR-5）。イベントを黙って捨てない（SEC-4）。
//!
//! # 観測フックは必須（既定の出力先を持たない）
//! peer 認証を行う公開経路（`UdsListener::accept`・`UdsStream::connect`・`lifecycle` の都度起動 /
//! 常駐の起動・呼び出し）は、すべて呼び出し側から [`PeerAuthObserver`] を受け取る。フックなしで呼べる
//! 入口と、黙って捨てる実装は公開しない。本 crate は stderr 等への出力経路（書き込みスレッド・キュー・
//! flush）を持たない: イベントは拒否時に同期でフックへ渡り、出力・永続化は受け取った呼び出し側が行う
//! （`crates/io` の `UdsServer::bind` が `ServerObserver` を必須引数にするのと同じ責務分担）。
//! io は接続を保持する型（server / connection）がフックを所有するが、本 crate は 1 回の accept /
//! connect / 呼び出しごとに `&mut dyn PeerAuthObserver` を引数で受ける。接続前に拒否が起きる
//! `UdsStream::connect` には所有させる型が無く、全経路を同じ形に揃えるためである。
//!
//! # 範囲と未実装（REPAIR-3）
//! 本 crate が担うのは「拒否 1 件につきイベント 1 件を呼び出し側のフックへ渡す」ところまでで、これを
//! TASK-124.5 の「拒否 1 件ごとに監査イベントを 1 件記録」の定義とする。永続的な SEC-4 監査ログ
//! （`crates/core` の監査ログ）への書き込みは core 側 proxy（#1869 の設計〔docs/design/plugin-backend-wiring.md。承認待ち。配線は 4.7 と W5 に含まれ、W5 の実装 issue は #2232 の承認後に起票。受け入れ条件の引き継ぎは #2232 のコメント〔#2252 P2-3〕〕・TASK-114）の責務で、本 crate では未実装。
//! CRI の gRPC 経路（plugin-cri が受付側）は #2484 で配線済み: plugin-cri が自プロセス内の core の
//! `ControlAuditRelay` → `FileAuditSink` へ拒否 1 件ごとに 1 件を書く（層 `plugin_peer`）。この配線は
//! 本 crate の外にあり、長さ接頭辞フレームの経路（core が plugin を起動して接続する側）は W5 のまま。
//! [`JsonLinesPeerAuthObserver`] は I/O をしない一時的なメモリバッファである。フックを渡した呼び出し側が
//! [`JsonLinesPeerAuthObserver::drain_lines`] で回収して自分の出力先へ書かないまま終了すれば、イベントは
//! 失われる（回収と永続化は呼び出し側の契約）。

use crate::error::PluginErrorCode;
use serde::Serialize;
use std::path::Path;

/// 監査枠の最大行数（`crates/io` の監査枠と同値）。
pub const PEER_AUTH_AUDIT_LOG_CAPACITY: usize = 256;
/// 監査枠の最大バイト数（`crates/io` の監査枠と同値）。
pub const MAX_PEER_AUTH_AUDIT_LOG_BUFFER_BYTES: usize = 128 * 1024;

/// 拒否が起きた側（accept = core の listener、connect = plugin の client）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerAuthOp {
    /// `UdsListener::accept` / `accept_peer_pid`。
    Accept,
    /// `UdsStream::connect`。
    Connect,
}

impl PeerAuthOp {
    /// JSON の `op` 値。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Connect => "connect",
        }
    }
}

/// 拒否理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PeerAuthRejectReason {
    /// peer の実効 UID が期待 UID と不一致。
    UidMismatch,
    /// peer の UID を取得できなかった（fail-closed）。
    PeerUidUnavailable,
    /// peer の pid が期待 pid と不一致（都度起動モードの子限定。PLUG-7）。
    PidMismatch,
    /// peer の pid を取得できなかった（fail-closed）。
    PeerPidUnavailable,
}

impl PeerAuthRejectReason {
    /// JSON の `reason` 値。
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UidMismatch => "peer_uid_mismatch",
            Self::PeerUidUnavailable => "peer_uid_unavailable",
            Self::PidMismatch => "peer_pid_mismatch",
            Self::PeerPidUnavailable => "peer_pid_unavailable",
        }
    }
}

/// 拒否 1 件の監査イベント。借用は通知中のみ有効。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerAuthRejection<'a> {
    /// 拒否した側。
    pub op: PeerAuthOp,
    /// 拒否理由。
    pub reason: PeerAuthRejectReason,
    /// 呼び出し側へ返したエラーのコード。
    pub code: PluginErrorCode,
    /// 期待した UID（accept は listener の euid、connect は自 euid）。
    pub expected_uid: u32,
    /// 観測した peer UID。取得できた場合のみ。
    pub peer_uid: Option<u32>,
    /// 期待した pid（pid 系の理由のときのみ）。
    pub expected_pid: Option<u32>,
    /// 観測した peer pid（pid 系の理由で取得できた場合のみ）。
    pub peer_pid: Option<u32>,
    /// この受け付けでの連続拒否回数（REPAIR-4）。`grpc::UdsIncoming` と
    /// `UdsListener::accept_with_backoff` の accept のみ `Some`（peer 拒否のバックオフの状態。
    /// `crate::peer_backoff`。PLUG-12・REPAIR-5・#4684）。他の経路は `None`。
    pub consecutive_rejections: Option<u32>,
    /// この拒否の後に受け付けへ入れる待ちのミリ秒（0 は待ちなし）。`consecutive_rejections` と同じく
    /// `grpc::UdsIncoming` と `UdsListener::accept_with_backoff` のみ `Some`。
    pub backoff_ms: Option<u64>,
    /// 対象 socket のパス。
    pub socket_path: &'a Path,
}

#[derive(Serialize)]
struct EventLine<'a> {
    event: &'static str,
    op: &'static str,
    outcome: &'static str,
    reason: &'static str,
    code: &'static str,
    expected_uid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_uid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expected_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    consecutive_rejections: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backoff_ms: Option<u64>,
    socket_path: &'a str,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    socket_path_lossy: bool,
}

impl PeerAuthRejection<'_> {
    /// 1 行の JSON（改行を含まない）へ符号化する。キー順は固定。
    ///
    /// socket パスは untrusted（connect はパスを呼び出し側が指定する）なため serde_json で
    /// エスケープし、1 行 1 イベントを保つ。非 UTF-8 は置換し `socket_path_lossy` を付ける。
    pub fn to_json_line(&self) -> String {
        let lossy_path = self.socket_path.to_string_lossy();
        let lossy = self.socket_path.to_str().is_none();
        let line = EventLine {
            event: "plugin_peer_auth",
            op: self.op.as_str(),
            outcome: "error",
            reason: self.reason.as_str(),
            code: self.code.as_str(),
            expected_uid: self.expected_uid,
            peer_uid: self.peer_uid,
            expected_pid: self.expected_pid,
            peer_pid: self.peer_pid,
            consecutive_rejections: self.consecutive_rejections,
            backoff_ms: self.backoff_ms,
            socket_path: &lossy_path,
            socket_path_lossy: lossy,
        };
        // 文字列・数値のみの struct は符号化に失敗しない。万一でも固定の代替行で 1 行を保つ。
        serde_json::to_string(&line).unwrap_or_else(|_| {
            String::from(
                "{\"event\":\"plugin_peer_auth\",\"outcome\":\"error\",\"reason\":\"encode_failed\"}",
            )
        })
    }
}

/// 拒否イベントの受け手（io の `ServerObserver` 相当）。peer 認証を行う全公開経路の必須引数。
///
/// 契約:
/// - 拒否 1 件ごとに、拒否判定と stream の drop（切断）の後、エラー返却の前に同期で 1 回呼ばれる。
/// - ブロックする I/O をしない（REPAIR-5。受付の期限内で呼ばれる）。メモリへ積み、出力は受付の外で行う。
/// - イベントを黙って捨てない（SEC-4）。容量を超える場合は件数へ集約して残す。
/// - 戻り値が無く、拒否の判定や呼び出し側へ返すエラーには影響しない。
pub trait PeerAuthObserver: Send {
    /// 拒否 1 件ごとに同期的に呼ばれる。
    fn on_rejection(&mut self, event: &PeerAuthRejection<'_>);
}

/// 監査イベントを検証しない単体テスト用の受け手（公開しない。黙って捨てる実装は API に置かない）。
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct NoopPeerAuthObserver;

#[cfg(test)]
impl PeerAuthObserver for NoopPeerAuthObserver {
    fn on_rejection(&mut self, _event: &PeerAuthRejection<'_>) {}
}

/// 有界メモリへ JSON Lines を積む受け手（io の `JsonLinesServerObserver` 相当）。
///
/// 上限は [`PEER_AUTH_AUDIT_LOG_CAPACITY`] 行・[`MAX_PEER_AUTH_AUDIT_LOG_BUFFER_BYTES`] バイト。満杯後の
/// 拒否は捨てず集約レコード（件数・最後の `peer_uid`）へ合算し、[`Self::drain_lines`] の末尾に
/// 集約行 1 行として返す。永続的な SEC-4 監査ログではない（モジュール doc の未実装を参照。REPAIR-3）。
#[derive(Debug, Default)]
pub struct JsonLinesPeerAuthObserver {
    lines: Vec<String>,
    bytes: usize,
    coalesced: u64,
    last_peer_uid: Option<u32>,
}

impl JsonLinesPeerAuthObserver {
    /// 空のバッファを作る。
    pub fn new() -> Self {
        Self::default()
    }

    /// 積まれている通常行の数（集約分を含まない）。
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    /// 通常行も集約も無ければ true。
    pub fn is_empty(&self) -> bool {
        self.lines.is_empty() && self.coalesced == 0
    }

    /// あふれて集約した拒否の件数。
    pub fn coalesced_rejections(&self) -> u64 {
        self.coalesced
    }

    /// 積まれた行を届いた順に取り出す。集約があれば末尾に集約行を 1 行足し、バッファを空にする。
    pub fn drain_lines(&mut self) -> Vec<String> {
        #[derive(Serialize)]
        struct Coalesced {
            event: &'static str,
            outcome: &'static str,
            reason: &'static str,
            count: u64,
            #[serde(skip_serializing_if = "Option::is_none")]
            last_peer_uid: Option<u32>,
        }
        let mut out = std::mem::take(&mut self.lines);
        self.bytes = 0;
        if self.coalesced > 0 {
            let line = Coalesced {
                event: "plugin_peer_auth",
                outcome: "error",
                reason: "peer_auth_rejections_coalesced",
                count: self.coalesced,
                last_peer_uid: self.last_peer_uid,
            };
            out.push(serde_json::to_string(&line).unwrap_or_default());
            self.coalesced = 0;
            self.last_peer_uid = None;
        }
        out
    }
}

impl PeerAuthObserver for JsonLinesPeerAuthObserver {
    fn on_rejection(&mut self, event: &PeerAuthRejection<'_>) {
        let line = event.to_json_line();
        let fits = self.lines.len() < PEER_AUTH_AUDIT_LOG_CAPACITY
            && self.bytes.saturating_add(line.len()) <= MAX_PEER_AUTH_AUDIT_LOG_BUFFER_BYTES;
        if fits {
            self.bytes += line.len();
            self.lines.push(line);
        } else {
            self.coalesced = self.coalesced.saturating_add(1);
            self.last_peer_uid = event.peer_uid;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev<'a>(
        reason: PeerAuthRejectReason,
        peer_uid: Option<u32>,
        p: &'a Path,
    ) -> PeerAuthRejection<'a> {
        PeerAuthRejection {
            op: PeerAuthOp::Accept,
            reason,
            code: PluginErrorCode::PermissionDenied,
            expected_uid: 1001,
            peer_uid,
            expected_pid: None,
            peer_pid: None,
            consecutive_rejections: None,
            backoff_ms: None,
            socket_path: p,
        }
    }

    /// PLUG-12・REPAIR-4: バックオフの連続回数と待ちを持つ行は完全一致で固定する（キー順を含む）。
    #[test]
    fn plug12_sec4_backoff_fields_line_is_exact() {
        let p = Path::new("/run/user/1000/fandhe-container/a.sock");
        let mut e = ev(PeerAuthRejectReason::UidMismatch, Some(1000), p);
        e.consecutive_rejections = Some(4);
        e.backoff_ms = Some(10);
        assert_eq!(
            e.to_json_line(),
            "{\"event\":\"plugin_peer_auth\",\"op\":\"accept\",\"outcome\":\"error\",\"reason\":\"peer_uid_mismatch\",\"code\":\"PERMISSION_DENIED\",\"expected_uid\":1001,\"peer_uid\":1000,\"consecutive_rejections\":4,\"backoff_ms\":10,\"socket_path\":\"/run/user/1000/fandhe-container/a.sock\"}"
        );
    }

    /// PLUG-12・SEC-4: UID 不一致の行は完全一致で固定する。
    #[test]
    fn plug12_sec4_uid_mismatch_line_is_exact() {
        let p = Path::new("/run/user/1000/fandhe-container/a.sock");
        let line = ev(PeerAuthRejectReason::UidMismatch, Some(1000), p).to_json_line();
        assert_eq!(
            line,
            "{\"event\":\"plugin_peer_auth\",\"op\":\"accept\",\"outcome\":\"error\",\"reason\":\"peer_uid_mismatch\",\"code\":\"PERMISSION_DENIED\",\"expected_uid\":1001,\"peer_uid\":1000,\"socket_path\":\"/run/user/1000/fandhe-container/a.sock\"}"
        );
    }

    /// PLUG-12・SEC-4: 取得失敗の行には peer_uid キーが無い。
    #[test]
    fn plug12_sec4_unavailable_line_has_no_peer_uid() {
        let p = Path::new("/x.sock");
        let line = ev(PeerAuthRejectReason::PeerUidUnavailable, None, p).to_json_line();
        assert!(!line.contains("\"peer_uid\""), "{line}");
        assert!(
            line.contains("\"reason\":\"peer_uid_unavailable\""),
            "{line}"
        );
    }

    /// PLUG-12・SEC-4: pid 不一致の行は expected_pid / peer_pid を持つ。
    #[test]
    fn plug12_sec4_pid_mismatch_line_has_pids() {
        let p = Path::new("/x.sock");
        let mut e = ev(PeerAuthRejectReason::PidMismatch, Some(1001), p);
        e.expected_pid = Some(42);
        e.peer_pid = Some(7);
        let line = e.to_json_line();
        assert!(
            line.contains("\"expected_pid\":42,\"peer_pid\":7"),
            "{line}"
        );
    }

    /// SEC-4: 引用符・改行・制御文字を含むパスでも 1 行の妥当な JSON で往復する。
    #[test]
    fn plug12_sec4_hostile_socket_path_stays_single_line() {
        let raw = "/tmp/a\"b\\c\nd\u{1}e.sock";
        let line = ev(PeerAuthRejectReason::UidMismatch, Some(1), Path::new(raw)).to_json_line();
        assert!(!line.contains('\n') && !line.contains('\r'));
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["socket_path"], raw);
    }

    /// SEC-4: 非 UTF-8 パスは置換され socket_path_lossy が付く。
    #[cfg(unix)]
    #[test]
    fn plug12_sec4_non_utf8_path_sets_lossy_flag() {
        use std::os::unix::ffi::OsStrExt;
        let p = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff.sock"));
        let line = ev(PeerAuthRejectReason::UidMismatch, Some(1), &p).to_json_line();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["socket_path_lossy"], true);
    }

    /// SEC-4: 容量超過は捨てず集約行 1 行（count = 超過件数）になる。
    #[test]
    fn plug12_sec4_overflow_coalesces_into_one_line() {
        let p = Path::new("/x.sock");
        let mut o = JsonLinesPeerAuthObserver::new();
        for _ in 0..(PEER_AUTH_AUDIT_LOG_CAPACITY + 5) {
            o.on_rejection(&ev(PeerAuthRejectReason::UidMismatch, Some(9), p));
        }
        assert_eq!(o.len(), PEER_AUTH_AUDIT_LOG_CAPACITY);
        assert_eq!(o.coalesced_rejections(), 5);
        let lines = o.drain_lines();
        assert_eq!(lines.len(), PEER_AUTH_AUDIT_LOG_CAPACITY + 1);
        assert_eq!(
            lines.last().unwrap(),
            "{\"event\":\"plugin_peer_auth\",\"outcome\":\"error\",\"reason\":\"peer_auth_rejections_coalesced\",\"count\":5,\"last_peer_uid\":9}"
        );
        assert!(o.is_empty());
    }
}

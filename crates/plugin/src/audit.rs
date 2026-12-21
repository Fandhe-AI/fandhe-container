//! peer 認証で拒否した接続の監査イベント（PLUG-12・SEC-4・TASK-124.5・MS-3）。
//!
//! `transport` の UDS accept / connect が peer credential（Linux は `SO_PEERCRED`、macOS は
//! `getpeereid`）の照合で接続を拒否したとき、拒否 1 件につき [`PeerAuthRejection`] を 1 件、
//! [`PeerAuthObserver`] へ同期通知する。呼び出し側へ返すエラー（UID 値を含まない固定文言）は変えず、
//! 運用者向けの詳細（拒否理由・期待 UID・観測 peer UID・socket パス）はこのイベントにのみ載せる。
//! 拒否かどうかは返るエラーのコード（他の原因と共有する）でなく [`PeerAuthRejectReason`] で判別する。
//! 起動経路の受付は不一致を切断して待ち受けを続けるため、1 回の呼び出しで最大
//! `UDS_ACCEPT_PEER_REJECTION_LIMIT` + 1 件のイベントが出る。
//!
//! # 契約
//! - `crates/io` の `ServerObserver` / `JsonLinesServerObserver` と同じ語彙を再現する（io へ依存しない）。
//! - 通知は拒否判定の後で、戻り値を持たない（判定・返却エラーに影響せず fail-closed 維持）。
//! - 拒否した stream は通知より前に drop 済み。フックはブロックする I/O をしない（REPAIR-5）。
//!   イベントを黙って捨てない（SEC-4）。フックは必須で既定の出力先を持たず、出力は呼び出し側が行う。
//!
//! # 範囲と未実装（REPAIR-3）
//! 本 crate は拒否 1 件につきイベント 1 件をフックへ渡すところまで（TASK-124.5 の定義）。永続的な SEC-4
//! 監査ログへの書き込みは core 側（`plugin_backend::peer_audit`・plugin-cri の `ControlAuditRelay`）の責務。
//! [`JsonLinesPeerAuthObserver`] は I/O をしないメモリバッファで、`drain_lines` で回収されなければ失われる。

use crate::error::PluginErrorCode;
use serde::Serialize;
use std::path::Path;

/// 監査枠の最大行数（`crates/io` の監査枠と同値）。
pub const PEER_AUTH_AUDIT_LOG_CAPACITY: usize = 256;
/// 監査枠の最大バイト数（`crates/io` の監査枠と同値）。
pub const MAX_PEER_AUTH_AUDIT_LOG_BUFFER_BYTES: usize = 128 * 1024;
/// 拒否行の `socket_path` の最大バイト数（UTF-8 化した後。ERR-4・SEC-4）。
///
/// `sockaddr_un` の `sun_path` は Linux 108・macOS 104 バイトで、非 UTF-8 の 1 バイトは置換で
/// 最大 3 バイト（U+FFFD）に増える。108 × 3 = 324 を上回る固定値にし、bind / connect できる
/// パスは置換後も切り詰めずに出す。JSON の最悪のエスケープ（制御文字 1 バイト → 6 バイト）でも
/// 行は 4 KiB 未満に収まる。
pub const PEER_AUTH_SOCKET_PATH_MAX_BYTES: usize = 512;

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
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    truncated: bool,
}

impl<'a> PeerAuthRejection<'a> {
    /// pid・バックオフの任意項目を `None` にしたイベントを作る。
    ///
    /// `#[non_exhaustive]` のため crate の外（結合試験など）から作る口。任意項目は
    /// 公開フィールドへ後から代入する。
    pub fn new(
        op: PeerAuthOp,
        reason: PeerAuthRejectReason,
        code: PluginErrorCode,
        expected_uid: u32,
        peer_uid: Option<u32>,
        socket_path: &'a Path,
    ) -> Self {
        Self {
            op,
            reason,
            code,
            expected_uid,
            peer_uid,
            expected_pid: None,
            peer_pid: None,
            consecutive_rejections: None,
            backoff_ms: None,
            socket_path,
        }
    }

    /// 1 行の JSON（改行を含まない）へ符号化する。キー順は固定。
    ///
    /// socket パスは untrusted（connect はパスを呼び出し側が指定する）なため serde_json で
    /// エスケープし、1 行 1 イベントを保つ。非 UTF-8 は置換し `socket_path_lossy` を付ける。
    /// 置換後のパスが [`PEER_AUTH_SOCKET_PATH_MAX_BYTES`] を超えるときは UTF-8 の文字の境目で
    /// 切り詰め、末尾に `"truncated":true`（core・cli と同じキー）を付けて行の長さを有界にする。
    /// 型（上限つき newtype）で拒まないのは、拒否の監査は黙って捨てられない（SEC-4）ためと、
    /// 公開の `socket_path: &Path` を変えずに済むため。
    pub fn to_json_line(&self) -> String {
        let lossy_path = self.socket_path.to_string_lossy();
        let lossy = self.socket_path.to_str().is_none();
        let mut end = lossy_path.len().min(PEER_AUTH_SOCKET_PATH_MAX_BYTES);
        while end > 0 && !lossy_path.is_char_boundary(end) {
            end -= 1;
        }
        // `end` は文字境界のため `get` は常に `Some` だが、panic を避けて空文字へ倒す。
        let shown = lossy_path.get(..end).unwrap_or_default();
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
            socket_path: shown,
            socket_path_lossy: lossy,
            truncated: end < lossy_path.len(),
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

    /// ERR-4・SEC-4: 上限ちょうどのパスは切り詰めず、`truncated` キーも付かない（バイト列を完全一致で固定）。
    #[test]
    fn err4_sec4_socket_path_at_limit_is_unchanged() {
        let raw = format!("/{}", "a".repeat(PEER_AUTH_SOCKET_PATH_MAX_BYTES - 1));
        let line = ev(
            PeerAuthRejectReason::UidMismatch,
            Some(1000),
            Path::new(&raw),
        )
        .to_json_line();
        assert_eq!(
            line,
            format!(
                "{{\"event\":\"plugin_peer_auth\",\"op\":\"accept\",\"outcome\":\"error\",\"reason\":\"peer_uid_mismatch\",\"code\":\"PERMISSION_DENIED\",\"expected_uid\":1001,\"peer_uid\":1000,\"socket_path\":\"{raw}\"}}"
            )
        );
    }

    /// ERR-4・SEC-4: 上限を超えるパスは上限まで切り詰め、末尾に `"truncated":true` が付く。
    #[test]
    fn err4_sec4_socket_path_over_limit_is_truncated_exact() {
        let raw = format!("/{}", "a".repeat(1000));
        let line = ev(
            PeerAuthRejectReason::UidMismatch,
            Some(1000),
            Path::new(&raw),
        )
        .to_json_line();
        let kept = "a".repeat(PEER_AUTH_SOCKET_PATH_MAX_BYTES - 1);
        assert_eq!(
            line,
            format!(
                "{{\"event\":\"plugin_peer_auth\",\"op\":\"accept\",\"outcome\":\"error\",\"reason\":\"peer_uid_mismatch\",\"code\":\"PERMISSION_DENIED\",\"expected_uid\":1001,\"peer_uid\":1000,\"socket_path\":\"/{kept}\",\"truncated\":true}}"
            )
        );
    }

    /// ERR-4・SEC-4: 最悪のエスケープ（制御文字）の巨大パスでも 1 行で、長さは上限から計算した値以下。
    #[test]
    fn err4_sec4_huge_escaped_socket_path_line_is_bounded() {
        let empty = ev(PeerAuthRejectReason::UidMismatch, Some(1000), Path::new("")).to_json_line();
        // 制御文字 1 バイトは `\u0001` の 6 バイト。付く印は `,"truncated":true`。
        let bound = empty.len() + 6 * PEER_AUTH_SOCKET_PATH_MAX_BYTES + ",\"truncated\":true".len();
        let raw = "\u{1}".repeat(100_000);
        let line = ev(
            PeerAuthRejectReason::UidMismatch,
            Some(1000),
            Path::new(&raw),
        )
        .to_json_line();
        assert!(!line.contains('\n') && !line.contains('\r'));
        assert_eq!(line.len(), bound);
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(
            v["socket_path"],
            "\u{1}".repeat(PEER_AUTH_SOCKET_PATH_MAX_BYTES)
        );
        assert_eq!(v["truncated"], true);
    }

    /// ERR-4・SEC-4: 切り詰めは UTF-8 の文字の境目で行う（3 バイト文字を途中で割らない）。
    #[test]
    fn err4_sec4_socket_path_truncates_on_char_boundary() {
        let raw = format!("/{}", "あ".repeat(300));
        let line = ev(PeerAuthRejectReason::UidMismatch, Some(1), Path::new(&raw)).to_json_line();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        // 1 + 3 × 170 = 511 バイト。171 文字目は 514 バイトで上限 512 を超える。
        assert_eq!(v["socket_path"], format!("/{}", "あ".repeat(170)));
        assert_eq!(v["truncated"], true);
    }

    /// ERR-4・SEC-4: `sun_path` の上限（108 バイト）の非 UTF-8 パスは置換後（322 バイト）も切り詰めない。
    #[cfg(unix)]
    #[test]
    fn err4_sec4_max_sockaddr_non_utf8_path_is_not_truncated() {
        use std::os::unix::ffi::OsStrExt;
        let mut raw = vec![b'/'];
        raw.extend(std::iter::repeat_n(0xff_u8, 107));
        let p = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&raw));
        let line = ev(PeerAuthRejectReason::UidMismatch, Some(1), &p).to_json_line();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["socket_path"], format!("/{}", "\u{fffd}".repeat(107)));
        assert_eq!(v["socket_path_lossy"], true);
        assert!(v.get("truncated").is_none(), "{line}");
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

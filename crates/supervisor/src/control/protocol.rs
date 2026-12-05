//! 制御チャネルのワイヤー形式（固定長・big-endian。REPAIR-2・SUP-1・SUP-9・SEC-1・#2058・#2162・#2440）。
//!
//! CLI（クライアント。[`super::client`]）と supervisor（サーバ。`control::server`）が UDS 上で交わす 10 種類の
//! frame を、壊れた値を表現できない型で組み立てる。生の `Vec<u8>` を手で組まず、encode は固定長の配列を返し、
//! decode は `get`・`from_be_bytes`・配列パターンだけで読む（添字アクセスをしない。外部入力の経路）。
//!
//! # frame
//!
//! 先頭は 8 バイトのヘッダ: magic `FCSC`（4）・version `u8`（現在 1）・kind `u8`・payload_len `u16`。
//!
//! | frame | 向き | kind | payload | 全長 |
//! | ----- | ---- | ---- | ------- | ---- |
//! | Hello | サーバ → クライアント | 1 | なし | 8 |
//! | SignalRequest | クライアント → サーバ | 2 | pid `u32`・signal `u8`・deadline_ns `u64` | 21 |
//! | Response | サーバ → クライアント | 3 | reason `u8` | 9 |
//! | StopRequest | クライアント → サーバ | 4 | SignalRequest と同じ（pid・signal・deadline_ns） | 21 |
//! | CancelRestartRequest | クライアント → サーバ | 5 | deadline_ns `u64` | 16 |
//! | ExecHandoverRequest | クライアント → サーバ | 6 | pid `u32`・deadline_ns `u64` | 20 |
//! | ExecCgroupNotify | クライアント → サーバ | 7 | hold_ns `u64`・exec 子 cgroup の名前（1〜56 バイト。Linux のみ） | 17〜72 |
//! | ExitWatchRequest | クライアント → サーバ | 8 | pid `u32`・hold_ns `u64`（相対の保持期限） | 20 |
//! | AttachRequest | クライアント → サーバ | 9 | pid `u32`・mask `u8`・tty `u8`・deadline_ns `u64` | 22 |
//! | ReopenLogRequest | クライアント → サーバ | 10 | deadline_ns `u64` | 16 |
//!
//! ReopenLogRequest は plugin-cri の `ReopenContainerLog` が、稼働中コンテナの CRI ログファイルを同じパスで開き直させる
//! 要求である（CRI-2・SUP-7・REPAIR-4・REPAIR-5・#4652）。supervisor は、スロットが `Active`（稼働中）のときだけ sink の
//! `reopen` を呼び、`Response(Ok)` を返す。稼働中でなければ（`NoHandle`・`ContainerExited`）何も開かず断る（ファイルを作らない）。
//! CRI ログのパスが無い構成は `NoCriLog`、開き直しの失敗は `LogReopenRefused`（開けない・別の書き手がいる）または
//! `LogReopenFailed`（それ以外）、ログの FS が `O_TMPFILE` に対応しないときは `LogReopenUnsupported`（#4924）で、
//! いずれも既存の書き込み先は変わらない。
//!
//! AttachRequest は plugin-cri の Attach が、稼働中コンテナの init の stdin（tty では pty master の複製）と出力の tap を
//! 受け取るための要求である（SUP-4・SUP-7・REPAIR-2・SEC-1・CRI-6・#4075。設計は `docs/design/cri-streaming-server.md`
//! 「完全版 Attach の設計」D1・D5）。supervisor は、スロットが `Active` で pid・入出力の種別（tty）が合うときだけ
//! `Response(Ok)` と同じ `sendmsg` に `SCM_RIGHTS` で fd を最大 3 本添えて返し、接続を閉じる（接続は保持しない）。
//! 添える fd の順序は固定で「入力（stdin の書き込み端、tty では master の複製）→ stdout の tap → stderr の tap」のうち
//! mask で指定したものだけを並べる。拒否の応答に fd は添えない。mask は bit0 = stdin・bit1 = stdout・bit2 = stderr で、
//! 0 や予約ビット、tty と stderr の併用は `Malformed`。期限は他の要求と同じ絶対時刻で、残りが
//! [`ATTACH_ROUND_TRIP_BUDGET`]（5 秒）を超える要求は `Malformed`（REPAIR-5）。設計 D1 の「予算（ms）」ではなく
//! 絶対期限を載せるのは、相対値だと受信の遅れの分だけ送信期限が延びるため。
//!
//! ExitWatchRequest は、稼働中コンテナの終了を「通知で待つ」ための購読要求である（SUP-1・CRI-1・REPAIR-5・#3683）。
//! supervisor は、スロットが `Active` で pid が一致し、購読の枠に空きがあるとき `Response(Ok)` を返し、以後は接続を閉じる
//! ことで「起きよ」を伝える（init の回収・スロットの解放・世代交代・保持期限切れ・supervisor の終了のいずれでも閉じる）。
//! クライアントは EOF も想定外のバイトも「起床」とみなし、状態ストアを読み直す（通知はヒントで、正しさは状態ストアに置く）。
//! 既に終了していれば `ContainerExited`（購読しない）。pid 不一致は `PidMismatch`、ハンドル無しは `NoHandle`、枠が
//! 埋まっていれば `Busy`。保持期限は [`MAX_EXIT_WATCH_HOLD`] 以下で、クライアントは全体の期限までこの単位で購読し直す。
//! シグナルは送らず、pidfd も渡さない。
//!
//! ExecCgroupNotify は ExecHandoverRequest が成功した **同じ接続** の上で、CLI が exec 子 cgroup の排他作成に成功した直後
//! （worker の fork 前）に送る（SUP-6・REPAIR-5・#2626）。supervisor は名前を検証して `Response(Ok)` で ack し、以後は接続の
//! 切断（CLI の正常終了・SIGKILL を含む消滅）か保持期限の到来まで待ち、そのときその名前の cgroup を `cgroup.kill` と削除で
//! 回収する。PDEATHSIG は孫以降へ継承されず、cgroup を掃除する CLI 自身も SIGKILL され得るため、回収役を生存する
//! supervisor 側に置く。ExecHandoverRequest の接続だけが 2 つ目の要求（kind 7）を受ける（他の要求は 1 接続 1 要求）。
//!
//! ExecHandoverRequest は CLI の `exec` が、稼働中コンテナの起動時 pidfd を受け取るための要求（SUP-6・SEC-1・#2626）。
//! supervisor は、スロットが `Active` で記録 pid と要求の pid が一致するときだけ、`Response(Ok)` と同じ `sendmsg` に
//! `SCM_RIGHTS` で pidfd の複製を 1 本添えて返す（`control::server`）。それ以外の応答（拒否）に fd は添えない。
//! 受け取った fd の同一性は CLI が `identify_pid1_with_pidfd` で記録 pid との一致を確かめる（fd を信用しない）。
//!
//! StopRequest は「シグナルを送る」に加えて「これは利用者の明示的な stop である」という意図を supervisor に記録させる
//! （SUP-9・#2162）。supervisor は意図を記録してからシグナルを送り、その後の終了を restart ポリシーの対象から外す。
//!
//! CancelRestartRequest は、終了を検知した後のバックオフ中・再 launch 中（記録は `Stopped` で pid が無く、
//! SignalRequest・StopRequest の pid が使えない）に、保留中の再起動を取り消して「明示 stop」の意図を記録させる
//! （SUP-9・SUP-3・#2440）。シグナルは送らない。稼働中のプロセスがあるときは `ContainerRunning` で拒否し、
//! 同じ uid の別プロセスが稼働中コンテナの restart を黙って外せないようにする。
//!
//! 原則 1 接続 1 要求（例外は上の ExecHandoverRequest が成功した接続の ExecCgroupNotify）。Hello はサーバが接続元の uid を検証した後に送る。クライアントは Hello を受けてから
//! 「自分の期限 − 余裕」を `CLOCK_MONOTONIC` のナノ秒（同一ホストの別プロセスと比較できる絶対時刻）で要求に載せ、
//! サーバは受信の遅れを含めてその絶対期限を送信期限にする（サーバの処理が遅れても期限は延びず、クライアントが
//! `Timeout` を返した後にシグナルを届けない。REPAIR-5）。
//!
//! 応答は理由コード（[`ControlReason`]）だけを返す。文言はクライアントの固定表が決め、入力値は反射しない。
//!
//! # 互換性（#2162）
//!
//! 版（`VERSION`）は 1 のまま上げず、kind 4 を足して互換を保つ。新しい CLI と古い supervisor の組では、古い側が kind 4 を
//! `Malformed` として拒否し、クライアントは `InvalidArgument` を返す（シグナルは送られない。fail-closed）。古い CLI と
//! 新しい supervisor の組では kind 2 が従来どおり処理され、stop の意図は立たない。CLI と supervisor は同じ配布物から
//! 一緒に入る前提で、版の不一致は上のとおり安全側に倒れる。kind 5（#2440）も同じ方針で、古い supervisor は
//! `Malformed` として拒否し、クライアントは `NoSupervisor` 相当（従来の stop）に倒す。kind 6（#2626）も同じ方針で、
//! 古い supervisor は `Malformed` として拒否し、クライアントは `InvalidArgument` を返す（exec しない。fail-closed）。
//! kind 8（#3683）も同じ方針で、古い supervisor は `Malformed` として拒否し、クライアントは「通知なし」として状態の
//! 照会へ退避する（遅延が既定に戻るだけで、正しさは落ちない）。kind 9（#4075）は、古い supervisor が `Malformed` で
//! 断る。クライアントはそれを「届かない」（`Unavailable`）として扱い、fd を受け取らず別の手段へも切り替えない
//! （fail-closed。stdin の所有を別経路で奪わない）。kind 10（#4652）も同じ方針で、古い supervisor は `Malformed` で断り、
//! クライアントは「届かない」（`Unavailable`）として扱う（開き直さず、別の手段へも切り替えない）。

use std::num::NonZeroU32;
use std::time::Duration;

use fandhe_container_core::traits::{ErrorCode, Signal, TraitError};

/// ヘッダの magic。
pub const MAGIC: [u8; 4] = *b"FCSC";
/// プロトコルの版。
pub const VERSION: u8 = 1;
/// ヘッダの長さ（バイト）。
pub const HEADER_LEN: usize = 8;
/// 受け付ける payload の最大長。これを超えるヘッダは payload を読まずに拒否する（無制限確保の防止）。
pub const MAX_PAYLOAD: u16 = 64;
/// SignalRequest の payload 長。
pub const SIGNAL_REQUEST_PAYLOAD_LEN: usize = 13;
/// SignalRequest の全長。
pub const SIGNAL_REQUEST_LEN: usize = HEADER_LEN + SIGNAL_REQUEST_PAYLOAD_LEN;
/// CancelRestartRequest の payload 長（deadline_ns のみ）。
pub const CANCEL_RESTART_PAYLOAD_LEN: usize = 8;
/// CancelRestartRequest の全長。
pub const CANCEL_RESTART_REQUEST_LEN: usize = HEADER_LEN + CANCEL_RESTART_PAYLOAD_LEN;
/// ExecHandoverRequest の payload 長（pid `u32` と deadline_ns `u64`）。
pub const EXEC_HANDOVER_PAYLOAD_LEN: usize = 12;
/// ExecHandoverRequest の全長。
pub const EXEC_HANDOVER_REQUEST_LEN: usize = HEADER_LEN + EXEC_HANDOVER_PAYLOAD_LEN;
/// ExecCgroupNotify の payload のうち、保持期限（`u64`）の長さ。名前はその後ろ。
pub const EXEC_NOTIFY_HOLD_LEN: usize = 8;
/// ExecCgroupNotify が運ぶ exec 子 cgroup 名の最大長（`MAX_PAYLOAD` − 保持期限）。実際の名前
/// （`exec-<pid>-<連番>`）はこれより十分短い。超える名前は encode できない（`Malformed`）。
pub const MAX_EXEC_CGROUP_NAME_LEN: usize = MAX_PAYLOAD as usize - EXEC_NOTIFY_HOLD_LEN;
/// ExecCgroupNotify の保持期限が指せる、サーバが見た時点からの残り時間の上限（秒）。CLI の `exec --timeout` の上限
/// （3600 秒）に合わせる。CLI の試験が `EXEC_MAX_TIMEOUT_SECS <= この値` を照合する。
pub const MAX_EXEC_HOLD_SECS: u64 = 3600;
/// ExitWatchRequest の payload 長（pid `u32` と hold_ns `u64`）。
pub const EXIT_WATCH_PAYLOAD_LEN: usize = 12;
/// ExitWatchRequest の全長。
pub const EXIT_WATCH_REQUEST_LEN: usize = HEADER_LEN + EXIT_WATCH_PAYLOAD_LEN;
/// ExitWatchRequest の保持期限の上限。サーバが 1 購読で fd を預かる最長で、クライアントは全体の期限までこの単位で
/// 購読し直す（資源を短く区切る。REPAIR-5）。
pub const MAX_EXIT_WATCH_HOLD: Duration = Duration::from_secs(60);
/// AttachRequest の payload 長（pid `u32`・mask `u8`・tty `u8`・deadline_ns `u64`）。
pub const ATTACH_PAYLOAD_LEN: usize = 14;
/// AttachRequest の全長。
pub const ATTACH_REQUEST_LEN: usize = HEADER_LEN + ATTACH_PAYLOAD_LEN;
/// AttachRequest 1 往復（接続・Hello・要求・応答）の上限（REPAIR-5）。サーバは残りがこれを超える要求を拒否する。
pub const ATTACH_ROUND_TRIP_BUDGET: Duration = Duration::from_secs(5);
/// 応答に添える fd の最大本数（入力・stdout の tap・stderr の tap）。
pub const ATTACH_MAX_FDS: usize = 3;
/// ReopenLogRequest の payload 長（deadline_ns のみ）。
pub const REOPEN_LOG_PAYLOAD_LEN: usize = 8;
/// ReopenLogRequest の全長。
pub const REOPEN_LOG_REQUEST_LEN: usize = HEADER_LEN + REOPEN_LOG_PAYLOAD_LEN;
/// Response の payload 長。
pub const RESPONSE_PAYLOAD_LEN: usize = 1;
/// Response の全長。
pub const RESPONSE_LEN: usize = HEADER_LEN + RESPONSE_PAYLOAD_LEN;
/// 要求が指定できる送信期限の、サーバが見た時点からの残り時間の上限。
pub const MAX_SIGNAL_BUDGET: Duration = Duration::from_secs(10);

const KIND_HELLO: u8 = 1;
const KIND_SIGNAL_REQUEST: u8 = 2;
const KIND_RESPONSE: u8 = 3;
const KIND_STOP_REQUEST: u8 = 4;
const KIND_CANCEL_RESTART_REQUEST: u8 = 5;
const KIND_EXEC_HANDOVER_REQUEST: u8 = 6;
const KIND_EXEC_CGROUP_NOTIFY: u8 = 7;
const KIND_EXIT_WATCH_REQUEST: u8 = 8;
const KIND_ATTACH_REQUEST: u8 = 9;
const KIND_REOPEN_LOG_REQUEST: u8 = 10;

/// 要求の種類。payload は共通で、supervisor が stop の意図を記録するかどうかだけが違う（SUP-9）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestKind {
    /// シグナルを送るだけ（将来の `kill`。意図は記録しない）。
    Signal,
    /// 明示的な stop。意図を記録してからシグナルを送る。
    Stop,
}

impl RequestKind {
    fn wire(self) -> u8 {
        match self {
            Self::Signal => KIND_SIGNAL_REQUEST,
            Self::Stop => KIND_STOP_REQUEST,
        }
    }
}

/// 応答の理由コード。サーバは値だけを返し、クライアントが固定文言へ写す（[`ControlReason::to_error`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum ControlReason {
    /// 要求を果たした（シグナルを送った・再起動を取り消した・exec 用の pidfd を添えた）。
    Ok = 0,
    /// 起動ハンドルを保持していない。
    NoHandle = 1,
    /// 要求の pid が起動ハンドルの pid と一致しない。
    PidMismatch = 2,
    /// コンテナのプロセスはすでに終了している。
    ContainerExited = 3,
    /// 期限内に送信を完了できなかった（期限後にシグナルは届かない）。
    Timeout = 4,
    /// 受け付け口が埋まっている。
    Busy = 5,
    /// 要求が不正（magic・kind・長さ・値域）。
    Malformed = 6,
    /// payload_len が上限を超えた。
    TooLarge = 7,
    /// プロトコルの版が合わない。
    UnsupportedVersion = 8,
    /// シグナルの送信が失敗した。
    SignalFailed = 9,
    /// supervisor の内部エラー。
    Internal = 10,
    /// stop の意図を記録できない（書き先が無い supervisor）。シグナルは送らない（fail-closed。SUP-9）。
    StopIntentUnavailable = 11,
    /// 再起動の取り消しの時点で、コンテナのプロセスが動いている（取り消す再起動が無い。#2440）。
    ContainerRunning = 12,
    /// exec 用の回収の見張り（ガード）が上限に達している。pidfd は渡さない（fail-closed。#2626）。
    ExecGuardExhausted = 13,
    /// この supervisor は exec 子 cgroup を回収できない（回収役が結線されていない）。pidfd は渡さない（fail-closed）。
    ExecReclaimUnavailable = 14,
    /// コンテナが stdin を開いて作られていない（`--stdin` が無い。Attach の入力を渡せない。#4075）。
    StdinNotOpen = 15,
    /// 要求の tty の別が、コンテナの入出力の構成（pty か pipe か）と合わない（#4075）。
    TtyMismatch = 16,
    /// `stdin_once` の stdin が先の Attach に渡され済みで、もう渡せない（#4075）。
    StdinClosed = 17,
    /// コンテナに CRI ログのパスが無い（開き直す対象が無い。#4652）。
    NoCriLog = 18,
    /// CRI ログを開き直せない（親の検査・symlink・別の書き手のロックなど。既存の書き込み先は変わらない。#4652）。
    LogReopenRefused = 19,
    /// CRI ログの開き直しが上の理由以外で失敗した（#4652）。
    LogReopenFailed = 20,
    /// ログの FS が `O_TMPFILE` に対応せず、開き直しを作る前に拒否した（何も作らない。再試行しても通らない。#4924）。
    LogReopenUnsupported = 21,
}

impl ControlReason {
    /// ワイヤー上の値から復元する。未知の値は `None`（クライアントは `Internal` 扱いにする）。
    pub fn from_u8(value: u8) -> Option<Self> {
        Some(match value {
            0 => Self::Ok,
            1 => Self::NoHandle,
            2 => Self::PidMismatch,
            3 => Self::ContainerExited,
            4 => Self::Timeout,
            5 => Self::Busy,
            6 => Self::Malformed,
            7 => Self::TooLarge,
            8 => Self::UnsupportedVersion,
            9 => Self::SignalFailed,
            10 => Self::Internal,
            11 => Self::StopIntentUnavailable,
            12 => Self::ContainerRunning,
            13 => Self::ExecGuardExhausted,
            14 => Self::ExecReclaimUnavailable,
            15 => Self::StdinNotOpen,
            16 => Self::TtyMismatch,
            17 => Self::StdinClosed,
            18 => Self::NoCriLog,
            19 => Self::LogReopenRefused,
            20 => Self::LogReopenFailed,
            21 => Self::LogReopenUnsupported,
            _ => return None,
        })
    }

    /// 構造化ログ用の固定語彙。
    pub fn name(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NoHandle => "no_handle",
            Self::PidMismatch => "pid_mismatch",
            Self::ContainerExited => "container_exited",
            Self::Timeout => "timeout",
            Self::Busy => "busy",
            Self::Malformed => "malformed",
            Self::TooLarge => "too_large",
            Self::UnsupportedVersion => "unsupported_version",
            Self::SignalFailed => "signal_failed",
            Self::Internal => "internal",
            Self::StopIntentUnavailable => "stop_intent_unavailable",
            Self::ContainerRunning => "container_running",
            Self::ExecGuardExhausted => "exec_guard_exhausted",
            Self::ExecReclaimUnavailable => "exec_reclaim_unavailable",
            Self::StdinNotOpen => "stdin_not_open",
            Self::TtyMismatch => "tty_mismatch",
            Self::StdinClosed => "stdin_closed",
            Self::NoCriLog => "no_cri_log",
            Self::LogReopenRefused => "log_reopen_refused",
            Self::LogReopenFailed => "log_reopen_failed",
            Self::LogReopenUnsupported => "log_reopen_unsupported",
        }
    }

    /// クライアント側の固定表: 理由コードを機械可読な構造化エラーへ写す。`Ok` は `None`。
    /// 文言はここだけで決まり、サーバが送った値や要求の内容は含めない。
    pub fn to_error(self) -> Option<TraitError> {
        let (code, message) = match self {
            Self::Ok => return None,
            Self::NoHandle => (
                ErrorCode::FailedPrecondition,
                "the supervisor holds no launched process",
            ),
            Self::PidMismatch => (
                ErrorCode::FailedPrecondition,
                "the process id does not match the launched process",
            ),
            Self::ContainerExited => (
                ErrorCode::FailedPrecondition,
                "the container process has already exited",
            ),
            Self::Timeout => (
                ErrorCode::Timeout,
                "the signal delivery did not complete within the timeout",
            ),
            Self::Busy => (
                ErrorCode::Unavailable,
                "the supervisor control channel is busy",
            ),
            Self::Malformed | Self::TooLarge => (
                ErrorCode::InvalidArgument,
                "the supervisor rejected the control request",
            ),
            Self::UnsupportedVersion => (
                ErrorCode::FailedPrecondition,
                "the supervisor control protocol version does not match",
            ),
            Self::StopIntentUnavailable => (
                ErrorCode::FailedPrecondition,
                "the supervisor cannot record the stop intent",
            ),
            Self::ContainerRunning => (
                ErrorCode::FailedPrecondition,
                "the container process is running",
            ),
            Self::ExecGuardExhausted => (
                ErrorCode::ResourceExhausted,
                "the supervisor has too many exec cgroup guards",
            ),
            Self::ExecReclaimUnavailable => (
                ErrorCode::FailedPrecondition,
                "the supervisor cannot reclaim exec cgroups",
            ),
            Self::StdinNotOpen => (
                ErrorCode::FailedPrecondition,
                "the container was not created with stdin open",
            ),
            Self::TtyMismatch => (
                ErrorCode::FailedPrecondition,
                "the requested tty mode does not match the container",
            ),
            Self::StdinClosed => (
                ErrorCode::FailedPrecondition,
                "the container stdin was already consumed by an attach",
            ),
            Self::NoCriLog => (
                ErrorCode::FailedPrecondition,
                "the container has no CRI log path",
            ),
            Self::LogReopenRefused => (
                ErrorCode::FailedPrecondition,
                "the cri log file cannot be reopened",
            ),
            Self::LogReopenFailed => (ErrorCode::Internal, "the cri log reopen failed"),
            Self::LogReopenUnsupported => (
                ErrorCode::FailedPrecondition,
                crate::logs::cri::TMPFILE_UNSUPPORTED_MESSAGE,
            ),
            Self::SignalFailed | Self::Internal => (
                ErrorCode::Internal,
                "the supervisor failed to deliver the signal",
            ),
        };
        Some(TraitError::new(code, message))
    }
}

/// 送信期限。`CLOCK_MONOTONIC` のナノ秒による絶対時刻（0 は表現できない）。
///
/// 同一ホストの別プロセス（CLI と supervisor）が同じ時計を読むので、サーバは受信の遅れを含めて残り時間を
/// 求められる（相対値だと遅れの分だけ送信期限が延びる。REPAIR-5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalDeadline(u64);

impl SignalDeadline {
    /// 絶対時刻（ナノ秒）から作る。0 は `Malformed`。
    pub fn from_nanos(ns: u64) -> Result<Self, ControlReason> {
        if ns == 0 {
            return Err(ControlReason::Malformed);
        }
        Ok(Self(ns))
    }

    /// ナノ秒（`CLOCK_MONOTONIC`）。
    pub fn as_nanos(self) -> u64 {
        self.0
    }

    /// 今から `budget` 後の絶対期限を作る（結合試験が生の frame を組むための入口。Linux のみ）。
    /// 時計を読めない・桁あふれは `Internal`。
    #[cfg(target_os = "linux")]
    pub fn from_now(budget: Duration) -> Result<Self, ControlReason> {
        let now = crate::sys::monotonic_now_ns().map_err(|_| ControlReason::Internal)?;
        let ns = u64::try_from(budget.as_nanos())
            .ok()
            .and_then(|n| now.checked_add(n))
            .ok_or(ControlReason::Internal)?;
        Self::from_nanos(ns)
    }

    /// 現在時刻 `now_ns`（同じ時計）から見た残り時間。すでに過ぎていれば `Timeout`、
    /// [`MAX_SIGNAL_BUDGET`] を超える先なら `Malformed`（無制限に長い期限を受けない）。
    pub fn remaining_from(self, now_ns: u64) -> Result<Duration, ControlReason> {
        self.remaining_within(now_ns, MAX_SIGNAL_BUDGET)
    }

    /// [`Self::remaining_from`] の上限を `max` に替えたもの（AttachRequest は [`ATTACH_ROUND_TRIP_BUDGET`]）。
    pub fn remaining_within(self, now_ns: u64, max: Duration) -> Result<Duration, ControlReason> {
        let Some(rest) = self.0.checked_sub(now_ns).filter(|r| *r > 0) else {
            return Err(ControlReason::Timeout);
        };
        let remaining = Duration::from_nanos(rest);
        if remaining > max {
            return Err(ControlReason::Malformed);
        }
        Ok(remaining)
    }
}

/// ヘッダ（kind と payload_len。magic・version は decode で検証済み）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FrameHeader {
    kind: u8,
    payload_len: u16,
}

impl FrameHeader {
    fn encode(kind: u8, payload_len: u16) -> [u8; HEADER_LEN] {
        let [m0, m1, m2, m3] = MAGIC;
        let [l0, l1] = payload_len.to_be_bytes();
        [m0, m1, m2, m3, VERSION, kind, l0, l1]
    }

    /// 受信した 8 バイトを検証して読む。magic 違いは `Malformed`、版違いは `UnsupportedVersion`、
    /// payload_len が [`MAX_PAYLOAD`] 超は `TooLarge`（payload は読まない）。
    pub fn decode(bytes: &[u8; HEADER_LEN]) -> Result<Self, ControlReason> {
        let [m0, m1, m2, m3, version, kind, l0, l1] = *bytes;
        if [m0, m1, m2, m3] != MAGIC {
            return Err(ControlReason::Malformed);
        }
        if version != VERSION {
            return Err(ControlReason::UnsupportedVersion);
        }
        let payload_len = u16::from_be_bytes([l0, l1]);
        if payload_len > MAX_PAYLOAD {
            return Err(ControlReason::TooLarge);
        }
        Ok(Self { kind, payload_len })
    }

    /// 期待する kind と payload 長に一致するか確かめる（不一致は `Malformed`）。
    fn expect(self, kind: u8, payload_len: usize) -> Result<(), ControlReason> {
        if self.kind != kind || usize::from(self.payload_len) != payload_len {
            return Err(ControlReason::Malformed);
        }
        Ok(())
    }

    /// 要求（SignalRequest・StopRequest）のヘッダとして正しいか確かめ、種類を返す（サーバが payload を読む前に呼ぶ）。
    /// それ以外の kind・payload 長の不一致は `Malformed`。
    pub fn expect_request(self) -> Result<RequestKind, ControlReason> {
        let kind = match self.kind {
            KIND_SIGNAL_REQUEST => RequestKind::Signal,
            KIND_STOP_REQUEST => RequestKind::Stop,
            _ => return Err(ControlReason::Malformed),
        };
        self.expect(kind.wire(), SIGNAL_REQUEST_PAYLOAD_LEN)?;
        Ok(kind)
    }

    /// 要求のヘッダ（SignalRequest・StopRequest・CancelRestartRequest）として正しいか確かめ、種類を返す
    /// （サーバが payload を読む前に呼ぶ。kind ごとに payload 長を照合する）。それ以外は `Malformed`。
    pub fn expect_any_request(self) -> Result<RequestHeader, ControlReason> {
        if self.kind == KIND_CANCEL_RESTART_REQUEST {
            self.expect(KIND_CANCEL_RESTART_REQUEST, CANCEL_RESTART_PAYLOAD_LEN)?;
            return Ok(RequestHeader::CancelRestart);
        }
        if self.kind == KIND_EXEC_HANDOVER_REQUEST {
            self.expect(KIND_EXEC_HANDOVER_REQUEST, EXEC_HANDOVER_PAYLOAD_LEN)?;
            return Ok(RequestHeader::ExecHandover);
        }
        if self.kind == KIND_EXIT_WATCH_REQUEST {
            self.expect(KIND_EXIT_WATCH_REQUEST, EXIT_WATCH_PAYLOAD_LEN)?;
            return Ok(RequestHeader::ExitWatch);
        }
        if self.kind == KIND_ATTACH_REQUEST {
            self.expect(KIND_ATTACH_REQUEST, ATTACH_PAYLOAD_LEN)?;
            return Ok(RequestHeader::Attach);
        }
        if self.kind == KIND_REOPEN_LOG_REQUEST {
            self.expect(KIND_REOPEN_LOG_REQUEST, REOPEN_LOG_PAYLOAD_LEN)?;
            return Ok(RequestHeader::ReopenLog);
        }
        self.expect_request().map(RequestHeader::Signal)
    }

    /// ExecCgroupNotify のヘッダとして正しいか確かめ、payload 長を返す（保持期限 8 バイト + 名前 1〜56 バイト）。
    /// kind 違い・長さ範囲外は `Malformed`。ExecHandoverRequest が成功した接続の 2 つ目の要求としてだけ読む。
    pub fn expect_exec_cgroup_notify(self) -> Result<usize, ControlReason> {
        let len = usize::from(self.payload_len);
        let min = EXEC_NOTIFY_HOLD_LEN.saturating_add(1);
        if self.kind != KIND_EXEC_CGROUP_NOTIFY || len < min {
            return Err(ControlReason::Malformed);
        }
        Ok(len)
    }

    /// Hello のヘッダとして正しいか確かめる。
    pub fn expect_hello(self) -> Result<(), ControlReason> {
        self.expect(KIND_HELLO, 0)
    }

    /// Response のヘッダとして正しいか確かめる。
    pub fn expect_response(self) -> Result<(), ControlReason> {
        self.expect(KIND_RESPONSE, RESPONSE_PAYLOAD_LEN)
    }
}

/// 検証済みの要求ヘッダの種類（[`FrameHeader::expect_any_request`]）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestHeader {
    /// SignalRequest・StopRequest（payload 13 バイト）。
    Signal(RequestKind),
    /// CancelRestartRequest（payload 8 バイト。#2440）。
    CancelRestart,
    /// ExecHandoverRequest（payload 12 バイト。#2626）。
    ExecHandover,
    /// ExitWatchRequest（payload 12 バイト。#3683）。
    ExitWatch,
    /// AttachRequest（payload 14 バイト。#4075）。
    Attach,
    /// ReopenLogRequest（payload 8 バイト。#4652）。
    ReopenLog,
}

/// Hello frame（payload なし）を encode する。
pub fn encode_hello() -> [u8; HEADER_LEN] {
    FrameHeader::encode(KIND_HELLO, 0)
}

/// 要求 frame（SignalRequest・StopRequest）。pid・signal・deadline の値域は型が保証する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalRequestFrame {
    /// 要求の種類（ヘッダの kind）。
    pub kind: RequestKind,
    /// 対象の pid（起動ハンドルの pid と一致したときだけ送る）。
    pub pid: NonZeroU32,
    /// 送るシグナル（1..=64）。
    pub signal: Signal,
    /// 送信期限（`CLOCK_MONOTONIC` の絶対時刻）。
    pub deadline: SignalDeadline,
}

impl SignalRequestFrame {
    /// 21 バイトに encode する。
    pub fn encode(&self) -> [u8; SIGNAL_REQUEST_LEN] {
        let [h0, h1, h2, h3, h4, h5, h6, h7] =
            FrameHeader::encode(self.kind.wire(), SIGNAL_REQUEST_PAYLOAD_LEN as u16);
        let [p0, p1, p2, p3] = self.pid.get().to_be_bytes();
        let [b0, b1, b2, b3, b4, b5, b6, b7] = self.deadline.as_nanos().to_be_bytes();
        [
            h0,
            h1,
            h2,
            h3,
            h4,
            h5,
            h6,
            h7,
            p0,
            p1,
            p2,
            p3,
            self.signal.as_u8(),
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
        ]
    }

    /// 検証済みヘッダ（[`FrameHeader::expect_request`] が返した `kind`）の後ろの payload 13 バイトを読む。
    /// pid 0・signal 範囲外・deadline 0 は `Malformed`。
    pub fn decode_payload(
        kind: RequestKind,
        payload: &[u8; SIGNAL_REQUEST_PAYLOAD_LEN],
    ) -> Result<Self, ControlReason> {
        let [p0, p1, p2, p3, signal, b0, b1, b2, b3, b4, b5, b6, b7] = *payload;
        let pid = NonZeroU32::new(u32::from_be_bytes([p0, p1, p2, p3]))
            .ok_or(ControlReason::Malformed)?;
        let signal = Signal::new(signal).map_err(|_| ControlReason::Malformed)?;
        let deadline =
            SignalDeadline::from_nanos(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))?;
        Ok(Self {
            kind,
            pid,
            signal,
            deadline,
        })
    }
}

/// CancelRestartRequest frame（kind 5。SUP-9・SUP-3・#2440）。期限の値域は型が保証する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CancelRestartRequestFrame {
    /// 取り消しを完了する期限（`CLOCK_MONOTONIC` の絶対時刻）。
    pub deadline: SignalDeadline,
}

impl CancelRestartRequestFrame {
    /// 16 バイトに encode する。
    pub fn encode(&self) -> [u8; CANCEL_RESTART_REQUEST_LEN] {
        let [h0, h1, h2, h3, h4, h5, h6, h7] = FrameHeader::encode(
            KIND_CANCEL_RESTART_REQUEST,
            CANCEL_RESTART_PAYLOAD_LEN as u16,
        );
        let [b0, b1, b2, b3, b4, b5, b6, b7] = self.deadline.as_nanos().to_be_bytes();
        [
            h0, h1, h2, h3, h4, h5, h6, h7, b0, b1, b2, b3, b4, b5, b6, b7,
        ]
    }

    /// 検証済みヘッダ（[`RequestHeader::CancelRestart`]）の後ろの payload 8 バイトを読む。deadline 0 は `Malformed`。
    pub fn decode_payload(
        payload: &[u8; CANCEL_RESTART_PAYLOAD_LEN],
    ) -> Result<Self, ControlReason> {
        let deadline = SignalDeadline::from_nanos(u64::from_be_bytes(*payload))?;
        Ok(Self { deadline })
    }
}

/// ReopenLogRequest frame（kind 10。CRI-2・SUP-7・#4652）。期限の値域は型が保証する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReopenLogRequestFrame {
    /// 開き直しを完了する期限（`CLOCK_MONOTONIC` の絶対時刻）。
    pub deadline: SignalDeadline,
}

impl ReopenLogRequestFrame {
    /// 16 バイトに encode する。
    pub fn encode(&self) -> [u8; REOPEN_LOG_REQUEST_LEN] {
        let [h0, h1, h2, h3, h4, h5, h6, h7] =
            FrameHeader::encode(KIND_REOPEN_LOG_REQUEST, REOPEN_LOG_PAYLOAD_LEN as u16);
        let [b0, b1, b2, b3, b4, b5, b6, b7] = self.deadline.as_nanos().to_be_bytes();
        [
            h0, h1, h2, h3, h4, h5, h6, h7, b0, b1, b2, b3, b4, b5, b6, b7,
        ]
    }

    /// 検証済みヘッダ（[`RequestHeader::ReopenLog`]）の後ろの payload 8 バイトを読む。deadline 0 は `Malformed`。
    pub fn decode_payload(payload: &[u8; REOPEN_LOG_PAYLOAD_LEN]) -> Result<Self, ControlReason> {
        let deadline = SignalDeadline::from_nanos(u64::from_be_bytes(*payload))?;
        Ok(Self { deadline })
    }
}

/// ExecHandoverRequest frame（kind 6。SUP-6・SEC-1・#2626）。pid と期限の値域は型が保証する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecHandoverRequestFrame {
    /// 対象の pid（スロットの起動ハンドルの pid と一致したときだけ pidfd を渡す）。
    pub pid: NonZeroU32,
    /// 応答を完了する期限（`CLOCK_MONOTONIC` の絶対時刻）。
    pub deadline: SignalDeadline,
}

impl ExecHandoverRequestFrame {
    /// 20 バイトに encode する。
    pub fn encode(&self) -> [u8; EXEC_HANDOVER_REQUEST_LEN] {
        let [h0, h1, h2, h3, h4, h5, h6, h7] =
            FrameHeader::encode(KIND_EXEC_HANDOVER_REQUEST, EXEC_HANDOVER_PAYLOAD_LEN as u16);
        let [p0, p1, p2, p3] = self.pid.get().to_be_bytes();
        let [b0, b1, b2, b3, b4, b5, b6, b7] = self.deadline.as_nanos().to_be_bytes();
        [
            h0, h1, h2, h3, h4, h5, h6, h7, p0, p1, p2, p3, b0, b1, b2, b3, b4, b5, b6, b7,
        ]
    }

    /// 検証済みヘッダ（[`RequestHeader::ExecHandover`]）の後ろの payload 12 バイトを読む。pid 0・deadline 0 は `Malformed`。
    pub fn decode_payload(
        payload: &[u8; EXEC_HANDOVER_PAYLOAD_LEN],
    ) -> Result<Self, ControlReason> {
        let [p0, p1, p2, p3, b0, b1, b2, b3, b4, b5, b6, b7] = *payload;
        let pid = NonZeroU32::new(u32::from_be_bytes([p0, p1, p2, p3]))
            .ok_or(ControlReason::Malformed)?;
        let deadline =
            SignalDeadline::from_nanos(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))?;
        Ok(Self { pid, deadline })
    }
}

/// ExitWatchRequest frame（kind 8。SUP-1・CRI-1・REPAIR-5・#3683）。pid と保持期限の値域は型が保証する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitWatchRequestFrame {
    /// 対象の pid（スロットの起動ハンドルの pid と一致したときだけ購読を受ける）。
    pub pid: NonZeroU32,
    /// サーバが購読の接続を預かる最長の相対時間（`1ns..=`[`MAX_EXIT_WATCH_HOLD`]）。
    hold: Duration,
}

impl ExitWatchRequestFrame {
    /// 値域を検証して作る。0 または [`MAX_EXIT_WATCH_HOLD`] 超は `Malformed`。
    pub fn new(pid: NonZeroU32, hold: Duration) -> Result<Self, ControlReason> {
        if hold.is_zero() || hold > MAX_EXIT_WATCH_HOLD {
            return Err(ControlReason::Malformed);
        }
        Ok(Self { pid, hold })
    }

    /// 保持期限。
    pub fn hold(&self) -> Duration {
        self.hold
    }

    /// 20 バイトに encode する。
    pub fn encode(&self) -> [u8; EXIT_WATCH_REQUEST_LEN] {
        let [h0, h1, h2, h3, h4, h5, h6, h7] =
            FrameHeader::encode(KIND_EXIT_WATCH_REQUEST, EXIT_WATCH_PAYLOAD_LEN as u16);
        let [p0, p1, p2, p3] = self.pid.get().to_be_bytes();
        // 上限が 60 秒なので u64 に収まる（収まらない値は new が弾いている）。
        let hold_ns = u64::try_from(self.hold.as_nanos()).unwrap_or(u64::MAX);
        let [b0, b1, b2, b3, b4, b5, b6, b7] = hold_ns.to_be_bytes();
        [
            h0, h1, h2, h3, h4, h5, h6, h7, p0, p1, p2, p3, b0, b1, b2, b3, b4, b5, b6, b7,
        ]
    }

    /// 検証済みヘッダ（[`RequestHeader::ExitWatch`]）の後ろの payload 12 バイトを読む。
    /// pid 0・hold 0・hold が上限超は `Malformed`。
    pub fn decode_payload(payload: &[u8; EXIT_WATCH_PAYLOAD_LEN]) -> Result<Self, ControlReason> {
        let [p0, p1, p2, p3, b0, b1, b2, b3, b4, b5, b6, b7] = *payload;
        let pid = NonZeroU32::new(u32::from_be_bytes([p0, p1, p2, p3]))
            .ok_or(ControlReason::Malformed)?;
        let hold = Duration::from_nanos(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]));
        Self::new(pid, hold)
    }
}

/// AttachRequest の mask（bit0 = stdin・bit1 = stdout・bit2 = stderr）。0 と予約ビットは表現できない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachMask(u8);

impl AttachMask {
    const STDIN: u8 = 0b001;
    const STDOUT: u8 = 0b010;
    const STDERR: u8 = 0b100;

    /// 3 本の指定から作る。全部 false は `Malformed`（何も受け取らない要求は無い）。
    pub fn new(stdin: bool, stdout: bool, stderr: bool) -> Result<Self, ControlReason> {
        let bits = (u8::from(stdin) * Self::STDIN)
            | (u8::from(stdout) * Self::STDOUT)
            | (u8::from(stderr) * Self::STDERR);
        Self::from_wire(bits)
    }

    /// ワイヤー上の値から復元する。0・予約ビット（bit3 以上）は `Malformed`。
    pub fn from_wire(bits: u8) -> Result<Self, ControlReason> {
        if bits == 0 || bits & !(Self::STDIN | Self::STDOUT | Self::STDERR) != 0 {
            return Err(ControlReason::Malformed);
        }
        Ok(Self(bits))
    }

    /// ワイヤー上の値。
    pub fn as_u8(self) -> u8 {
        self.0
    }

    /// 入力（stdin の書き込み端、tty では master の複製）を受け取るか。
    pub fn stdin(self) -> bool {
        self.0 & Self::STDIN != 0
    }

    /// stdout の tap を受け取るか。
    pub fn stdout(self) -> bool {
        self.0 & Self::STDOUT != 0
    }

    /// stderr の tap を受け取るか。
    pub fn stderr(self) -> bool {
        self.0 & Self::STDERR != 0
    }

    /// 成功の応答に添える fd の本数（立っているビットの数。tty でも同じ）。
    pub fn fd_count(self) -> usize {
        self.0.count_ones() as usize
    }
}

/// AttachRequest frame（kind 9。SUP-4・REPAIR-2・SEC-1・#4075）。値域は型が保証する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachRequestFrame {
    /// 対象の pid（スロットの起動ハンドルの pid と一致したときだけ fd を渡す）。
    pub pid: NonZeroU32,
    /// 受け取る fd の指定。
    mask: AttachMask,
    /// 要求側が想定する入出力の構成（true = pty）。コンテナの構成と合わなければ `TtyMismatch`。
    tty: bool,
    /// 応答を完了する期限（`CLOCK_MONOTONIC` の絶対時刻。残り [`ATTACH_ROUND_TRIP_BUDGET`] 以下）。
    pub deadline: SignalDeadline,
}

impl AttachRequestFrame {
    /// 値域を検証して作る。tty と stderr の併用は `Malformed`（tty は stdout と stderr が混ざる）。
    pub fn new(
        pid: NonZeroU32,
        mask: AttachMask,
        tty: bool,
        deadline: SignalDeadline,
    ) -> Result<Self, ControlReason> {
        if tty && mask.stderr() {
            return Err(ControlReason::Malformed);
        }
        Ok(Self {
            pid,
            mask,
            tty,
            deadline,
        })
    }

    /// fd の指定。
    pub fn mask(&self) -> AttachMask {
        self.mask
    }

    /// 要求側が想定する構成（true = pty）。
    pub fn tty(&self) -> bool {
        self.tty
    }

    /// 22 バイトに encode する。
    pub fn encode(&self) -> [u8; ATTACH_REQUEST_LEN] {
        let [h0, h1, h2, h3, h4, h5, h6, h7] =
            FrameHeader::encode(KIND_ATTACH_REQUEST, ATTACH_PAYLOAD_LEN as u16);
        let [p0, p1, p2, p3] = self.pid.get().to_be_bytes();
        let [b0, b1, b2, b3, b4, b5, b6, b7] = self.deadline.as_nanos().to_be_bytes();
        [
            h0,
            h1,
            h2,
            h3,
            h4,
            h5,
            h6,
            h7,
            p0,
            p1,
            p2,
            p3,
            self.mask.as_u8(),
            u8::from(self.tty),
            b0,
            b1,
            b2,
            b3,
            b4,
            b5,
            b6,
            b7,
        ]
    }

    /// 検証済みヘッダ（[`RequestHeader::Attach`]）の後ろの payload 14 バイトを読む。
    /// pid 0・mask の値域違反・tty が 0/1 以外・tty と stderr の併用・deadline 0 は `Malformed`。
    pub fn decode_payload(payload: &[u8; ATTACH_PAYLOAD_LEN]) -> Result<Self, ControlReason> {
        let [p0, p1, p2, p3, mask, tty, b0, b1, b2, b3, b4, b5, b6, b7] = *payload;
        let pid = NonZeroU32::new(u32::from_be_bytes([p0, p1, p2, p3]))
            .ok_or(ControlReason::Malformed)?;
        let mask = AttachMask::from_wire(mask)?;
        let tty = match tty {
            0 => false,
            1 => true,
            _ => return Err(ControlReason::Malformed),
        };
        let deadline =
            SignalDeadline::from_nanos(u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7]))?;
        Self::new(pid, mask, tty, deadline)
    }
}

/// ExecCgroupNotify の保持期限。`CLOCK_MONOTONIC` のナノ秒による絶対時刻（0 は表現できない）。
///
/// [`SignalDeadline`] と違い、上限は [`MAX_EXEC_HOLD_SECS`]（exec 全体の期限）。過ぎていれば `Timeout`、上限を超える先は
/// `Malformed`（無制限に長く見張らない。REPAIR-5）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HoldDeadline(u64);

impl HoldDeadline {
    /// 絶対時刻（ナノ秒）から作る。0 は `Malformed`。
    pub fn from_nanos(ns: u64) -> Result<Self, ControlReason> {
        if ns == 0 {
            return Err(ControlReason::Malformed);
        }
        Ok(Self(ns))
    }

    /// ナノ秒（`CLOCK_MONOTONIC`）。
    pub fn as_nanos(self) -> u64 {
        self.0
    }

    /// 現在時刻 `now_ns`（同じ時計）から見た残り時間。過ぎていれば `Timeout`、上限超は `Malformed`。
    pub fn remaining_from(self, now_ns: u64) -> Result<Duration, ControlReason> {
        let Some(rest) = self.0.checked_sub(now_ns).filter(|r| *r > 0) else {
            return Err(ControlReason::Timeout);
        };
        let remaining = Duration::from_nanos(rest);
        if remaining > Duration::from_secs(MAX_EXEC_HOLD_SECS) {
            return Err(ControlReason::Malformed);
        }
        Ok(remaining)
    }
}

/// ExecCgroupNotify の encode 結果（固定長バッファと有効長。名前の長さが可変なため）。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecCgroupNotifyBytes {
    buf: [u8; HEADER_LEN + MAX_PAYLOAD as usize],
    len: usize,
}

#[cfg(target_os = "linux")]
impl ExecCgroupNotifyBytes {
    /// 送るバイト列（ヘッダ + payload）。
    pub fn as_slice(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

/// ExecCgroupNotify frame（kind 7。SUP-6・REPAIR-5・#2626）。名前の書式と期限の値域は型が保証する。
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecCgroupNotifyFrame {
    /// 排他作成に成功した exec 子 cgroup の名前（`ExecCgroupName::new` が検証済み）。
    pub name: fandhe_container_core::exec::ExecCgroupName,
    /// この接続で見張る期限（`CLOCK_MONOTONIC` の絶対時刻。exec 全体の期限）。
    pub hold: HoldDeadline,
}

#[cfg(target_os = "linux")]
impl ExecCgroupNotifyFrame {
    /// encode する。名前が [`MAX_EXEC_CGROUP_NAME_LEN`] を超えるときは `Malformed`。
    pub fn encode(&self) -> Result<ExecCgroupNotifyBytes, ControlReason> {
        let name = self.name.as_str().as_bytes();
        if name.len() > MAX_EXEC_CGROUP_NAME_LEN {
            return Err(ControlReason::Malformed);
        }
        let payload_len = EXEC_NOTIFY_HOLD_LEN
            .checked_add(name.len())
            .and_then(|n| u16::try_from(n).ok())
            .ok_or(ControlReason::Malformed)?;
        let mut buf = [0u8; HEADER_LEN + MAX_PAYLOAD as usize];
        let head = FrameHeader::encode(KIND_EXEC_CGROUP_NOTIFY, payload_len);
        let hold = self.hold.as_nanos().to_be_bytes();
        let mut at = 0usize;
        for byte in head.iter().chain(hold.iter()).chain(name.iter()) {
            *buf.get_mut(at).ok_or(ControlReason::Malformed)? = *byte;
            at = at.checked_add(1).ok_or(ControlReason::Malformed)?;
        }
        Ok(ExecCgroupNotifyBytes { buf, len: at })
    }

    /// 検証済みヘッダ（[`FrameHeader::expect_exec_cgroup_notify`] が返した長さ）の後ろの payload を読む。
    /// 保持期限 0・名前の書式違反（`exec-` 接頭辞・`[a-z0-9-]`・長さ・非 UTF-8）は `Malformed`。
    pub fn decode_payload(payload: &[u8]) -> Result<Self, ControlReason> {
        let (hold, name) = payload
            .split_first_chunk::<EXEC_NOTIFY_HOLD_LEN>()
            .ok_or(ControlReason::Malformed)?;
        let hold = HoldDeadline::from_nanos(u64::from_be_bytes(*hold))?;
        let name = std::str::from_utf8(name).map_err(|_| ControlReason::Malformed)?;
        let name = fandhe_container_core::exec::ExecCgroupName::new(name)
            .map_err(|_| ControlReason::Malformed)?;
        Ok(Self { name, hold })
    }
}

/// Response frame。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseFrame {
    /// 理由コード（成功は [`ControlReason::Ok`]）。
    pub reason: ControlReason,
}

impl ResponseFrame {
    /// 9 バイトに encode する。
    pub fn encode(&self) -> [u8; RESPONSE_LEN] {
        let [h0, h1, h2, h3, h4, h5, h6, h7] =
            FrameHeader::encode(KIND_RESPONSE, RESPONSE_PAYLOAD_LEN as u16);
        [h0, h1, h2, h3, h4, h5, h6, h7, self.reason as u8]
    }

    /// 検証済みヘッダの後ろの payload 1 バイトを読む。未知の理由は `Internal` に倒す。
    pub fn decode_payload(payload: &[u8; RESPONSE_PAYLOAD_LEN]) -> Self {
        let [reason] = *payload;
        Self {
            reason: ControlReason::from_u8(reason).unwrap_or(ControlReason::Internal),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> SignalRequestFrame {
        SignalRequestFrame {
            kind: RequestKind::Signal,
            pid: NonZeroU32::new(4242).unwrap(),
            signal: Signal::new(15).unwrap(),
            deadline: SignalDeadline::from_nanos(1_500_000_000).unwrap(),
        }
    }

    /// REPAIR-2・SUP-1: 要求の encode は具体的な 21 バイトに一致し、decode で元に戻る。
    #[test]
    fn repair2_sup1_request_roundtrip_concrete_bytes() {
        let bytes = request().encode();
        assert_eq!(
            bytes,
            [
                b'F', b'C', b'S', b'C', 1, 2, 0, 13, // ヘッダ
                0, 0, 0x10, 0x92, // pid 4242
                15,   // signal
                0, 0, 0, 0, 0x59, 0x68, 0x2f, 0x00, // deadline 1_500_000_000ns
            ]
        );
        let (head, payload) = bytes.split_first_chunk::<HEADER_LEN>().unwrap();
        let header = FrameHeader::decode(head).unwrap();
        let kind = header.expect_request().unwrap();
        assert_eq!(kind, RequestKind::Signal);
        let payload: [u8; SIGNAL_REQUEST_PAYLOAD_LEN] = payload.try_into().unwrap();
        assert_eq!(
            SignalRequestFrame::decode_payload(kind, &payload).unwrap(),
            request()
        );
    }

    /// SUP-9・REPAIR-2: StopRequest は kind 4 で、payload は SignalRequest と同じ。具体バイトで往復する。
    #[test]
    fn sup9_repair2_stop_request_roundtrip_concrete_bytes() {
        let frame = SignalRequestFrame {
            kind: RequestKind::Stop,
            ..request()
        };
        let bytes = frame.encode();
        assert_eq!(
            bytes,
            [
                b'F', b'C', b'S', b'C', 1, 4, 0, 13, // ヘッダ
                0, 0, 0x10, 0x92, // pid 4242
                15,   // signal
                0, 0, 0, 0, 0x59, 0x68, 0x2f, 0x00, // deadline 1_500_000_000ns
            ]
        );
        let (head, payload) = bytes.split_first_chunk::<HEADER_LEN>().unwrap();
        let kind = FrameHeader::decode(head).unwrap().expect_request().unwrap();
        assert_eq!(kind, RequestKind::Stop);
        let payload: [u8; SIGNAL_REQUEST_PAYLOAD_LEN] = payload.try_into().unwrap();
        assert_eq!(
            SignalRequestFrame::decode_payload(kind, &payload).unwrap(),
            frame
        );
    }

    /// SUP-6・SEC-1・REPAIR-2・#2626: ExecHandoverRequest は kind 6・payload 12 バイトで、具体バイトで往復する。
    #[test]
    fn sup6_exec_handover_request_roundtrip_concrete_bytes() {
        let frame = ExecHandoverRequestFrame {
            pid: NonZeroU32::new(4242).unwrap(),
            deadline: SignalDeadline::from_nanos(1_500_000_000).unwrap(),
        };
        let bytes = frame.encode();
        assert_eq!(
            bytes,
            [
                b'F', b'C', b'S', b'C', 1, 6, 0, 12, // ヘッダ
                0, 0, 0x10, 0x92, // pid 4242
                0, 0, 0, 0, 0x59, 0x68, 0x2f, 0x00, // deadline 1_500_000_000ns
            ]
        );
        let (head, payload) = bytes.split_first_chunk::<HEADER_LEN>().unwrap();
        assert_eq!(
            FrameHeader::decode(head).unwrap().expect_any_request(),
            Ok(RequestHeader::ExecHandover)
        );
        let payload: [u8; EXEC_HANDOVER_PAYLOAD_LEN] = payload.try_into().unwrap();
        assert_eq!(
            ExecHandoverRequestFrame::decode_payload(&payload).unwrap(),
            frame
        );
        // pid 0・deadline 0 は表現できない。
        let mut zero_pid = payload;
        zero_pid[..4].copy_from_slice(&[0; 4]);
        assert_eq!(
            ExecHandoverRequestFrame::decode_payload(&zero_pid),
            Err(ControlReason::Malformed)
        );
        let mut zero_deadline = payload;
        zero_deadline[4..].copy_from_slice(&[0; 8]);
        assert_eq!(
            ExecHandoverRequestFrame::decode_payload(&zero_deadline),
            Err(ControlReason::Malformed)
        );
    }

    /// SUP-6・#2626: kind 6 は payload 12 だけを受ける。`expect_request`（kind 2・4 用）は kind 6 を拒否する。
    #[test]
    fn sup6_exec_handover_header_checks_payload_len() {
        let h = |kind: u8, len: u8| {
            FrameHeader::decode(&[b'F', b'C', b'S', b'C', 1, kind, 0, len]).unwrap()
        };
        assert_eq!(
            h(6, 12).expect_any_request(),
            Ok(RequestHeader::ExecHandover)
        );
        for len in [0u8, 8, 11, 13, 21] {
            assert_eq!(
                h(6, len).expect_any_request(),
                Err(ControlReason::Malformed),
                "len {len}"
            );
        }
        assert_eq!(h(6, 12).expect_request(), Err(ControlReason::Malformed));
        assert_eq!(h(7, 12).expect_any_request(), Err(ControlReason::Malformed));
    }

    /// SUP-9: 要求として受けるのは kind 2・4 だけ。1・3・5 以上は `Malformed`（kind 5・6 は `expect_any_request` だけが受ける）。
    #[test]
    fn sup9_expect_request_rejects_other_kinds() {
        for kind in [0u8, 1, 3, 5, 6, 255] {
            let head = [b'F', b'C', b'S', b'C', 1, kind, 0, 13];
            assert_eq!(
                FrameHeader::decode(&head).unwrap().expect_request(),
                Err(ControlReason::Malformed),
                "kind {kind}"
            );
        }
        let head = [b'F', b'C', b'S', b'C', 1, 4, 0, 12];
        assert_eq!(
            FrameHeader::decode(&head).unwrap().expect_request(),
            Err(ControlReason::Malformed)
        );
    }

    /// SUP-9・SUP-3・REPAIR-2・#2440: CancelRestartRequest は kind 5・payload 8 バイトで、具体バイトで往復する。
    #[test]
    fn sup9_sup3_cancel_restart_request_roundtrip_concrete_bytes() {
        let frame = CancelRestartRequestFrame {
            deadline: SignalDeadline::from_nanos(1_500_000_000).unwrap(),
        };
        let bytes = frame.encode();
        assert_eq!(
            bytes,
            [
                b'F', b'C', b'S', b'C', 1, 5, 0, 8, // ヘッダ
                0, 0, 0, 0, 0x59, 0x68, 0x2f, 0x00, // deadline 1_500_000_000ns
            ]
        );
        let (head, payload) = bytes.split_first_chunk::<HEADER_LEN>().unwrap();
        let header = FrameHeader::decode(head).unwrap();
        assert_eq!(
            header.expect_any_request(),
            Ok(RequestHeader::CancelRestart)
        );
        let payload: [u8; CANCEL_RESTART_PAYLOAD_LEN] = payload.try_into().unwrap();
        assert_eq!(
            CancelRestartRequestFrame::decode_payload(&payload).unwrap(),
            frame
        );
        assert_eq!(
            CancelRestartRequestFrame::decode_payload(&[0; CANCEL_RESTART_PAYLOAD_LEN]),
            Err(ControlReason::Malformed)
        );
    }

    /// SUP-9・#2440: kind ごとに payload 長を照合する（kind 5 は 8 だけ。kind 2・4 は従来どおり 13 だけ）。
    #[test]
    fn sup9_expect_any_request_checks_payload_len_per_kind() {
        let h = |kind: u8, len: u8| {
            FrameHeader::decode(&[b'F', b'C', b'S', b'C', 1, kind, 0, len]).unwrap()
        };
        assert_eq!(
            h(2, 13).expect_any_request(),
            Ok(RequestHeader::Signal(RequestKind::Signal))
        );
        assert_eq!(
            h(4, 13).expect_any_request(),
            Ok(RequestHeader::Signal(RequestKind::Stop))
        );
        assert_eq!(
            h(5, 8).expect_any_request(),
            Ok(RequestHeader::CancelRestart)
        );
        for (kind, len) in [(5u8, 13u8), (5, 0), (5, 9), (2, 8), (4, 8), (1, 0), (3, 1)] {
            assert_eq!(
                h(kind, len).expect_any_request(),
                Err(ControlReason::Malformed),
                "kind {kind} len {len}"
            );
        }
    }

    /// SUP-9・#2440: `ContainerRunning` の値・語彙・固定文言。
    #[test]
    fn sup9_container_running_reason() {
        assert_eq!(
            ControlReason::from_u8(12),
            Some(ControlReason::ContainerRunning)
        );
        assert_eq!(ControlReason::ContainerRunning.name(), "container_running");
        let e = ControlReason::ContainerRunning.to_error().unwrap();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.message(), "the container process is running");
    }

    /// SUP-9: 新しい理由コードの値・語彙・固定文言。
    #[test]
    fn sup9_stop_intent_unavailable_reason() {
        assert_eq!(
            ControlReason::from_u8(11),
            Some(ControlReason::StopIntentUnavailable)
        );
        assert_eq!(
            ControlReason::StopIntentUnavailable.name(),
            "stop_intent_unavailable"
        );
        let e = ControlReason::StopIntentUnavailable.to_error().unwrap();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.message(), "the supervisor cannot record the stop intent");
    }

    #[test]
    fn repair2_sup1_hello_and_response_concrete_bytes() {
        assert_eq!(encode_hello(), [b'F', b'C', b'S', b'C', 1, 1, 0, 0]);
        let resp = ResponseFrame {
            reason: ControlReason::PidMismatch,
        };
        assert_eq!(resp.encode(), [b'F', b'C', b'S', b'C', 1, 3, 0, 1, 2]);
        assert_eq!(ResponseFrame::decode_payload(&[2]), resp);
        // 未知の理由は Internal に倒す。
        assert_eq!(
            ResponseFrame::decode_payload(&[200]).reason,
            ControlReason::Internal
        );
    }

    /// SEC-1・REPAIR-2: ヘッダの拒否（magic・version・長さ上限・kind・長さ不一致）。
    #[test]
    fn sec1_repair2_header_rejections() {
        let good = request().encode();
        let mut head: [u8; HEADER_LEN] = good.first_chunk::<HEADER_LEN>().copied().unwrap();
        assert!(FrameHeader::decode(&head).is_ok());

        let mut bad = head;
        bad[0] = b'X';
        assert_eq!(FrameHeader::decode(&bad), Err(ControlReason::Malformed));

        let mut bad = head;
        bad[4] = 2;
        assert_eq!(
            FrameHeader::decode(&bad),
            Err(ControlReason::UnsupportedVersion)
        );

        // payload_len = 4096 は payload を読まずに TooLarge。
        let mut bad = head;
        bad[6] = 0x10;
        bad[7] = 0x00;
        assert_eq!(FrameHeader::decode(&bad), Err(ControlReason::TooLarge));

        // 上限ちょうど（64）は通るが、SignalRequest の 9 とは一致しない。
        let mut edge = head;
        edge[6] = 0;
        edge[7] = 64;
        assert!(
            FrameHeader::decode(&edge)
                .unwrap()
                .expect_request()
                .is_err()
        );

        // len = 8 は Malformed。
        head[7] = 8;
        assert_eq!(
            FrameHeader::decode(&head).unwrap().expect_request(),
            Err(ControlReason::Malformed)
        );

        // kind 違い（Hello を要求として受けた）。
        let hello = encode_hello();
        assert_eq!(
            FrameHeader::decode(&hello).unwrap().expect_request(),
            Err(ControlReason::Malformed)
        );
        FrameHeader::decode(&hello).unwrap().expect_hello().unwrap();
    }

    /// SEC-1・REPAIR-2: payload の値域（pid 0・signal 0 / 65・deadline 0）は型で表現できない。
    #[test]
    fn sec1_repair2_payload_range_rejections() {
        let p = |pid: u32, sig: u8, ns: u64| {
            let [a, b, c, d] = pid.to_be_bytes();
            let [e, f, g, h, i, j, k, l] = ns.to_be_bytes();
            [a, b, c, d, sig, e, f, g, h, i, j, k, l]
        };
        assert!(SignalRequestFrame::decode_payload(RequestKind::Signal, &p(1, 9, 1)).is_ok());
        assert!(
            SignalRequestFrame::decode_payload(RequestKind::Signal, &p(1, 64, u64::MAX)).is_ok()
        );
        for bad in [p(0, 9, 100), p(1, 0, 100), p(1, 65, 100), p(1, 9, 0)] {
            assert_eq!(
                SignalRequestFrame::decode_payload(RequestKind::Signal, &bad),
                Err(ControlReason::Malformed)
            );
        }
        assert!(SignalDeadline::from_nanos(0).is_err());
    }

    /// REPAIR-5: 残り時間は絶対期限から受信側の現在時刻で数える（受信の遅れの分だけ縮む）。
    /// 過去・現在は Timeout、上限超は Malformed。
    #[test]
    fn repair5_deadline_remaining_shrinks_with_receive_delay() {
        let d = SignalDeadline::from_nanos(1_000_000_000 + 80_000_000).unwrap();
        // 受信が遅れず 1_000_000_000ns 時点なら 80ms。
        assert_eq!(
            d.remaining_from(1_000_000_000),
            Ok(Duration::from_millis(80))
        );
        // 100ms 遅れて 1_100_000_000ns 時点で読めば期限切れ（延長されない）。
        assert_eq!(d.remaining_from(1_100_000_000), Err(ControlReason::Timeout));
        assert_eq!(d.remaining_from(1_080_000_000), Err(ControlReason::Timeout));
        let far = SignalDeadline::from_nanos(11_000_000_001).unwrap();
        assert_eq!(far.remaining_from(1), Err(ControlReason::Malformed));
        assert_eq!(far.remaining_from(1_000_000_001), Ok(MAX_SIGNAL_BUDGET));
    }

    /// SUP-6・REPAIR-2・REPAIR-5・#2626: ExecCgroupNotify は kind 7・payload = 保持期限 8 バイト + 名前で、具体バイトで往復する。
    #[cfg(target_os = "linux")]
    #[test]
    fn sup6_exec_cgroup_notify_roundtrip_concrete_bytes() {
        let frame = ExecCgroupNotifyFrame {
            name: fandhe_container_core::exec::ExecCgroupName::new("exec-4242-0").unwrap(),
            hold: HoldDeadline::from_nanos(1_500_000_000).unwrap(),
        };
        let bytes = frame.encode().unwrap();
        assert_eq!(
            bytes.as_slice(),
            [
                b'F', b'C', b'S', b'C', 1, 7, 0, 19, // ヘッダ（payload 8 + 11）
                0, 0, 0, 0, 0x59, 0x68, 0x2f, 0x00, // hold 1_500_000_000ns
                b'e', b'x', b'e', b'c', b'-', b'4', b'2', b'4', b'2', b'-', b'0',
            ]
        );
        let (head, payload) = bytes.as_slice().split_first_chunk::<HEADER_LEN>().unwrap();
        let len = FrameHeader::decode(head)
            .unwrap()
            .expect_exec_cgroup_notify()
            .unwrap();
        assert_eq!(len, 19);
        assert_eq!(
            ExecCgroupNotifyFrame::decode_payload(payload).unwrap(),
            frame
        );
    }

    /// SEC-1・REPAIR-2・#2626: 不正な名前・保持期限 0・短すぎる payload・別 kind は `Malformed`（名前は書式検証を通ったものだけ）。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_exec_cgroup_notify_rejections() {
        let hold = 5u64.to_be_bytes();
        let with = |name: &[u8]| {
            let mut v = hold.to_vec();
            v.extend_from_slice(name);
            v
        };
        for bad in [
            &b"Exec-1"[..],
            b"fc-abc",
            b"exec-",
            b"exec-a_b",
            b"exec-../x",
            b"exec-\xff",
            b"",
        ] {
            assert_eq!(
                ExecCgroupNotifyFrame::decode_payload(&with(bad)),
                Err(ControlReason::Malformed),
                "{bad:?}"
            );
        }
        assert_eq!(
            ExecCgroupNotifyFrame::decode_payload(&[0; 8]),
            Err(ControlReason::Malformed)
        );
        let mut zero_hold = vec![0u8; 8];
        zero_hold.extend_from_slice(b"exec-1-1");
        assert_eq!(
            ExecCgroupNotifyFrame::decode_payload(&zero_hold),
            Err(ControlReason::Malformed)
        );
        let h = |kind: u8, len: u8| {
            FrameHeader::decode(&[b'F', b'C', b'S', b'C', 1, kind, 0, len]).unwrap()
        };
        assert_eq!(h(7, 9).expect_exec_cgroup_notify(), Ok(9));
        assert_eq!(h(7, 64).expect_exec_cgroup_notify(), Ok(64));
        for (kind, len) in [(7u8, 8u8), (7, 0), (6, 20), (2, 13), (5, 9)] {
            assert_eq!(
                h(kind, len).expect_exec_cgroup_notify(),
                Err(ControlReason::Malformed),
                "kind {kind} len {len}"
            );
        }
        // 最初の要求としては受けない（ExecHandover が成功した接続の 2 つ目の要求だけ）。
        assert_eq!(h(7, 19).expect_any_request(), Err(ControlReason::Malformed));
    }

    /// REPAIR-2・#2626: 名前が 56 バイトを超える通知は encode できない（payload 上限 64 を超える frame を作らない）。
    #[cfg(target_os = "linux")]
    #[test]
    fn repair2_exec_cgroup_notify_name_length_bound() {
        let ok = format!("exec-{}", "1".repeat(MAX_EXEC_CGROUP_NAME_LEN - 5));
        let name = fandhe_container_core::exec::ExecCgroupName::new(&ok).unwrap();
        let frame = ExecCgroupNotifyFrame {
            name,
            hold: HoldDeadline::from_nanos(1).unwrap(),
        };
        assert_eq!(frame.encode().unwrap().as_slice().len(), HEADER_LEN + 64);
        let long = format!("exec-{}", "1".repeat(MAX_EXEC_CGROUP_NAME_LEN - 4));
        let name = fandhe_container_core::exec::ExecCgroupName::new(&long).unwrap();
        let frame = ExecCgroupNotifyFrame {
            name,
            hold: HoldDeadline::from_nanos(1).unwrap(),
        };
        assert_eq!(frame.encode(), Err(ControlReason::Malformed));
    }

    /// REPAIR-5・#2626: 保持期限は exec 全体の期限（最大 3600 秒）まで。過去は Timeout、上限超は Malformed。
    #[test]
    fn repair5_hold_deadline_cap_is_exec_timeout_limit() {
        assert_eq!(MAX_EXEC_HOLD_SECS, 3600);
        let d = HoldDeadline::from_nanos(3_600_000_000_000 + 1).unwrap();
        assert_eq!(d.remaining_from(1), Ok(Duration::from_secs(3600)));
        assert_eq!(d.remaining_from(0), Err(ControlReason::Malformed));
        assert_eq!(d.remaining_from(d.as_nanos()), Err(ControlReason::Timeout));
        assert!(HoldDeadline::from_nanos(0).is_err());
    }

    /// SUP-6・#2626: 新しい理由コードの値・語彙・固定文言・エラーコード。
    #[test]
    fn sup6_exec_guard_reasons() {
        assert_eq!(
            ControlReason::from_u8(13),
            Some(ControlReason::ExecGuardExhausted)
        );
        assert_eq!(
            ControlReason::ExecGuardExhausted.name(),
            "exec_guard_exhausted"
        );
        let e = ControlReason::ExecGuardExhausted.to_error().unwrap();
        assert_eq!(e.code(), ErrorCode::ResourceExhausted);
        assert_eq!(
            e.message(),
            "the supervisor has too many exec cgroup guards"
        );
        assert_eq!(
            ControlReason::from_u8(14),
            Some(ControlReason::ExecReclaimUnavailable)
        );
        let e = ControlReason::ExecReclaimUnavailable.to_error().unwrap();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.message(), "the supervisor cannot reclaim exec cgroups");
    }

    /// SUP-1・SEC-1: 理由コード → 構造化エラーの固定表（文言は入力に依存しない）。
    #[test]
    fn sup1_sec1_reason_to_error_table() {
        assert!(ControlReason::Ok.to_error().is_none());
        let e = ControlReason::PidMismatch.to_error().unwrap();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "the process id does not match the launched process"
        );
        assert_eq!(
            ControlReason::Timeout.to_error().unwrap().code(),
            ErrorCode::Timeout
        );
        assert_eq!(
            ControlReason::TooLarge.to_error().unwrap().code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            ControlReason::Busy.to_error().unwrap().code(),
            ErrorCode::Unavailable
        );
        assert_eq!(
            ControlReason::SignalFailed.to_error().unwrap().code(),
            ErrorCode::Internal
        );
    }
    /// SUP-1・CRI-1・REPAIR-2・#3683: ExitWatchRequest は kind 8・payload 12 バイトで、具体バイトで往復する。
    #[test]
    fn sup1_3683_exit_watch_request_roundtrip_concrete_bytes() {
        let frame =
            ExitWatchRequestFrame::new(NonZeroU32::new(4242).unwrap(), Duration::from_millis(1500))
                .unwrap();
        let bytes = frame.encode();
        assert_eq!(
            bytes,
            [
                b'F', b'C', b'S', b'C', 1, 8, 0, 12, // ヘッダ
                0, 0, 0x10, 0x92, // pid 4242
                0, 0, 0, 0, 0x59, 0x68, 0x2f, 0x00, // hold 1_500_000_000ns
            ]
        );
        let (head, payload) = bytes.split_first_chunk::<HEADER_LEN>().unwrap();
        assert_eq!(
            FrameHeader::decode(head).unwrap().expect_any_request(),
            Ok(RequestHeader::ExitWatch)
        );
        let payload: [u8; EXIT_WATCH_PAYLOAD_LEN] = payload.try_into().unwrap();
        assert_eq!(
            ExitWatchRequestFrame::decode_payload(&payload).unwrap(),
            frame
        );
    }

    /// REPAIR-2・REPAIR-5・#3683: pid 0・hold 0・上限超は表現できない。上限ちょうどは受ける。
    #[test]
    fn repair5_3683_exit_watch_rejects_out_of_range_values() {
        let pid = NonZeroU32::new(1).unwrap();
        assert_eq!(
            ExitWatchRequestFrame::new(pid, Duration::ZERO),
            Err(ControlReason::Malformed)
        );
        assert_eq!(
            ExitWatchRequestFrame::new(pid, MAX_EXIT_WATCH_HOLD + Duration::from_nanos(1)),
            Err(ControlReason::Malformed)
        );
        assert!(ExitWatchRequestFrame::new(pid, MAX_EXIT_WATCH_HOLD).is_ok());
        let ok = ExitWatchRequestFrame::new(pid, Duration::from_secs(1)).unwrap();
        let bytes = ok.encode();
        let mut payload: [u8; EXIT_WATCH_PAYLOAD_LEN] =
            bytes.split_at(HEADER_LEN).1.try_into().unwrap();
        // 生の frame の hold が上限超・0 のとき decode は拒否する。
        payload[4..].copy_from_slice(&61_000_000_000u64.to_be_bytes());
        assert_eq!(
            ExitWatchRequestFrame::decode_payload(&payload),
            Err(ControlReason::Malformed)
        );
        payload[4..].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(
            ExitWatchRequestFrame::decode_payload(&payload),
            Err(ControlReason::Malformed)
        );
        payload[..4].copy_from_slice(&0u32.to_be_bytes());
        payload[4..].copy_from_slice(&1u64.to_be_bytes());
        assert_eq!(
            ExitWatchRequestFrame::decode_payload(&payload),
            Err(ControlReason::Malformed)
        );
    }

    /// REPAIR-2・#3683: kind 8 は payload 12 だけを受ける。
    #[test]
    fn repair2_3683_exit_watch_header_checks_payload_len() {
        let h = |kind: u8, len: u8| {
            FrameHeader::decode(&[b'F', b'C', b'S', b'C', 1, kind, 0, len]).unwrap()
        };
        assert_eq!(h(8, 12).expect_any_request(), Ok(RequestHeader::ExitWatch));
        for len in [0u8, 8, 11, 13, 21] {
            assert_eq!(
                h(8, len).expect_any_request(),
                Err(ControlReason::Malformed),
                "len {len}"
            );
        }
        assert_eq!(h(8, 12).expect_request(), Err(ControlReason::Malformed));
    }

    /// CRI-2・SUP-7・#4652: ReopenLogRequest は kind 10・payload 8 バイトで、具体バイトで往復し、他の長さを拒否する。
    #[test]
    fn cri2_4652_reopen_log_frame_roundtrips_exact_bytes() {
        let frame = ReopenLogRequestFrame {
            deadline: SignalDeadline::from_nanos(0x0102_0304_0506_0708).unwrap(),
        };
        let bytes = frame.encode();
        assert_eq!(
            bytes,
            [b'F', b'C', b'S', b'C', 1, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(REOPEN_LOG_REQUEST_LEN, 16);
        let header = FrameHeader::decode(bytes[..HEADER_LEN].try_into().unwrap()).unwrap();
        assert_eq!(header.expect_any_request(), Ok(RequestHeader::ReopenLog));
        let payload: [u8; REOPEN_LOG_PAYLOAD_LEN] = bytes[HEADER_LEN..].try_into().unwrap();
        assert_eq!(ReopenLogRequestFrame::decode_payload(&payload), Ok(frame));
        assert_eq!(
            ReopenLogRequestFrame::decode_payload(&[0; REOPEN_LOG_PAYLOAD_LEN]),
            Err(ControlReason::Malformed)
        );
        for len in [0u8, 7, 9, 12] {
            let h = FrameHeader::decode(&[b'F', b'C', b'S', b'C', 1, 10, 0, len]).unwrap();
            assert_eq!(
                h.expect_any_request(),
                Err(ControlReason::Malformed),
                "len {len}"
            );
        }
    }

    /// #4652: 新しい理由コードのワイヤー値・固定文言・エラー code。
    #[test]
    fn cri2_4652_reopen_reasons_map_to_fixed_errors() {
        for (wire, reason, code, msg) in [
            (
                18u8,
                ControlReason::NoCriLog,
                ErrorCode::FailedPrecondition,
                "the container has no CRI log path",
            ),
            (
                19,
                ControlReason::LogReopenRefused,
                ErrorCode::FailedPrecondition,
                "the cri log file cannot be reopened",
            ),
            (
                20,
                ControlReason::LogReopenFailed,
                ErrorCode::Internal,
                "the cri log reopen failed",
            ),
            (
                21,
                ControlReason::LogReopenUnsupported,
                ErrorCode::FailedPrecondition,
                "cri log reopen requires O_TMPFILE and RENAME_NOREPLACE support on the log filesystem",
            ),
        ] {
            assert_eq!(ControlReason::from_u8(wire), Some(reason));
            assert_eq!(reason as u8, wire);
            let e = reason.to_error().unwrap();
            assert_eq!((e.code(), e.message()), (code, msg));
        }
    }

    fn attach_frame(mask: u8, tty: bool) -> AttachRequestFrame {
        AttachRequestFrame::new(
            NonZeroU32::new(4242).unwrap(),
            AttachMask::from_wire(mask).unwrap(),
            tty,
            SignalDeadline::from_nanos(1_500_000_000).unwrap(),
        )
        .unwrap()
    }

    /// SUP-4・REPAIR-2・#4075: AttachRequest は kind 9・payload 14 バイトで、具体バイトで往復する。
    #[test]
    fn sup4_repair2_4075_attach_request_roundtrip_concrete_bytes() {
        let frame = attach_frame(0b011, false);
        let bytes = frame.encode();
        assert_eq!(
            bytes,
            [
                b'F', b'C', b'S', b'C', 1, 9, 0, 14, // ヘッダ
                0, 0, 0x10, 0x92, // pid 4242
                0b011, 0, // mask（stdin + stdout）・tty なし
                0, 0, 0, 0, 0x59, 0x68, 0x2f, 0x00, // deadline 1_500_000_000ns
            ]
        );
        let (head, payload) = bytes.split_first_chunk::<HEADER_LEN>().unwrap();
        let header = FrameHeader::decode(head).unwrap();
        assert_eq!(header.expect_any_request(), Ok(RequestHeader::Attach));
        let payload: [u8; ATTACH_PAYLOAD_LEN] = payload.try_into().unwrap();
        assert_eq!(AttachRequestFrame::decode_payload(&payload).unwrap(), frame);
        assert_eq!(ATTACH_REQUEST_LEN, 22);
    }

    /// REPAIR-2・#4075: pid 0・mask の値域違反・tty の値・tty と stderr の併用・deadline 0 は `Malformed`。
    #[test]
    fn sup4_repair2_4075_attach_rejects_out_of_range_values() {
        let good = attach_frame(0b011, false).encode();
        let payload = |edit: &dyn Fn(&mut [u8; ATTACH_PAYLOAD_LEN])| {
            let mut p: [u8; ATTACH_PAYLOAD_LEN] = good[HEADER_LEN..].try_into().unwrap();
            edit(&mut p);
            AttachRequestFrame::decode_payload(&p)
        };
        assert_eq!(payload(&|_| {}), Ok(attach_frame(0b011, false)));
        assert_eq!(
            payload(&|p| p[..4].copy_from_slice(&0u32.to_be_bytes())),
            Err(ControlReason::Malformed)
        );
        for bad in [0u8, 0b1000, 0b1000_0001, 0xff] {
            assert_eq!(
                payload(&|p| p[4] = bad),
                Err(ControlReason::Malformed),
                "mask {bad:#b}"
            );
        }
        assert_eq!(payload(&|p| p[5] = 2), Err(ControlReason::Malformed));
        // tty = 1 に stderr のビット。
        assert_eq!(
            payload(&|p| {
                p[4] = 0b110;
                p[5] = 1;
            }),
            Err(ControlReason::Malformed)
        );
        assert_eq!(
            payload(&|p| {
                p[4] = 0b011;
                p[5] = 1;
            }),
            Ok(attach_frame(0b011, true))
        );
        assert_eq!(
            payload(&|p| p[6..].copy_from_slice(&0u64.to_be_bytes())),
            Err(ControlReason::Malformed)
        );
    }

    /// REPAIR-2・#4075: kind 9 は payload 14 だけを受け、未知の kind 10 は `Malformed`（古い supervisor の kind 9 と同じ）。
    #[test]
    fn sup4_repair2_4075_attach_header_checks_payload_len_and_unknown_kind() {
        let h = |kind: u8, len: u8| {
            FrameHeader::decode(&[b'F', b'C', b'S', b'C', 1, kind, 0, len]).unwrap()
        };
        assert_eq!(h(9, 14).expect_any_request(), Ok(RequestHeader::Attach));
        for len in [0u8, 12, 13, 15, 22] {
            assert_eq!(
                h(9, len).expect_any_request(),
                Err(ControlReason::Malformed),
                "len {len}"
            );
        }
        assert_eq!(
            h(10, 14).expect_any_request(),
            Err(ControlReason::Malformed)
        );
        assert_eq!(h(9, 14).expect_request(), Err(ControlReason::Malformed));
    }

    /// #4075: mask の各ビット・fd 本数の具体値。
    #[test]
    fn sup4_4075_attach_mask_bits_and_fd_count() {
        let m = AttachMask::new(true, false, true).unwrap();
        assert_eq!(m.as_u8(), 0b101);
        assert!(m.stdin() && !m.stdout() && m.stderr());
        assert_eq!(m.fd_count(), 2);
        assert_eq!(
            AttachMask::from_wire(0b111).unwrap().fd_count(),
            ATTACH_MAX_FDS
        );
        assert_eq!(
            AttachMask::new(false, false, false),
            Err(ControlReason::Malformed)
        );
    }

    /// REPAIR-5・#4075: 往復の上限は 5 秒で、残りが 5 秒を超える期限は `Malformed`、過ぎていれば `Timeout`。
    #[test]
    fn repair5_4075_attach_budget_is_five_seconds() {
        assert_eq!(ATTACH_ROUND_TRIP_BUDGET, Duration::from_secs(5));
        let d = SignalDeadline::from_nanos(10_000_000_000).unwrap();
        assert_eq!(
            d.remaining_within(5_000_000_000, ATTACH_ROUND_TRIP_BUDGET),
            Ok(Duration::from_secs(5))
        );
        assert_eq!(
            d.remaining_within(4_999_999_999, ATTACH_ROUND_TRIP_BUDGET),
            Err(ControlReason::Malformed)
        );
        assert_eq!(
            d.remaining_within(10_000_000_000, ATTACH_ROUND_TRIP_BUDGET),
            Err(ControlReason::Timeout)
        );
    }

    /// #4075: 理由コード 15〜17 の往復・固定名・固定文。
    #[test]
    fn sup4_4075_attach_reasons_roundtrip() {
        for (v, reason, name, msg) in [
            (
                15u8,
                ControlReason::StdinNotOpen,
                "stdin_not_open",
                "the container was not created with stdin open",
            ),
            (
                16,
                ControlReason::TtyMismatch,
                "tty_mismatch",
                "the requested tty mode does not match the container",
            ),
            (
                17,
                ControlReason::StdinClosed,
                "stdin_closed",
                "the container stdin was already consumed by an attach",
            ),
        ] {
            assert_eq!(ControlReason::from_u8(v), Some(reason));
            assert_eq!(reason as u8, v);
            assert_eq!(reason.name(), name);
            let e = reason.to_error().unwrap();
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), msg);
        }
        assert_eq!(ControlReason::from_u8(22), None);
    }
}

//! plugin 境界の UDS 転送層（PLUG-2・TASK-107.4・TASK-107.5・MS-3）。
//!
//! core 側が plugin からの接続を待ち受ける `UdsListener`（core の `plugin_backend`）と、accept / connect で得た検証済み 1
//! 接続を表す `UdsStream`（`UdsStream::connect` は plugin 側が使う）を提供する。フレーム符号化は本型の `Read` / `Write`
//! の上に載る。契約の詳細は各関数・型の doc。
//!
//! - 配置ディレクトリ（PLUG-12）: bind 前に検証する（symlink でない・自 UID 所有・group / other の権限なし＝0700
//!   相当）。bind・0600 化・Drop 時の削除は検証済み fd 基準で、パスを再解決しない。同一 UID
//!   による差し替えは脅威モデル外。
//! - [`UdsListener::path`] は検証済みディレクトリの解決後パス＋ socket 名。公開パスと bind パスが `sun_path`（Linux
//!   108・macOS 104 バイト）に収まらなければ `InvalidArgument`。
//! - peer 認証（PLUG-12・SEC-4・TASK-124.5）: accept / connect が peer credential を検証し、自 UID
//!   以外は切断する（fail-closed）。拒否は 1 件ごとに `PeerAuthObserver`（必須引数）へ監査通知する。起動経路
//!   `accept_peer_pid` は拒否の合算が [`UDS_ACCEPT_PEER_REJECTION_LIMIT`] を超えたら `PermissionDenied`（取得失敗は即エラー）
//!   。
//! - 期限（REPAIR-5・TASK-107.6）: 受け付けた接続には既定の read / write 期限を付け、フレーム単位は [`RpcTimeout`]
//!   の合計期限で打ち切る（期限切れ `Timeout`・相手切断 `Unavailable`・チェックサム不一致 `DataLoss`）。
//!   途中でエラーになった接続は以後使用不可で、呼び出し側が再接続する。
//! - 未実装（REPAIR-3）: gRPC は TASK-108。要求 ID と応答 ID の対応づけは core の `plugin_backend::RuntimeRpcSession`
//!   が受け持ち、ACK 専用のワイヤー種別は行わない。非 unix の `bind` は `Unimplemented`（WIN-1）。既存パスの lstat
//!   検証と stale 再 bind は `bind` の doc（TASK-123.2）。

use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::audit::PeerAuthObserver;
use crate::error::{PluginError, PluginErrorCode};
use crate::frame::Frame;
use crate::peer_backoff::{BackoffObserver, PeerRejectBackoff};

/// `accept` の期限の上限。これを超える指定は `InvalidArgument`（REPAIR-5）。
/// 接続待ち（`connect`）は [`UDS_CONNECT_TIMEOUT_MAX`]、フレーム待ちは [`RpcTimeout`] が別に持つ。
pub const UDS_ACCEPT_TIMEOUT_MAX: Duration = Duration::from_secs(600);

/// 起動経路の受付（`accept_peer_pid`）が、拒否した接続を切断して待ち受けを続ける回数の上限
/// （PLUG-12・PLUG-7・SEC-4・REPAIR-5。#1861）。
///
/// 続ける拒否は peer UID 不一致と peer pid 不一致の合算で数え、取得失敗（UID・pid）は数えず即エラーにする。
/// 拒否が本上限を超えた時点（上限 + 1 件目）で、その接続を切断して監査通知を済ませた後
/// `PermissionDenied` で打ち切る。1 回の受付で出る監査イベントは最大でも上限 + 1 件。
/// 値の制約: 既存試験の pid 不一致の件数より十分大きく、listen backlog（128）と監査枠
/// （`PEER_AUTH_AUDIT_LOG_CAPACITY` の 256）を下回ること。
///
/// # 上限で打ち切ることは仕様上の許容（#2252 P2-1・PLUG-12・REPAIR-5）
///
/// 同一 UID のプロセスが上限 + 1 回 connect すれば、起動（都度起動・常駐の起動）を `PermissionDenied` で
/// 失敗させられる。これは既知の挙動で、次の理由により許容する（期限まで受け続ける案は採らない）。
///
/// - socket の配置ディレクトリは 0700 の自 UID 所有のため、届く peer は同一 UID か root だけで、
///   どちらも脅威モデル外。同一 UID の peer はもともと socket の差し替えなど、より強い操作ができる
/// - 打ち切りは起動しない側へ倒れる fail-closed で、誤った相手を受理することはない
/// - 受け続けると、1 回の受付の監査イベントの上限（上限 + 1 件）・監査枠 256・REPAIR-5 の有界性が崩れる
///
/// 再試行するかどうかは起動 API の利用者（呼び出し側）の責務。
pub const UDS_ACCEPT_PEER_REJECTION_LIMIT: u32 = 16;

/// `UdsStream::connect` の期限の上限（600 秒）。これを超える指定は `InvalidArgument`（REPAIR-5）。
/// 接続待ちと RPC 応答待ちは目的が違うため、[`UDS_RPC_TIMEOUT_MAX`] とは別の定数にしている。
pub const UDS_CONNECT_TIMEOUT_MAX: Duration = Duration::from_secs(600);

/// 生の `Read` / `Write` の既定の 1 回あたり read / write 期限（REPAIR-5。安全網）。
/// フレーム単位の待機は [`UdsStream::read_frame`] / [`UdsStream::write_frame`] の [`RpcTimeout`] が
/// 合計期限を持つ。[`UdsStream::set_io_timeout`] で変更できる。
pub const UDS_DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(30);

/// ACK / RPC 応答待ち 1 回分の既定のタイムアウト（10 秒。`RpcTimeout::default()`）。
///
/// AGENTS.md「推奨タイムアウト値」の 5〜10 秒のレンジ上限。PLUG-2・PLUG-5・REPAIR-5・
/// TASK-107.6（#250）。
pub const UDS_RPC_TIMEOUT_DEFAULT: Duration = Duration::from_secs(10);

/// [`RpcTimeout`] の上限（10 秒）。これを超える指定は `InvalidArgument`（REPAIR-5）。
///
/// 長時間待ちが必要な RPC（イメージ取得等）が出てきても本定数は緩めず、根拠つきで別の型・定数に
/// 分離する（検出が弱まる方向の変更を避ける。#1869 の設計の 4.5 は既存の定数を入れ子に使い、本定数は変えていない）。
pub const UDS_RPC_TIMEOUT_MAX: Duration = Duration::from_secs(10);

/// ACK / RPC 応答待ちのタイムアウト（PLUG-2・PLUG-5・REPAIR-5・TASK-107.6・#250）。
///
/// 呼び出し側が [`UdsStream::read_frame`] / [`UdsStream::write_frame`] へ必ず明示する値で、0 と
/// [`UDS_RPC_TIMEOUT_MAX`] 超は構築できない（無期限待ちを型として表現できない。REPAIR-2 の考え方）。
/// 既定値は [`UDS_RPC_TIMEOUT_DEFAULT`]（10 秒。`Default`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RpcTimeout(Duration);

impl RpcTimeout {
    /// 0 または [`UDS_RPC_TIMEOUT_MAX`] 超は `InvalidArgument`。
    pub fn new(timeout: Duration) -> Result<Self, PluginError> {
        if timeout.is_zero() || timeout > UDS_RPC_TIMEOUT_MAX {
            return Err(PluginError::new(
                PluginErrorCode::InvalidArgument,
                "rpc timeout must be non-zero and within the maximum",
            ));
        }
        Ok(Self(timeout))
    }

    /// 保持している期間を返す。
    pub fn as_duration(&self) -> Duration {
        self.0
    }
}

impl Default for RpcTimeout {
    /// [`UDS_RPC_TIMEOUT_DEFAULT`]（10 秒）。
    fn default() -> Self {
        Self(UDS_RPC_TIMEOUT_DEFAULT)
    }
}

impl TryFrom<Duration> for RpcTimeout {
    type Error = PluginError;

    fn try_from(timeout: Duration) -> Result<Self, Self::Error> {
        Self::new(timeout)
    }
}

/// 1 回の受付 `accept` を [`BackoffObserver`] で包み、peer 拒否の後の待ちと連続回数の解除を行う
/// （[`UdsListener::accept_with_backoff`] の本体。#4684）。拒否の通知が無かった失敗では待たない。
fn with_peer_backoff(
    backoff: &mut PeerRejectBackoff,
    observer: &mut dyn PeerAuthObserver,
    accept: impl FnOnce(&mut dyn PeerAuthObserver) -> Result<UdsStream, PluginError>,
) -> Result<UdsStream, PluginError> {
    let mut obs = BackoffObserver {
        backoff,
        inner: observer,
        wait: Duration::ZERO,
    };
    let r = accept(&mut obs);
    match &r {
        Ok(_) => obs.backoff.on_accepted(),
        Err(_) if !obs.wait.is_zero() => std::thread::sleep(obs.wait),
        Err(_) => {}
    }
    r
}

/// plugin からの接続を待ち受ける UDS listener（PLUG-2・PLUG-12）。
///
/// Drop 時は自分が作った socket ファイルに限り best-effort で削除する。
#[derive(Debug)]
pub struct UdsListener {
    inner: imp::ListenerInner,
}

impl UdsListener {
    /// `path` に UDS を bind し listen する（PLUG-2）。
    ///
    /// 既存パスは unlink せず `AlreadyExists` で拒否する（fail-closed）。
    /// 配置ディレクトリ（symlink 不可・自 UID 所有・0700 相当）を検証してから bind する。
    /// 経路は `canonicalize` 後にルートから `openat(O_NOFOLLOW)` で 1 要素ずつ辿り、bind・0600 化（`fchmodat`）・Drop 時の
    /// 削除（`unlinkat`）は検証済み fd 基準で行う（パスを再解決しない。macOS の bind は残余あり〔`bind_target` 参照〕）。
    /// bind パスの `..` は拒否する。
    /// 相対パスは bind 時点の絶対パスへ変換し、配置ディレクトリの symlink を解決した実体のパスを
    /// 保持する（Drop 時の cwd 変更・bind 後の symlink 差し替えの影響を避ける。[`Self::path`] 参照）。
    /// 解決後のパス（[`Self::path`]）が `sun_path` の長さ制限を超える場合は `InvalidArgument`
    /// （Linux は bind に使う `/proc/self/fd/<fd>/<名前>` も同じ制限を受けるため、socket 名が
    /// 長い場合も拒否する）。
    ///
    /// 既存エントリがある場合は lstat で検証する（PLUG-12・TASK-123.2）。symlink・他 UID 所有は削除せず
    /// `PermissionDenied`、生存中の listener・socket 以外は `AlreadyExists`、自 UID 所有の stale socket
    /// （bind ロックを取得でき管理下のもの）のみ削除して再 bind する。`AlreadyExists` の文言は原因別で、
    /// 記録の無い socket は手で削除する（`docs/setup/plugin-socket-recovery.md`。#1859）。
    pub fn bind(path: &Path) -> Result<Self, PluginError> {
        #[cfg(unix)]
        let wait = crate::spawn_gate::GATE_WAIT_DEFAULT;
        // 非 unix ではゲートが無く `bind` は常に `Unimplemented` を返すため、待ち時間は使われない。
        #[cfg(not(unix))]
        let wait = Duration::ZERO;
        Self::bind_before(path, Instant::now() + wait)
    }

    /// [`Self::bind`] の、`spawn_gate` の待ちを `deadline` までに限る版（期限切れは `Timeout`。REPAIR-5）。
    /// 都度起動の合計期限の内側から呼ばれる（`lifecycle`）。
    pub(crate) fn bind_before(path: &Path, deadline: Instant) -> Result<Self, PluginError> {
        // `..` は bind 時点とそれ以降で解決先が変わりうるため拒否する（`std::path::absolute` は
        // `..` を残す。PLUG-12）。
        if path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(PluginError::new(
                PluginErrorCode::InvalidArgument,
                "socket path must not contain parent directory components",
            ));
        }
        let abs = std::path::absolute(path).map_err(|_| {
            PluginError::new(PluginErrorCode::InvalidArgument, "invalid socket path")
        })?;
        let inner = imp::ListenerInner::bind(&abs, deadline)?;
        Ok(Self { inner })
    }

    /// 1 接続を期限付きで受け付ける（REPAIR-5）。
    ///
    /// `timeout` が 0 または [`UDS_ACCEPT_TIMEOUT_MAX`] 超なら `InvalidArgument`、期限切れは `Timeout`。
    /// 1 呼び出しで 1 接続まで。受付ループ・同時接続数の上限は呼び出し側（TASK-109・#1869 の設計）の責務。
    /// 本メソッドは拒否 1 件で即返るため、常駐の受付ループで繰り返し呼ぶと busy loop になる（#2252 P2-4）。
    /// 常駐の受付ループは本メソッドでなく [`Self::accept_with_backoff`] を使う（peer 拒否の連続に上限つきの
    /// 待ちを入れる。#4684）。accept の I/O エラー（`Internal`）の後の待ち
    /// （[`crate::peer_backoff::ACCEPT_ERROR_BACKOFF`]）は呼び出し側が入れる。
    /// observer への通知も呼び出しごとに出て件数の上限が無いため、observer にはあふれを集約する
    /// 有界な実装（`JsonLinesPeerAuthObserver` 等）を使う。
    /// 返す接続は peer credential が自 UID であることを確認済み。不一致は接続を切断して
    /// `PermissionDenied` を返す（呼び出し側の受付ループは継続してよい）。本メソッドは拒否 1 件で必ず返り、
    /// 自ら待ち受けを続けない（続けるのは起動経路の `accept_peer_pid` のみ）。peer 認証による拒否かどうかは
    /// 返るエラーのコードでなく、observer に渡る `PeerAuthRejectReason` で判別する。
    ///
    /// peer 認証で拒否した接続 1 件につき、監査イベントを `observer` へ 1 件通知する（UID 不一致・peer UID
    /// 取得失敗。PLUG-12・SEC-4・TASK-124.5・#1388）。通知は切断後・エラー返却前に同期で行い、返すエラーは
    /// UID 値を含まない固定文言。`observer` は必須で、既定の出力先は無い（出力・永続化は呼び出し側の責務。
    /// `crate::audit` のモジュール doc）。受理した接続では呼ばれない。
    pub fn accept(
        &self,
        timeout: Duration,
        observer: &mut dyn PeerAuthObserver,
    ) -> Result<UdsStream, PluginError> {
        if timeout.is_zero() || timeout > UDS_ACCEPT_TIMEOUT_MAX {
            return Err(PluginError::new(
                PluginErrorCode::InvalidArgument,
                "accept timeout must be non-zero and within the maximum",
            ));
        }
        self.inner
            .accept(timeout, None, &mut || None, observer)
            .map(|inner| UdsStream {
                inner,
                poisoned: false,
                io_timeout_unrestored: false,
            })
    }

    /// 常駐の受付ループ用の [`Self::accept`]。peer 拒否が続いたら上限つきの待ちを入れる（PLUG-12・REPAIR-5・#4684）。
    ///
    /// 呼び出し元は supervisor の VM 保持役（`vm_keeper::server`）の受付ループ。`backoff` はループの寿命の間
    /// 1 つを持ち回す。待ちの表と解除の条件は `grpc::UdsIncoming`（#2438）と同じ
    /// [`PeerRejectBackoff`]（4 件目から 10ms 起点で倍々・上限 500ms・合格した接続の受理でだけ解除）。
    /// peer 拒否のときは、`observer` へ渡す監査イベントに `consecutive_rejections`・`backoff_ms` を
    /// 載せ（REPAIR-4）、その待ちを入れてからエラーを返す。監査の通知は待ちの前だが、`observer` が行を
    /// 外へ出すのは呼び出し側の drain 次第（待ちの後になる）。peer UID の取得不能（`Internal`）も拒否の
    /// 通知を伴うので数えて待つ（grpc と同じ）。待ち切れ（`Timeout`）・accept の I/O エラーでは連続回数を
    /// 変えず待ちも入れない（I/O エラーの待ちは [`Self::accept`] と同じく呼び出し側）。
    /// 引数の検査・返す値・エラーは [`Self::accept`] と同じ。
    pub fn accept_with_backoff(
        &self,
        timeout: Duration,
        backoff: &mut PeerRejectBackoff,
        observer: &mut dyn PeerAuthObserver,
    ) -> Result<UdsStream, PluginError> {
        with_peer_backoff(backoff, observer, |obs| self.accept(timeout, obs))
    }

    /// crate 外の結合試験用: 期待 UID を指定した [`Self::accept_with_backoff`]（#4684・PLUG-12）。
    ///
    /// 自プロセスからの接続を別 UID 相当として拒否させ、実際の peer credential の照合と監査イベントの
    /// 全経路を通すための口（`grpc::UdsIncoming::with_expected_uid_for_test` と同じ趣旨。照合を省く経路
    /// ではない）。feature `test-support`（既定で無効。本番の依存では有効にしない）の下にだけ存在する。
    #[cfg(all(unix, feature = "test-support"))]
    #[doc(hidden)]
    pub fn accept_with_backoff_expected_uid_for_test(
        &self,
        timeout: Duration,
        expected_uid: u32,
        backoff: &mut PeerRejectBackoff,
        observer: &mut dyn PeerAuthObserver,
    ) -> Result<UdsStream, PluginError> {
        with_peer_backoff(backoff, observer, |obs| {
            self.inner
                .accept_with(timeout, expected_uid, None, &mut || None, obs)
                .map(|inner| UdsStream {
                    inner,
                    poisoned: false,
                    io_timeout_unrestored: false,
                })
        })
    }

    /// [`Self::accept`] に「応答者を特定の子プロセスに限定する」「待機中に中断条件を確認する」を加えた版
    /// （都度起動モード専用。PLUG-7・PLUG-12・REPAIR-5。`crate::lifecycle::call_once` が使う）。
    ///
    /// peer の pid が `expected_pid` と一致しない接続（同一 UID の別プロセス）と、peer UID が自 UID と
    /// 一致しない接続は、切断して受付を継続する（期限内に限る。#1861）。継続する拒否は合算で
    /// [`UDS_ACCEPT_PEER_REJECTION_LIMIT`] 件まで、超えた接続は切断・監査通知の後 `PermissionDenied`
    /// （固定文言）で打ち切る。UID・pid を取得できない場合は fail-closed で即エラー（継続しない）。
    /// この打ち切りは同一 UID の peer による起動失敗を許す仕様上の許容（定数の doc。#2252 P2-1）。
    /// UID・pid の取得失敗を即エラーにするのは暫定で、macOS で connect 直後に close された接続の
    /// `getpeereid` が `ENOTCONN` で失敗しうるかは実機未確認（現状の即エラーを維持。確認は #2405、
    /// 確認用の実機前提試験は `plug12_macos_peer_uid_after_client_close_probe`。#2252 P2-2）。
    /// 継続する前に必ず `abort` を確認する。拒否した接続のフレームは読まない。pid 照合は数値比較のため、子の終了後に
    /// 同じ pid が再利用される窓が残る（pidfd 等での緩和は将来課題。`crate::sys` の「限界」・PLUG-12）。接続待ちの間は `abort` を
    /// 繰り返し呼び、`Some(err)` を返したらその `err` で受付を中断する。保留中の接続がある場合は
    /// `abort` より接続の受理を優先する（期限切れ間際に届いた接続を取りこぼさない）。
    /// 拒否した接続（UID・pid の不一致・取得失敗）は 1 件ごとに `observer` へ通知する（TASK-124.5）。
    pub(crate) fn accept_peer_pid(
        &self,
        timeout: Duration,
        expected_pid: u32,
        abort: &mut dyn FnMut() -> Option<PluginError>,
        observer: &mut dyn PeerAuthObserver,
    ) -> Result<UdsStream, PluginError> {
        if timeout.is_zero() || timeout > UDS_ACCEPT_TIMEOUT_MAX {
            return Err(PluginError::new(
                PluginErrorCode::InvalidArgument,
                "accept timeout must be non-zero and within the maximum",
            ));
        }
        self.inner
            .accept(timeout, Some(expected_pid), abort, observer)
            .map(|inner| UdsStream {
                inner,
                poisoned: false,
                io_timeout_unrestored: false,
            })
    }

    /// client が接続に使う socket のパスを返す（PLUG-12）。
    ///
    /// `bind` に渡したパスそのものではなく、検証済み配置ディレクトリの解決後パス（symlink を
    /// 含まない絶対パス）＋ socket 名を返す。渡したパスの祖先に symlink があっても、bind 後の
    /// 差し替えで本パスの指す先は変わらない（実際に socket を作成したディレクトリを指し続ける）。
    pub fn path(&self) -> &Path {
        self.inner.path()
    }

    /// 検証済み listener の fd を dup した std listener を返す（`grpc::UdsIncoming` が tokio 化に使う。
    /// PLUG-2・PLUG-12・TASK-108.2）。ファイル記述は共有されるため nonblocking 状態も共有する。
    /// socket の削除・bind ロックの解放は引き続き本 `UdsListener` の Drop が担う。
    #[cfg(all(unix, feature = "grpc"))]
    pub(crate) fn try_clone_std_listener(
        &self,
    ) -> Result<std::os::unix::net::UnixListener, PluginError> {
        self.inner.try_clone_listener()
    }

    /// bind 時点の実効 UID（peer 照合の基準。`grpc::UdsIncoming` が accept ごとに使う）。
    #[cfg(all(unix, feature = "grpc"))]
    pub(crate) fn expected_uid(&self) -> u32 {
        self.inner.expected_uid()
    }
}

impl Drop for UdsListener {
    fn drop(&mut self) {
        // 検証済み配置ディレクトリ fd 基準の unlinkat で削除する（パス再解決なし）。
        // 既存 socket の stale 判定・削除は bind 時（`clear_stale_socket`。TASK-123.2）に行う。
        self.inner.cleanup();
    }
}

/// accept / connect で得た検証済み 1 接続（peer credential 検証済み。PLUG-12）。生の read / write には
/// [`UDS_DEFAULT_IO_TIMEOUT`] の期限が付く（REPAIR-5）。フレーム単位の送受信は
/// [`Self::read_frame`] / [`Self::write_frame`]（合計期限つき）を使う。
#[derive(Debug)]
pub struct UdsStream {
    inner: imp::StreamInner,
    /// フレーム I/O が失敗した接続はフレーム境界がずれうるため以後使用不可にする（fail-closed）。
    poisoned: bool,
    /// 相手切断により socket の既定期限を復元できなかった接続。生の read / write は想定外の期限で
    /// 待ちうるため拒否する（REPAIR-5）。フレーム I/O は操作ごとに自前の期限を掛け直すため
    /// 続行でき、相手が切断前に送り終えたフレームを受信バッファから読める。
    io_timeout_unrestored: bool,
}

impl UdsStream {
    /// plugin プロセス側から core の UDS（[`UdsListener::path`] が想定入力）へ期限付きで接続する
    /// （PLUG-2・PLUG-12・REPAIR-5）。#250 の RPC 待機がこの接続の上に載る。
    ///
    /// `timeout` が 0 または [`UDS_CONNECT_TIMEOUT_MAX`] 超なら `InvalidArgument`。パスが空・内部 NUL・`sun_path` 超過の場合も `InvalidArgument`。
    /// 存在しなければ `NotFound`、listener 不在の stale socket は `Unavailable`、権限不足は
    /// `PermissionDenied`、期限切れ（backlog 満杯を含む）は `Timeout`。接続後に server の peer UID が
    /// 自 UID でなければ切断して `PermissionDenied`、取得できない環境は `Unimplemented`（fail-closed）。
    /// 同一 UID の偽 listener は脅威モデル外で、配置ディレクトリの検証は client では行わない。
    ///
    /// server の peer 認証で拒否した場合は、監査イベントを `observer` へ 1 件通知する（PLUG-12・SEC-4・
    /// TASK-124.5・#1388）。通知は切断後・エラー返却前に同期で行う。`observer` は必須で、既定の出力先は
    /// 無い（出力・永続化は呼び出し側の責務。`crate::audit` のモジュール doc）。
    pub fn connect(
        path: &Path,
        timeout: Duration,
        observer: &mut dyn PeerAuthObserver,
    ) -> Result<Self, PluginError> {
        if timeout.is_zero() || timeout > UDS_CONNECT_TIMEOUT_MAX {
            return Err(PluginError::new(
                PluginErrorCode::InvalidArgument,
                "connect timeout must be non-zero and within the maximum",
            ));
        }
        imp::StreamInner::connect(path, timeout, observer).map(|inner| Self {
            inner,
            poisoned: false,
            io_timeout_unrestored: false,
        })
    }

    /// read / write の期限を変更する。0 は `InvalidArgument`（無期限にしない。REPAIR-5）。
    ///
    /// macOS で相手が既に切断していて期限を掛けられない（`EINVAL`）場合は `Ok` を返し、以後の生の
    /// read / write を拒否する（`*_within` とフレーム I/O は使える。#3981）。
    pub fn set_io_timeout(&mut self, timeout: Duration) -> Result<(), PluginError> {
        self.inner.set_io_timeout(timeout)
    }

    /// 生の read を 1 回、最大 `timeout` だけ待って行う（フレームを使わない上位プロトコル向け。
    /// REPAIR-5）。呼び出し元は `fandhe-container-plugin-mcp` の UDS ループ（改行区切り JSON-RPC）。
    ///
    /// 期限の掛け方はフレーム受信（[`Self::read_frame`]）と同じ共有経路を使う: read 期限を `timeout` に
    /// 設定してから読み、macOS で相手切断後に設定が EINVAL になる場合は non-blocking で 1 回だけ読む
    /// （受信バッファの残りデータか EOF の `Ok(0)` を即返す）。その経路で何も読めない（`WouldBlock`）
    /// 場合は期限を保証できないため、再試行対象でない `ErrorKind::Other` で失敗させる
    /// （呼び出し側の再試行ループが期限なしで空回りしないため）。期限切れは `WouldBlock` /
    /// `TimedOut`。`timeout` が 0 なら `InvalidInput`（無期限にしない）。
    /// 設定した read 期限は呼び出し後も残る（[`Self::set_io_timeout`] と同じく既定期限を上書きする）。
    /// 失敗後・期限未復元の接続は生 I/O と同じく `NotConnected` で拒否する。
    pub fn read_within(&mut self, buf: &mut [u8], timeout: Duration) -> io::Result<usize> {
        self.check_deadlined_io()?;
        self.inner.read_within(buf, timeout)
    }

    /// 生の write を 1 回、最大 `timeout` だけ待って行う（REPAIR-5）。期限の掛け方・失敗の写像・
    /// 期限が残る点は [`Self::read_within`] と同じ（EINVAL 時の non-blocking write は切断済みなら
    /// `BrokenPipe` 等を即返す）。
    pub fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
        self.check_deadlined_io()?;
        self.inner.write_within(buf, timeout)
    }

    /// 相手からのフレーム 1 つ（ACK・RPC 応答・要求のいずれも）を合計 `timeout` 以内に受ける
    /// （PLUG-2・PLUG-5・REPAIR-5）。
    ///
    /// 期限切れは `Timeout`、相手切断は `Unavailable`、長さ超過・チェックサム不一致は検証エラー
    /// （`InvalidArgument`・`DataLoss`）。失敗した接続は以後使用不可（`Unavailable`）になるため、
    /// 呼び出し側は再接続する（`crates/io` の `FrameSender` と同じ契約）。
    /// 呼び出し前の read / write 期限（[`UDS_DEFAULT_IO_TIMEOUT`] 等）は呼び出し後に復元する。
    /// 相手切断で復元できなかった場合、以後の生 read / write は拒否するが、フレーム I/O は続行できる
    /// （切断前に相手が送り終えたフレームは読める。読み切った後は `Unavailable`）。
    pub fn read_frame(&mut self, timeout: RpcTimeout) -> Result<Frame, PluginError> {
        if self.poisoned {
            return Err(poisoned_error());
        }
        let (result, restored) = self.inner.read_frame(timeout);
        self.finish_frame_op(result, restored)
    }

    /// フレーム 1 つを合計 `timeout` 以内に全量送る（PLUG-2・PLUG-5・REPAIR-5）。相手が読まず
    /// 送信バッファが詰まった場合も `Timeout` で打ち切る。失敗後の扱いは [`Self::read_frame`] と同じ。
    /// 全量を書いた後の失敗は `Timeout` か `Internal` で、`Unavailable` では返さない（呼び出し側の再送の判断が頼る）。
    pub fn write_frame(&mut self, frame: &Frame, timeout: RpcTimeout) -> Result<(), PluginError> {
        if self.poisoned {
            return Err(poisoned_error());
        }
        let (result, restored) = self.inner.write_frame(frame, timeout);
        self.finish_frame_op(result, restored)
    }

    /// フレーム操作の後始末（REPAIR-5）。
    ///
    /// - 操作の失敗、または復元失敗（`Failed`）は接続を全面的に使用不可にする。`Failed` は Ok の
    ///   結果を握りつぶさずエラーとして返す。
    /// - `PeerClosed`（EINVAL。相手切断済みで復元不能）は操作結果を尊重し、生 I/O だけを拒否する。
    ///   フレーム I/O は拒否しない。要求の送信直後に相手が応答を書いて切断した場合、応答は受信
    ///   バッファに残っており、続く `read_frame` で読める必要があるため（都度起動モード。PLUG-7）。
    ///   フレーム I/O は操作ごとに自前の期限を掛け直し、期限を設定できない socket では
    ///   non-blocking で 1 回だけ試すので、既定期限が未復元でも無期限には待たない。
    /// - 既に `PeerClosed` を観測した接続では、以後の復元結果を問わない（切断済み socket では期限の
    ///   保存・復元がどちらも失敗し得る。生 I/O は拒否済みで、復元すべき期限の利用者がいない）。
    fn finish_frame_op<T>(
        &mut self,
        result: Result<T, PluginError>,
        restored: TimeoutRestore,
    ) -> Result<T, PluginError> {
        if result.is_err() {
            self.poisoned = true;
        }
        // 既定期限を掛けられなかった接続（#3981）も同様: 生 I/O は拒否済みで、期限の保存・復元が
        // 失敗しても成功した操作を `Failed` で潰さない。
        if self.io_timeout_unrestored || self.inner.io_timeout_unset() {
            return result;
        }
        match restored {
            TimeoutRestore::Restored => result,
            TimeoutRestore::PeerClosed => {
                self.io_timeout_unrestored = true;
                result
            }
            TimeoutRestore::Failed => {
                self.poisoned = true;
                result.and_then(|_| {
                    Err(PluginError::new(
                        PluginErrorCode::Internal,
                        "failed to restore io timeout",
                    ))
                })
            }
        }
    }

    /// 失敗後、または既定期限を復元できなかった接続への生 I/O を拒否する（フレーム I/O と同じ
    /// 「失敗後は使用不可」契約。期限未復元の socket で生 I/O を待たせない。REPAIR-5）。
    fn check_raw_io(&self) -> io::Result<()> {
        if self.io_timeout_unrestored || self.inner.io_timeout_unset() {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "connection has no default io timeout",
            ));
        }
        self.check_deadlined_io()
    }

    /// 呼び出しごとに期限を掛ける経路（`*_within`）の検査。失敗後の接続だけを拒否する。
    /// 既定期限なしの接続でも、期限を掛けられなければ non-blocking 1 回に留まるため許可する（#3981）。
    fn check_deadlined_io(&self) -> io::Result<()> {
        if self.poisoned || self.io_timeout_unrestored {
            return Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "connection is unusable after a previous frame error",
            ));
        }
        Ok(())
    }
}

impl Read for UdsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.check_raw_io()?;
        self.inner.read(buf)
    }
}

impl Write for UdsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check_raw_io()?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check_raw_io()?;
        self.inner.flush()
    }
}

/// フレーム操作後の socket 期限の復元結果（REPAIR-5）。
///
/// 構築するのは unix 実装（`restore_timeouts`）のみ。他 OS では UDS が未実装で接続を作れず、
/// どの値も構築されないため、非 unix に限り未使用の警告を抑止する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
enum TimeoutRestore {
    /// 元の期限へ戻せた。
    Restored,
    /// 相手切断で復元できなかった（EINVAL）。生 I/O を拒否する（フレーム I/O は続行できる）。
    PeerClosed,
    /// 復元に失敗した、または元の期限を保存できなかった。
    Failed,
}

fn poisoned_error() -> PluginError {
    PluginError::new(
        PluginErrorCode::Unavailable,
        "connection is unusable after a previous frame error",
    )
}

/// フレーム I/O の方向（エラー message の出し分け用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(unix), allow(dead_code))]
enum FrameOp {
    Read,
    Write,
}

/// フレーム I/O の `io::Error` を `PluginError` へ写像する（REPAIR-5）。期限切れ（`Timeout`）と
/// 相手切断（`Unavailable`）を区別する。パス・相手由来データはメッセージへ載せない。
#[cfg_attr(not(unix), allow(dead_code))]
fn map_frame_io_error(kind: io::ErrorKind, op: FrameOp) -> PluginError {
    let (code, message) = match (kind, op) {
        (io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut, FrameOp::Read) => {
            (PluginErrorCode::Timeout, "timed out waiting for a frame")
        }
        (io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut, FrameOp::Write) => {
            (PluginErrorCode::Timeout, "timed out sending a frame")
        }
        (
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected,
            _,
        ) => (PluginErrorCode::Unavailable, "peer closed the connection"),
        (_, FrameOp::Read) => (PluginErrorCode::Internal, "failed to read a frame"),
        (_, FrameOp::Write) => (PluginErrorCode::Internal, "failed to send a frame"),
    };
    PluginError::new(code, message)
}

/// `bind` の `io::Error` を `PluginError` へ写像する。相手由来データはメッセージへ載せない。
#[cfg_attr(not(unix), allow(dead_code))]
fn map_bind_error(kind: io::ErrorKind) -> PluginError {
    let (code, message) = match kind {
        // 実 bind の EADDRINUSE。bind 直前に別経路が同じ名前を作った競合で、`uds_security` の原因別文言
        // （#1859）とは別の文字列にしてある。
        io::ErrorKind::AddrInUse | io::ErrorKind::AlreadyExists => (
            PluginErrorCode::AlreadyExists,
            "socket path is already in use",
        ),
        io::ErrorKind::PermissionDenied => (
            PluginErrorCode::PermissionDenied,
            "permission denied while binding socket",
        ),
        io::ErrorKind::NotFound => (
            PluginErrorCode::NotFound,
            "socket parent directory does not exist",
        ),
        io::ErrorKind::InvalidInput => (PluginErrorCode::InvalidArgument, "invalid socket path"),
        io::ErrorKind::TimedOut => (PluginErrorCode::Timeout, "timed out waiting to bind socket"),
        _ => (PluginErrorCode::Internal, "failed to bind socket"),
    };
    PluginError::new(code, message)
}

/// `connect` の `io::Error` を `PluginError` へ写像する。パス・相手由来データはメッセージへ載せない。
#[cfg_attr(not(unix), allow(dead_code))]
fn map_connect_error(kind: io::ErrorKind) -> PluginError {
    let (code, message) = match kind {
        io::ErrorKind::NotFound => (PluginErrorCode::NotFound, "socket does not exist"),
        io::ErrorKind::ConnectionRefused => (
            PluginErrorCode::Unavailable,
            "no listener is accepting on the socket",
        ),
        io::ErrorKind::PermissionDenied => (
            PluginErrorCode::PermissionDenied,
            "permission denied while connecting to socket",
        ),
        io::ErrorKind::InvalidInput => (PluginErrorCode::InvalidArgument, "invalid socket path"),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            (PluginErrorCode::Timeout, "timed out connecting to socket")
        }
        io::ErrorKind::Unsupported => (
            PluginErrorCode::Unimplemented,
            "unix domain socket client is not supported on this platform",
        ),
        _ => (PluginErrorCode::Internal, "failed to connect to socket"),
    };
    PluginError::new(code, message)
}

#[cfg(unix)]
mod imp {
    use super::{
        FrameOp, PeerAuthObserver, RpcTimeout, TimeoutRestore, UDS_ACCEPT_PEER_REJECTION_LIMIT,
        UDS_DEFAULT_IO_TIMEOUT, map_bind_error, map_connect_error, map_frame_io_error,
    };
    use crate::audit::{PeerAuthOp, PeerAuthRejectReason, PeerAuthRejection};
    use crate::error::{PluginError, PluginErrorCode};
    use crate::frame::{FRAME_HEADER_LEN, Frame, FrameHeader};
    use crate::sys;
    use std::ffi::CString;
    use std::fs::File;
    use std::io::{self, Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::thread;
    use std::time::{Duration, Instant};

    /// 受信本体バッファを伸ばす 1 回あたりの塊（ヘッダだけ送って巨大確保させない。REPAIR-5）。
    const BODY_CHUNK: usize = 64 * 1024;

    /// accept のポーリング間隔の上限（busy loop 回避。crates/io の ACCEPT_POLL_INTERVAL に合わせる）。
    const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(5);

    /// accept のポーリング間隔の初期値。待ち始めは短く刻み、空振りのたびに倍々で
    /// [`ACCEPT_POLL_INTERVAL`] まで伸ばす。子プロセス起動直後に接続が届く都度起動の経路
    /// （PLUG-6・TASK-113.4）で、固定 5 ms の sleep 粒度（macOS では更に延びる）が接続受理の
    /// レイテンシへそのまま上乗せされるのを避けつつ、長い待ちでは低頻度に落ち着く。
    const ACCEPT_POLL_INITIAL: Duration = Duration::from_micros(250);

    fn denied(m: &'static str) -> PluginError {
        PluginError::new(PluginErrorCode::PermissionDenied, m)
    }

    /// 切断して継続する拒否を 1 件数え、上限（`UDS_ACCEPT_PEER_REJECTION_LIMIT`）を超えたら
    /// 固定文言の `PermissionDenied` を返す（PLUG-12・REPAIR-5。#1861）。呼び出し側は切断と監査通知を
    /// 済ませてから呼ぶ。UID・pid の値は文言に含めない。
    fn count_continued_rejection(continued: &mut u32) -> Result<(), PluginError> {
        *continued = continued.saturating_add(1);
        if *continued > UDS_ACCEPT_PEER_REJECTION_LIMIT {
            return Err(denied("too many rejected peer connections"));
        }
        Ok(())
    }

    /// 親ディレクトリを開き、symlink でなく、自 UID 所有で、group/other の権限が一切ないことを
    /// 開いた fd 自体に対して検証する（PLUG-12）。以降の chmod・unlink はこの fd 基準で行う。
    /// 他 UID は辿れないため、socket の mode が umask 次第でも他 UID が接続できる窓は生じない。
    fn open_parent_dir(path: &Path, euid: u32) -> Result<(File, PathBuf), PluginError> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| denied("socket path has no parent directory"))?;
        let link_meta = std::fs::symlink_metadata(parent).map_err(|e| map_bind_error(e.kind()))?;
        if !link_meta.file_type().is_dir() {
            return Err(denied("socket parent is not a directory"));
        }
        // 祖先要素の symlink は canonicalize で解決した上で、解決後の絶対パスをルートから
        // 1 要素ずつ O_NOFOLLOW で辿って fd を得る。canonicalize 後に祖先が symlink へ差し替わると
        // openat が失敗する（fail-closed。PLUG-12）。
        let canonical = std::fs::canonicalize(parent).map_err(|e| map_bind_error(e.kind()))?;
        let dir = sys::open_dir_nofollow(&canonical).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => map_bind_error(e.kind()),
            _ => denied("socket directory path could not be opened without following symlinks"),
        })?;
        let meta = dir.metadata().map_err(|e| map_bind_error(e.kind()))?;
        // 開いた fd が symlink 判定した実体と同一であること（検査と open の間の差し替え検出）。
        if !meta.file_type().is_dir()
            || meta.dev() != link_meta.dev()
            || meta.ino() != link_meta.ino()
        {
            return Err(denied("socket directory changed during bind"));
        }
        if meta.uid() != euid {
            return Err(denied("socket directory is not owned by the current user"));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(denied(
                "socket directory must not be accessible by group or others",
            ));
        }
        Ok((dir, canonical))
    }

    /// `sockaddr_un.sun_path` の容量（終端 NUL を含むバイト数）。Linux は 108。
    #[cfg(target_os = "linux")]
    pub(super) const SUN_PATH_CAPACITY: usize = 108;
    /// `sockaddr_un.sun_path` の容量（終端 NUL を含むバイト数）。macOS・BSD 系は 104。
    #[cfg(not(target_os = "linux"))]
    pub(super) const SUN_PATH_CAPACITY: usize = 104;

    /// `p` が `sun_path` に収まる（終端 NUL の 1 バイトを残せる）ことを確認する。
    /// 収まらないパスは bind も connect もできないため `InvalidArgument` で拒否する（PLUG-2）。
    pub(crate) fn check_sun_path_len(p: &Path) -> Result<(), PluginError> {
        if p.as_os_str().as_bytes().len() >= SUN_PATH_CAPACITY {
            return Err(PluginError::new(
                PluginErrorCode::InvalidArgument,
                "socket path is too long",
            ));
        }
        Ok(())
    }

    /// 検証済みディレクトリ fd 基準で bind するために kernel へ渡すパスを組み立てる（PLUG-12）。
    ///
    /// Linux: `/proc/self/fd/<fd>/<name>`。kernel が検証済み fd の指すディレクトリ直下に socket を
    /// 作る（祖先パスの再解決なし。`/proc` 不在なら bind が失敗＝fail-closed）。
    /// 他の unix（macOS）: `bindat` 相当が無いため `canonical/name`（＝公開パス）へ bind し、直後の
    /// `configure`（fd 基準の所有者・種別確認と 0600 化）で検証する。残余: 祖先ディレクトリの
    /// 書き込み権限を持つ他主体が bind の瞬間に差し替える窓が残る。bind 後の確認（`lstat_at`）は macOS でも `fstatat` で検証済み fd 基準（#1307）。
    fn bind_target(dir: &File, public: &Path, name: &Path) -> PathBuf {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            let _ = public;
            Path::new("/proc/self/fd")
                .join(dir.as_raw_fd().to_string())
                .join(name)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (dir, name);
            public.to_path_buf()
        }
    }

    #[derive(Debug)]
    pub(super) struct ListenerInner {
        listener: UnixListener,
        /// 検証済みの配置ディレクトリ fd（chmod・unlink の基準。パスを再解決しない）。
        dir: File,
        /// 配置ディレクトリ内の socket 名（NUL を含まない）。
        name: CString,
        /// bind 排他ロック（listener の生存期間中保持し、stale 判定の根拠になる。TASK-123.2）。
        lock: crate::uds_security::BindLock,
        /// socket の公開パス（検証済み配置ディレクトリの `canonicalize` 結果＋socket 名。
        /// `UdsListener::path` が返す。PLUG-12）。Linux 以外では identity 取得の縮退にも使う。
        path: PathBuf,
        /// bind 直後の socket の識別情報。取得失敗時は None（Drop で削除しない）。
        identity: Option<sys::FileIdent>,
        /// bind 時点の自プロセスの実効 uid（accept ごとの peer 照合の基準）。
        euid: u32,
        /// テスト専用: peer 認証で拒否した接続を drop せず退避する（PLUG-12・TASK-124.6・#1389）。
        /// 拒否時に相手が先送りしたフレームが 1 バイトも読まれていないことを、退避した stream から
        /// 受信キューを読んで照合するため。リリースビルドには存在せず、拒否した接続は drop する。
        /// 続けて拒否した場合は最後の 1 件だけを保持する（前の接続は drop で切断される）。
        #[cfg(test)]
        rejected: std::sync::Mutex<Option<UnixStream>>,
        /// テスト専用: 接続ごとの peer UID 取得結果の台本（先頭から消費。空なら実取得）。
        /// 起動経路で「UID 不一致の後に正しい接続が来る」「取得失敗」を実 socket 上で再現するため。
        #[cfg(test)]
        peer_uid_script: std::sync::Mutex<std::collections::VecDeque<Result<u32, PluginError>>>,
    }

    impl ListenerInner {
        /// `path` は `..` を含まない絶対パス（`UdsListener::bind` が検証・変換済み）。
        pub(super) fn bind(path: &Path, deadline: Instant) -> Result<Self, PluginError> {
            let euid = sys::effective_uid();
            let (dir, canonical) = open_parent_dir(path, euid)?;
            let file_name = path.file_name().ok_or_else(|| {
                PluginError::new(PluginErrorCode::InvalidArgument, "invalid socket path")
            })?;
            let name = CString::new(file_name.as_bytes()).map_err(|_| {
                PluginError::new(PluginErrorCode::InvalidArgument, "invalid socket path")
            })?;
            // 公開パス（client が接続に使う）と bind に使うパスの両方が `sun_path` に収まることを
            // bind 前に確認する。短い symlink 経由で長い実体ディレクトリを指定した場合など、bind は
            // できても公開パスでは接続できない構成を作らない（socket を作る前に拒否。PLUG-2）。
            let bound = canonical.join(file_name);
            check_sun_path_len(&bound)?;
            let target = bind_target(&dir, &bound, Path::new(file_name));
            check_sun_path_len(&target)?;
            // 既存エントリの lstat 検証と、自 UID 所有の stale socket の削除（PLUG-12・TASK-123.2）。
            // 生存判定は接続 probe でなく sibling lock の flock（既存 listener に副作用を与えない）。
            // 以降で失敗した場合、記録の無いロックファイルは `BindLock` の drop が解放の直前に削除する
            // （削除と取得の競合は取得側の同一性確認で排除する。`BindLock` の doc 参照）。
            let lock = crate::uds_security::acquire_bind_lock(&dir, &name, euid)?;
            crate::uds_security::clear_stale_socket(&dir, &name, euid, &lock)?;
            // macOS の std は socket の close-on-exec を作成後に立てるため、並行する spawn と排他にする
            // （別 plugin の子へ listener が漏れない。`spawn_gate`。PLUG-12・SEC-1・#3139）。
            let listener = crate::spawn_gate::create_fds(deadline, || UnixListener::bind(&target))
                .map_err(|e| map_bind_error(e.kind()))?;
            // 以降の設定が失敗しても socket ファイルを残さないよう、先に後始末を持つ値を作る。
            let identity = sys::lstat_at(&dir, &name).ok();
            let inner = Self {
                listener,
                dir,
                name,
                lock,
                path: bound,
                identity,
                euid,
                #[cfg(test)]
                rejected: std::sync::Mutex::new(None),
                #[cfg(test)]
                peer_uid_script: std::sync::Mutex::new(std::collections::VecDeque::new()),
            };
            // 管理下の証拠として socket の同一性をロックへ記録する。記録できないまま listener を返すと、
            // 異常終了時に記録の無い socket が残り、以後の bind が stale と判定できず `AlreadyExists` に
            // なるため、記録失敗は bind 失敗として作成した socket を後始末する（TASK-123.2）。後始末前に再び
            // 異常終了した場合の残余は `docs/setup/plugin-socket-recovery.md` の手順で手動削除する（#1859）。
            // identity が無い場合は記録せず、直後の `configure` が拒否する。
            if let Some(ident) = inner.identity.as_ref()
                && inner.lock.record_socket(ident).is_err()
            {
                inner.cleanup();
                return Err(PluginError::new(
                    PluginErrorCode::Internal,
                    "failed to record bound socket",
                ));
            }
            if let Err(e) = inner.configure() {
                inner.cleanup();
                return Err(e);
            }
            Ok(inner)
        }

        /// テスト用: 期待 UID を差し替える（拒否経路を同一 UID の実接続で再現するため。TASK-124.5）。
        /// 本番ビルドには存在しない。
        #[cfg(all(
            test,
            any(
                target_os = "macos",
                all(
                    target_os = "linux",
                    all(
                        target_pointer_width = "64",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )
                )
            )
        ))]
        pub(super) fn set_expected_uid_for_test(&mut self, uid: u32) {
            self.euid = uid;
        }

        /// テスト専用: 次に accept する接続の peer UID 取得結果を台本へ積む（#1861）。
        #[cfg(all(
            test,
            any(
                target_os = "macos",
                all(
                    target_os = "linux",
                    all(
                        target_pointer_width = "64",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )
                )
            )
        ))]
        pub(super) fn push_peer_uid_for_test(&self, r: Result<u32, PluginError>) {
            self.peer_uid_script
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push_back(r);
        }

        /// 公開パス（検証済み配置ディレクトリの解決後パス＋socket 名。PLUG-12）。
        pub(super) fn path(&self) -> &Path {
            &self.path
        }

        /// listener の fd を dup した std listener を返す（`grpc` の非同期 accept 用。TASK-108.2）。
        #[cfg(feature = "grpc")]
        pub(super) fn try_clone_listener(&self) -> Result<UnixListener, PluginError> {
            self.listener.try_clone().map_err(|_| {
                PluginError::new(PluginErrorCode::Internal, "failed to duplicate listener")
            })
        }

        /// bind 時点の実効 UID。
        #[cfg(feature = "grpc")]
        pub(super) fn expected_uid(&self) -> u32 {
            self.euid
        }

        /// bind 直後の設定（nonblocking 化・0600 化。PLUG-12）。
        /// 0600 化は検証済みディレクトリ fd 基準の `fchmodat(AT_SYMLINK_NOFOLLOW)`。差し替えで
        /// 名前が別ディレクトリへ解決された場合は ENOENT・symlink なら拒否となり失敗する（fail-closed）。
        /// 失敗時の socket 削除は呼び出し側（`bind`）が行う。
        fn configure(&self) -> Result<(), PluginError> {
            self.listener.set_nonblocking(true).map_err(|_| {
                PluginError::new(PluginErrorCode::Internal, "failed to configure listener")
            })?;
            // 作成した自 UID 所有の socket であることを確認してから 0600 化する。
            let ident = self
                .identity
                .ok_or_else(|| denied("failed to inspect bound socket"))?;
            if !ident.is_socket || ident.uid != self.euid {
                return Err(denied("bound socket is not the expected socket"));
            }
            sys::fchmodat_nofollow(&self.dir, &self.name, 0o600).map_err(|_| {
                PluginError::new(PluginErrorCode::Internal, "failed to restrict socket mode")
            })
        }

        pub(super) fn accept(
            &self,
            timeout: Duration,
            expected_pid: Option<u32>,
            abort: &mut dyn FnMut() -> Option<PluginError>,
            observer: &mut dyn PeerAuthObserver,
        ) -> Result<StreamInner, PluginError> {
            self.accept_with(timeout, self.euid, expected_pid, abort, observer)
        }

        /// テスト専用: 期待 UID をずらして peer 認証を拒否させる入口（PLUG-12・TASK-124.6・#1389）。
        /// 検証（`verify_peer`）は必ず通る。検証を省く経路ではない。
        #[cfg(all(
            test,
            any(
                target_os = "macos",
                all(
                    target_os = "linux",
                    all(
                        target_pointer_width = "64",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )
                )
            )
        ))]
        pub(super) fn accept_with_expected_uid(
            &self,
            timeout: Duration,
            expected_uid: u32,
        ) -> Result<StreamInner, PluginError> {
            self.accept_with(
                timeout,
                expected_uid,
                None,
                &mut || None,
                &mut crate::audit::NoopPeerAuthObserver,
            )
        }

        /// テスト専用: 拒否して退避した接続を取り出す。
        #[cfg(all(
            test,
            any(
                target_os = "macos",
                all(
                    target_os = "linux",
                    all(
                        target_pointer_width = "64",
                        any(target_arch = "x86_64", target_arch = "aarch64")
                    )
                )
            )
        ))]
        pub(super) fn take_rejected(&self) -> Option<UnixStream> {
            self.rejected
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
        }

        /// peer UID の検証。テストビルドでは台本があれば取得結果を差し替える（比較と拒否の組み立ては
        /// 本物の `verify_peer_with` を通る）。本番ビルドの取得は `uds_security::verify_peer` と同値。
        fn verify_peer_scripted(
            &self,
            stream: &UnixStream,
            expected_uid: u32,
        ) -> Result<(), crate::uds_security::PeerRejection> {
            #[cfg(test)]
            {
                let scripted = self
                    .peer_uid_script
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .pop_front();
                crate::uds_security::verify_peer_with(
                    || scripted.unwrap_or_else(|| sys::peer_uid(stream)),
                    expected_uid,
                )
            }
            #[cfg(not(test))]
            crate::uds_security::verify_peer(stream, expected_uid)
        }

        /// `accept` の本体。`expected_uid` は公開経路では常に `self.euid`（`test-support` の結合試験用の口だけが
        /// 別の値を渡す）。
        pub(super) fn accept_with(
            &self,
            timeout: Duration,
            expected_uid: u32,
            expected_pid: Option<u32>,
            abort: &mut dyn FnMut() -> Option<PluginError>,
            observer: &mut dyn PeerAuthObserver,
        ) -> Result<StreamInner, PluginError> {
            let deadline = Instant::now() + timeout;
            let mut poll_interval = ACCEPT_POLL_INITIAL;
            // 切断して継続した拒否（UID 不一致・pid 不一致の合算）の件数。上限は
            // `UDS_ACCEPT_PEER_REJECTION_LIMIT`（#1861）。
            let mut continued: u32 = 0;
            loop {
                // listener は非ブロッキング（1 回の accept で戻る）ため、ゲートを長く持たない。
                // 期限後は接続を取り出さない（REPAIR-5）。確認はゲートの取得後・accept の直前の 1 か所に置き、
                // スリープ・ゲート待ちのどちらで期限を越えても取り出さない。取り出してから閉じると、要求を
                // 書き終えた相手が応答の無い切断を受けるため、期限後に届いた接続は backlog に残す。
                match crate::spawn_gate::create_fds(deadline, || {
                    if Instant::now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    self.listener.accept()
                }) {
                    Ok((stream, _)) => {
                        // 別 UID（取得不能を含む）は切断して拒否する（PLUG-12・fail-closed）。
                        // drop で fd を閉じるため相手は切断される。
                        // accept 直後・最初の read より前に検証する（TASK-124.1・#292）。
                        // 拒否は「（テスト以外は drop で切断）→ 監査通知 → Err」の順（TASK-124.5・SEC-4）。
                        // 起動経路（expected_pid あり）の UID 不一致のみ、上限・abort を確認して
                        // 受付を継続する（#1861。取得失敗は即 Err）。
                        // 通知は戻り値を持たず、拒否判定には影響しない。順序は
                        // `transport::tests::plug12_order` で機械照合する（TASK-124.6・#1389）。
                        if let Err(rej) = self.verify_peer_scripted(&stream, expected_uid) {
                            // テストでは拒否した接続を退避する（drop しない。`rejected` 参照）。
                            #[cfg(test)]
                            {
                                *self.rejected.lock().unwrap_or_else(|p| p.into_inner()) =
                                    Some(stream);
                            }
                            #[cfg(not(test))]
                            drop(stream);
                            observer.on_rejection(&PeerAuthRejection {
                                op: PeerAuthOp::Accept,
                                reason: rej.reason,
                                code: rej.error.code(),
                                expected_uid,
                                peer_uid: rej.peer_uid,
                                expected_pid: None,
                                peer_pid: None,
                                consecutive_rejections: None,
                                backoff_ms: None,
                                socket_path: &self.path,
                            });
                            if expected_pid.is_none()
                                || rej.reason != PeerAuthRejectReason::UidMismatch
                            {
                                return Err(rej.error);
                            }
                            count_continued_rejection(&mut continued)?;
                            if let Some(e) = abort() {
                                return Err(e);
                            }
                            continue;
                        }
                        // 応答者の限定指定がある場合、spawn した子以外（同一 UID の別プロセス）は
                        // 切断して受付を継続する（PLUG-7。取得不能は fail-closed でエラー）。
                        if let Some(pid) = expected_pid {
                            let peer_pid = match sys::peer_pid(&stream) {
                                Ok(p) => p,
                                Err(e) => {
                                    drop(stream);
                                    observer.on_rejection(&PeerAuthRejection {
                                        op: PeerAuthOp::Accept,
                                        reason: PeerAuthRejectReason::PeerPidUnavailable,
                                        code: e.code(),
                                        expected_uid: self.euid,
                                        peer_uid: Some(self.euid),
                                        expected_pid: Some(pid),
                                        peer_pid: None,
                                        consecutive_rejections: None,
                                        backoff_ms: None,
                                        socket_path: &self.path,
                                    });
                                    return Err(e);
                                }
                            };
                            if peer_pid != pid {
                                // 別プロセスの接続が続いても子の早期終了を検知できるよう、
                                // 不一致の接続を閉じた後にも abort を確認する（Unavailable 契約）。
                                drop(stream);
                                observer.on_rejection(&PeerAuthRejection {
                                    op: PeerAuthOp::Accept,
                                    reason: PeerAuthRejectReason::PidMismatch,
                                    code: PluginErrorCode::PermissionDenied,
                                    expected_uid: self.euid,
                                    peer_uid: Some(self.euid),
                                    expected_pid: Some(pid),
                                    peer_pid: Some(peer_pid),
                                    consecutive_rejections: None,
                                    backoff_ms: None,
                                    socket_path: &self.path,
                                });
                                count_continued_rejection(&mut continued)?;
                                if let Some(e) = abort() {
                                    return Err(e);
                                }
                                continue;
                            }
                        }
                        // macOS 等は listener の nonblocking を継承するため明示的に戻す。
                        stream.set_nonblocking(false).map_err(|_| {
                            PluginError::new(
                                PluginErrorCode::Internal,
                                "failed to configure accepted stream",
                            )
                        })?;
                        let mut inner = StreamInner {
                            stream,
                            io_timeout_unset: false,
                        };
                        inner.set_initial_io_timeout()?;
                        return Ok(inner);
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock
                                | io::ErrorKind::Interrupted
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::TimedOut
                        ) =>
                    {
                        let now = Instant::now();
                        if now >= deadline {
                            return Err(PluginError::new(
                                PluginErrorCode::Timeout,
                                "timed out waiting for a connection",
                            ));
                        }
                        if let Some(e) = abort() {
                            return Err(e);
                        }
                        thread::sleep((deadline - now).min(poll_interval));
                        poll_interval = (poll_interval * 2).min(ACCEPT_POLL_INTERVAL);
                    }
                    Err(_) => {
                        return Err(PluginError::new(
                            PluginErrorCode::Internal,
                            "failed to accept connection",
                        ));
                    }
                }
            }
        }

        /// 検証済みディレクトリ fd 基準で、bind 時と同一性（dev/ino）が一致する socket のみ
        /// unlink する（best-effort）。Linux では照合も削除もパスを再解決しない。
        ///
        /// ロックの記録（管理下の証拠。TASK-123.2）は、記録した socket がパス上から無くなったと
        /// 確認できた後にだけ消す。先に消すと、unlink の失敗や途中の異常終了で socket だけが残り、
        /// 以後の bind が stale と判定できず常に `AlreadyExists` になるため。socket が残る場合
        /// （unlink 失敗・確認不能）は記録も残し、次回の bind が削除できるようにする。
        pub(super) fn cleanup(&self) {
            // identity が無い場合は記録も書いていない（`bind` 参照）ため何もしない。
            let Some(expected) = self.identity else {
                return;
            };
            let gone = match sys::lstat_at(&self.dir, &self.name) {
                Ok(now) if now == expected => match sys::unlinkat(&self.dir, &self.name) {
                    Ok(()) => true,
                    Err(e) => e.kind() == io::ErrorKind::NotFound,
                },
                // 別のエントリへ差し替え済み: 自分の socket はパス上に無い。記録を残すと inode 番号の
                // 再利用で別の socket を管理下と誤認し得るため消す（差し替え後のエントリには触れない）。
                Ok(_) => true,
                Err(e) => e.kind() == io::ErrorKind::NotFound,
            };
            if gone {
                // 消去に失敗しても後始末（Drop）からは報告できない。記録が残っても、次回の bind の
                // `clear_stale_socket` が「記録した socket がパス上に無い」と確認した時点で消す。
                let _ = self.lock.clear_record();
            }
        }
    }

    /// 期限設定の失敗が `EINVAL`（errno 22。Linux・macOS 共通）か。
    ///
    /// XNU の `sosetoptlock` は `SS_CANTRCVMORE` と `SS_CANTSENDMORE` が両方立った socket（UDS では
    /// 相手の close で立つ）へのオプション設定を、値に依らず `EINVAL` で拒む。つまり値が正しい
    /// 接続済み UDS での `EINVAL` は「相手が既に切断した」状態を指す（#3981）。
    pub(super) fn is_peer_gone_einval(e: &io::Error) -> bool {
        e.raw_os_error() == Some(22)
    }

    #[derive(Debug)]
    pub(super) struct StreamInner {
        stream: UnixStream,
        /// 既定の read / write 期限を掛けられなかった接続（相手が先に切断した macOS の `EINVAL`。
        /// #3981）。一度立てたら下げない（切断は戻らない）。生の `Read` / `Write` は無期限待ちを
        /// 作りうるため上位（`UdsStream`）が拒否し、呼び出しごとに期限を掛ける `*_within` と
        /// フレーム I/O だけが使える（REPAIR-5）。
        io_timeout_unset: bool,
    }

    impl StreamInner {
        /// テスト用: 接続済みの `UnixStream` をそのまま包む（peer credential 検証なし）。
        #[cfg(test)]
        pub(super) fn from_std(stream: UnixStream) -> Self {
            Self {
                stream,
                io_timeout_unset: false,
            }
        }

        /// 既定期限を掛けられなかった接続か（[`Self::io_timeout_unset`] フィールドの doc）。
        pub(super) fn io_timeout_unset(&self) -> bool {
            self.io_timeout_unset
        }

        /// 期限付き connect → server の peer UID 照合 → blocking 化 → 既定 I/O 期限の付与。
        pub(super) fn connect(
            path: &Path,
            timeout: Duration,
            observer: &mut dyn PeerAuthObserver,
        ) -> Result<Self, PluginError> {
            Self::connect_with_expected(path, timeout, sys::effective_uid(), observer)
        }

        /// `connect` の本体。期待 UID を引数に取るのはテストで期待値をずらすためで、本番経路
        /// （`connect`）は常に自 euid を渡す。可視性は `pub(super)` のため非テストビルドにも
        /// 存在するが、呼び出し元は `connect` とテストに限る（TASK-124.5・TASK-124.6）。
        pub(super) fn connect_with_expected(
            path: &Path,
            timeout: Duration,
            expected_uid: u32,
            observer: &mut dyn PeerAuthObserver,
        ) -> Result<Self, PluginError> {
            check_sun_path_len(path)?;
            let deadline = Instant::now() + timeout;
            let stream =
                sys::connect_unix(path, deadline).map_err(|e| map_connect_error(e.kind()))?;
            // 偽 listener への誘導対策（PLUG-12）。不一致・取得不能は何も送らず drop で切断する。
            // 最初の送信より前に検証する。順序は `transport::tests::plug12_order` で機械照合する
            // （TASK-124.6・#1389）。
            if let Err(rej) = crate::uds_security::verify_peer(&stream, expected_uid) {
                drop(stream);
                observer.on_rejection(&PeerAuthRejection {
                    op: PeerAuthOp::Connect,
                    reason: rej.reason,
                    code: rej.error.code(),
                    expected_uid,
                    peer_uid: rej.peer_uid,
                    expected_pid: None,
                    peer_pid: None,
                    consecutive_rejections: None,
                    backoff_ms: None,
                    socket_path: path,
                });
                return Err(rej.error);
            }
            stream.set_nonblocking(false).map_err(|_| {
                PluginError::new(
                    PluginErrorCode::Internal,
                    "failed to configure connected stream",
                )
            })?;
            let mut inner = Self {
                stream,
                io_timeout_unset: false,
            };
            inner.set_initial_io_timeout()?;
            Ok(inner)
        }

        /// 接続直後の既定 I/O 期限の付与。`accept` / `connect` の最後の段で呼ぶ。
        ///
        /// macOS は相手が既に close した UNIX socket への `setsockopt(SO_RCVTIMEO / SO_SNDTIMEO)` を
        /// `EINVAL` で拒む。相手が要求を書いてすぐ閉じる都度起動モードでは、これは正常な流れで
        /// 起こりうる。`EINVAL` は接続を判定せず `Ok` で返し、期限なしの状態を記録する。切断か
        /// 未読データかの判別は続く I/O に任せる（受信バッファの要求は読み切れ、その後 EOF を受ける。
        /// データを捨てる判定読みをしない。PLUG-1・PLUG-12・REPAIR-4・REPAIR-5・#3981）。
        fn set_initial_io_timeout(&mut self) -> Result<(), PluginError> {
            let timeout = UDS_DEFAULT_IO_TIMEOUT;
            let raw = self
                .stream
                .set_read_timeout(Some(timeout))
                .and_then(|()| self.stream.set_write_timeout(Some(timeout)));
            self.apply_timeout_result(raw)
        }

        /// 期限設定の結果の分類。`EINVAL` は「期限なし」を記録して `Ok`、他の失敗は固定文言の `Internal`。
        /// `raw` を引数で受けるのは、EINVAL を返さない OS でも分岐を単体試験で注入するため。
        pub(super) fn apply_timeout_result(
            &mut self,
            raw: io::Result<()>,
        ) -> Result<(), PluginError> {
            match raw {
                Ok(()) => Ok(()),
                Err(e) if is_peer_gone_einval(&e) => {
                    self.io_timeout_unset = true;
                    Ok(())
                }
                Err(_) => Err(PluginError::new(
                    PluginErrorCode::Internal,
                    "failed to set io timeout",
                )),
            }
        }

        pub(super) fn set_io_timeout(&mut self, timeout: Duration) -> Result<(), PluginError> {
            if timeout.is_zero() {
                return Err(PluginError::new(
                    PluginErrorCode::InvalidArgument,
                    "io timeout must be non-zero",
                ));
            }
            let raw = self
                .stream
                .set_read_timeout(Some(timeout))
                .and_then(|()| self.stream.set_write_timeout(Some(timeout)));
            self.apply_timeout_result(raw)
        }
        pub(super) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.stream.read(buf)
        }
        pub(super) fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.stream.write(buf)
        }
        pub(super) fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }

        /// 期限つきでフレームを 1 つ受ける。戻り値は socket 期限の復元結果。
        pub(super) fn read_frame(
            &mut self,
            timeout: RpcTimeout,
        ) -> (Result<Frame, PluginError>, TimeoutRestore) {
            let saved = self.save_timeouts();
            let deadline = Instant::now() + timeout.as_duration();
            let result = self.read_frame_inner(deadline);
            let restored = self.restore_timeouts(saved);
            (result, restored)
        }

        /// 期限つきでフレームを 1 つ全量送る。戻り値は socket 期限の復元結果。
        pub(super) fn write_frame(
            &mut self,
            frame: &Frame,
            timeout: RpcTimeout,
        ) -> (Result<(), PluginError>, TimeoutRestore) {
            let saved = self.save_timeouts();
            let deadline = Instant::now() + timeout.as_duration();
            // encode（最大 16 MiB のコピーとチェックサム計算）も合計期限に含める。encode 後に期限を
            // 超えていれば 1 バイトも送らず Timeout にする（REPAIR-5）。
            let encoded = frame.encode();
            let result = remaining_until(deadline, FrameOp::Write)
                .and_then(|_| self.write_all_deadline(&encoded, deadline));
            let restored = self.restore_timeouts(saved);
            (result, restored)
        }

        fn save_timeouts(&self) -> Option<(Option<Duration>, Option<Duration>)> {
            Some((
                self.stream.read_timeout().ok()?,
                self.stream.write_timeout().ok()?,
            ))
        }

        fn restore_timeouts(
            &self,
            saved: Option<(Option<Duration>, Option<Duration>)>,
        ) -> TimeoutRestore {
            let Some((r, w)) = saved else {
                return TimeoutRestore::Failed;
            };
            // 片方が失敗しても必ず両方を試す（短絡させない）。
            // macOS は peer close 後の UDS で set_*_timeout が EINVAL を返す。復元できたとは見なさず
            // `PeerClosed` として区別し、呼び出し側が接続を使用不可にする（期限未復元のまま再利用させない。
            // 操作自体の成功は保つ）。それ以外の失敗は `Failed`。
            let classify = |r: io::Result<()>| match r {
                Ok(()) => TimeoutRestore::Restored,
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => TimeoutRestore::PeerClosed,
                Err(_) => TimeoutRestore::Failed,
            };
            match (
                classify(self.stream.set_read_timeout(r)),
                classify(self.stream.set_write_timeout(w)),
            ) {
                (TimeoutRestore::Restored, TimeoutRestore::Restored) => TimeoutRestore::Restored,
                (TimeoutRestore::Failed, _) | (_, TimeoutRestore::Failed) => TimeoutRestore::Failed,
                _ => TimeoutRestore::PeerClosed,
            }
        }

        fn read_frame_inner(&mut self, deadline: Instant) -> Result<Frame, PluginError> {
            let mut head = [0u8; FRAME_HEADER_LEN];
            self.read_exact_deadline(&mut head, deadline)?;
            // 長さ上限の検証を通ってから本体を確保する。
            let header = FrameHeader::from_bytes(head)?;
            let body_len = header.body_len();
            let mut body: Vec<u8> = Vec::new();
            while body.len() < body_len {
                let start = body.len();
                let chunk = BODY_CHUNK.min(body_len - start);
                body.resize(start + chunk, 0);
                let slice = body.get_mut(start..).ok_or_else(internal_read)?;
                self.read_exact_deadline(slice, deadline)?;
            }
            let frame = Frame::decode_body(header, &body)?;
            // チェックサム検証・ペイロードコピーの後に期限を超えていれば成功扱いにしない（REPAIR-5）。
            remaining_until(deadline, FrameOp::Read)?;
            Ok(frame)
        }

        /// 合計期限 `deadline` までに `buf` をちょうど埋める。残り時間で read 期限を掛け直す。
        fn read_exact_deadline(
            &mut self,
            buf: &mut [u8],
            deadline: Instant,
        ) -> Result<(), PluginError> {
            let mut filled = 0usize;
            while filled < buf.len() {
                let remaining = remaining_until(deadline, FrameOp::Read)?;
                let slice = buf.get_mut(filled..).ok_or_else(internal_read)?;
                let set = self.stream.set_read_timeout(Some(remaining));
                match self.read_once_after(slice, set)? {
                    Ok(0) => {
                        return Err(map_frame_io_error(
                            io::ErrorKind::UnexpectedEof,
                            FrameOp::Read,
                        ));
                    }
                    Ok(n) => filled = filled.checked_add(n).ok_or_else(internal_read)?,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(map_frame_io_error(e.kind(), FrameOp::Read)),
                }
            }
            // 最後の read が期限後に成功した場合も合計期限超過として扱う（REPAIR-5）。
            remaining_until(deadline, FrameOp::Read)?;
            Ok(())
        }

        /// read 期限の設定結果 `set` に応じて read を 1 回だけ試す（フレーム受信と
        /// `UdsStream::read_within` が共有する経路。PLUG-2・REPAIR-5）。
        ///
        /// macOS は peer close 後の UDS で set_read_timeout が EINVAL を返す。期限を掛けられない
        /// まま blocking read に進むと上限を超えて待ちうるため、EINVAL のときは non-blocking
        /// read で 1 回だけ試す（切断済みなら残りバイトか EOF を即返す。何も来なければ
        /// 期限を保証できないので失敗させる）。それ以外の設定失敗も読まずに失敗させる。
        /// `set` を引数で受けるのは、EINVAL を返さない OS でもこの分岐を単体試験で注入するため。
        pub(super) fn read_once_after(
            &self,
            slice: &mut [u8],
            set: io::Result<()>,
        ) -> Result<io::Result<usize>, PluginError> {
            match set {
                Ok(()) => Ok((&self.stream).read(slice)),
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                    self.nonblocking_once(FrameOp::Read, |mut s| s.read(slice))
                }
                Err(_) => Err(internal_read()),
            }
        }

        /// write 版の `Self::read_once_after`。EINVAL のときは non-blocking write で 1 回だけ試す
        /// （切断済みなら EPIPE 等を即返す）。他の設定失敗は書かずに失敗させる。
        pub(super) fn write_once_after(
            &self,
            slice: &[u8],
            set: io::Result<()>,
        ) -> Result<io::Result<usize>, PluginError> {
            match set {
                Ok(()) => Ok((&self.stream).write(slice)),
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
                    self.nonblocking_once(FrameOp::Write, |mut s| s.write(slice))
                }
                Err(_) => Err(internal_write()),
            }
        }

        /// `UdsStream::read_within` の本体。
        pub(super) fn read_within(
            &mut self,
            buf: &mut [u8],
            timeout: Duration,
        ) -> io::Result<usize> {
            check_raw_timeout(timeout)?;
            let set = self.stream.set_read_timeout(Some(timeout));
            self.read_once_after(buf, set).map_err(raw_deadline_error)?
        }

        /// `UdsStream::write_within` の本体。
        pub(super) fn write_within(&mut self, buf: &[u8], timeout: Duration) -> io::Result<usize> {
            check_raw_timeout(timeout)?;
            let set = self.stream.set_write_timeout(Some(timeout));
            self.write_once_after(buf, set)
                .map_err(raw_deadline_error)?
        }

        /// socket を一時的に non-blocking にして `op` を 1 回だけ実行する。期限を設定できない
        /// socket で blocking I/O に進まないための経路。WouldBlock（進捗なし）は期限を保証できない
        /// ため `Internal` で失敗させ、blocking への復元に失敗した場合も失敗させる（REPAIR-5）。
        fn nonblocking_once(
            &self,
            frame_op: FrameOp,
            op: impl FnOnce(&UnixStream) -> io::Result<usize>,
        ) -> Result<io::Result<usize>, PluginError> {
            // 失敗は呼び出し元の方向（read / write）で報告する。
            let internal = || map_frame_io_error(io::ErrorKind::Other, frame_op);
            self.stream.set_nonblocking(true).map_err(|_| internal())?;
            let res = op(&self.stream);
            self.stream.set_nonblocking(false).map_err(|_| internal())?;
            match res {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(internal()),
                other => Ok(other),
            }
        }

        pub(super) fn write_all_deadline(
            &mut self,
            bytes: &[u8],
            deadline: Instant,
        ) -> Result<(), PluginError> {
            let mut sent = 0usize;
            while sent < bytes.len() {
                let remaining = remaining_until(deadline, FrameOp::Write)?;
                let slice = bytes.get(sent..).ok_or_else(internal_write)?;
                let set = self.stream.set_write_timeout(Some(remaining));
                match self.write_once_after(slice, set)? {
                    Ok(0) => {
                        return Err(map_frame_io_error(
                            io::ErrorKind::BrokenPipe,
                            FrameOp::Write,
                        ));
                    }
                    Ok(n) => sent = sent.checked_add(n).ok_or_else(internal_write)?,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(map_frame_io_error(e.kind(), FrameOp::Write)),
                }
            }
            // 最後の write が期限後に成功した場合も合計期限超過として扱う（REPAIR-5）。
            remaining_until(deadline, FrameOp::Write)?;
            Ok(())
        }
    }

    fn internal_read() -> PluginError {
        map_frame_io_error(io::ErrorKind::Other, FrameOp::Read)
    }

    fn internal_write() -> PluginError {
        map_frame_io_error(io::ErrorKind::Other, FrameOp::Write)
    }

    /// 生 I/O の期限 0 を拒否する（0 は std では設定エラーで、無期限にもしない。REPAIR-5）。
    fn check_raw_timeout(timeout: Duration) -> io::Result<()> {
        if timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "io timeout must be non-zero",
            ));
        }
        Ok(())
    }

    /// 期限を掛けられなかった生 I/O の失敗を io エラーへ写す。kind は再試行対象
    /// （`WouldBlock` / `TimedOut` / `Interrupted`）にしない。呼び出し側の再試行ループが期限を
    /// 掛けられない socket で空回りしないため（REPAIR-5）。メッセージは固定文言。
    pub(super) fn raw_deadline_error(_: PluginError) -> io::Error {
        io::Error::other("failed to apply io deadline")
    }

    /// 期限までの残り時間（0 なら `Timeout`）。
    fn remaining_until(deadline: Instant, op: FrameOp) -> Result<Duration, PluginError> {
        deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or_else(|| map_frame_io_error(io::ErrorKind::TimedOut, op))
    }
}

/// `uds_security::RuntimeDir::socket_path` が bind 前の早期検出に使う `sun_path` 長検証の再公開
/// （PLUG-12・TASK-123.3・#288）。ロジックは `imp` 側の 1 箇所に置き、重複させない。
#[cfg(unix)]
pub(crate) use imp::check_sun_path_len;

/// `grpc` の UDS connector が `UdsStream::connect` と同じエラー写像を使うための公開口（TASK-108.2）。
#[cfg(all(unix, feature = "grpc"))]
pub(crate) fn map_connect_io_error(kind: io::ErrorKind) -> PluginError {
    map_connect_error(kind)
}

#[cfg(not(unix))]
mod imp {
    use super::{PeerAuthObserver, RpcTimeout, TimeoutRestore};
    use crate::error::{PluginError, PluginErrorCode};
    use crate::frame::Frame;
    use std::io;
    use std::path::Path;
    use std::time::{Duration, Instant};

    /// 構築不能（非 unix では listener を作れない）。
    #[derive(Debug)]
    pub(super) enum ListenerInner {}

    #[derive(Debug)]
    pub(super) enum StreamInner {}

    impl ListenerInner {
        pub(super) fn bind(_path: &Path, _deadline: Instant) -> Result<Self, PluginError> {
            Err(PluginError::new(
                PluginErrorCode::Unimplemented,
                "unix domain socket listener is not supported on this platform",
            ))
        }
        pub(super) fn path(&self) -> &Path {
            match *self {}
        }
        pub(super) fn accept(
            &self,
            _timeout: Duration,
            _expected_pid: Option<u32>,
            _abort: &mut dyn FnMut() -> Option<PluginError>,
            _observer: &mut dyn PeerAuthObserver,
        ) -> Result<StreamInner, PluginError> {
            match *self {}
        }
        pub(super) fn cleanup(&self) {
            match *self {}
        }
    }

    impl StreamInner {
        pub(super) fn connect(
            _path: &Path,
            _timeout: Duration,
            _observer: &mut dyn PeerAuthObserver,
        ) -> Result<Self, PluginError> {
            Err(PluginError::new(
                PluginErrorCode::Unimplemented,
                "unix domain socket client is not supported on this platform",
            ))
        }
        pub(super) fn io_timeout_unset(&self) -> bool {
            match *self {}
        }
        pub(super) fn set_io_timeout(&mut self, _timeout: Duration) -> Result<(), PluginError> {
            match *self {}
        }
        pub(super) fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            match *self {}
        }
        pub(super) fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
            match *self {}
        }
        pub(super) fn flush(&mut self) -> io::Result<()> {
            match *self {}
        }
        pub(super) fn read_within(
            &mut self,
            _buf: &mut [u8],
            _timeout: Duration,
        ) -> io::Result<usize> {
            match *self {}
        }
        pub(super) fn write_within(
            &mut self,
            _buf: &[u8],
            _timeout: Duration,
        ) -> io::Result<usize> {
            match *self {}
        }
        pub(super) fn read_frame(
            &mut self,
            _timeout: RpcTimeout,
        ) -> (Result<Frame, PluginError>, TimeoutRestore) {
            match *self {}
        }
        pub(super) fn write_frame(
            &mut self,
            _frame: &Frame,
            _timeout: RpcTimeout,
        ) -> (Result<(), PluginError>, TimeoutRestore) {
            match *self {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use crate::audit::{PeerAuthOp, PeerAuthRejectReason, PeerAuthRejection};

    /// PLUG-12・TASK-124.6: peer 認証が最初のフレーム読み取り（accept）・最初の送信（connect）より
    /// 前であることを実接続で照合するテスト群。
    #[cfg(all(
        unix,
        any(
            target_os = "macos",
            all(
                target_os = "linux",
                all(
                    target_pointer_width = "64",
                    any(target_arch = "x86_64", target_arch = "aarch64")
                )
            )
        )
    ))]
    mod plug12_order {
        use super::*;
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::path::PathBuf;
        use std::sync::mpsc;

        const WAIT: Duration = Duration::from_secs(5);
        const MISMATCH: &str = "peer credential does not match the current user";

        /// 0700 の一時ディレクトリ（socket の配置先。drop で削除）。
        struct TempDir(PathBuf, #[allow(dead_code)] crate::test_root::TestRoot);
        impl TempDir {
            fn new() -> Self {
                // 残骸・PID 再利用との衝突を避けるため排他作成し、既存の名前は消さず別名で作る（0700。REPAIR-12・#3475）。
                // 名前は sun_path のため短く保つ。
                let root = crate::test_root::test_root("fctr", "t");
                Self(root.to_path_buf(), root)
            }
            fn sock(&self) -> PathBuf {
                self.0.join("s.sock")
            }
        }

        fn shifted_uid() -> u32 {
            crate::sys::effective_uid().wrapping_add(1)
        }

        fn presend_frame() -> Vec<u8> {
            Frame::new(b"presend-frame".to_vec()).unwrap().encode()
        }

        /// 生 client が connect 直後にフレームを送り、送信完了を通知して EOF を待つスレッドを起こす。
        #[allow(clippy::type_complexity)]
        fn spawn_presend_client(
            path: PathBuf,
            bytes: Vec<u8>,
        ) -> (
            mpsc::Receiver<()>,
            std::thread::JoinHandle<std::io::Result<usize>>,
        ) {
            let (tx, rx) = mpsc::channel();
            let h = std::thread::spawn(move || {
                let mut c = UnixStream::connect(&path)?;
                c.set_read_timeout(Some(WAIT))?;
                c.write_all(&bytes)?;
                tx.send(()).ok();
                let mut buf = [0u8; 16];
                c.read(&mut buf)
            });
            (rx, h)
        }

        /// accept 側。peer 認証の拒否時、先送りされたフレームは 1 バイトも読まれず
        /// （受信キューに全量残り）、`UdsStream` も作られない。
        #[test]
        fn plug12_accept_rejection_leaves_presend_frame_unread() {
            let dir = TempDir::new();
            let l = UdsListener::bind(&dir.sock()).unwrap();
            let bytes = presend_frame();
            let (sent, h) = spawn_presend_client(l.path().to_path_buf(), bytes.clone());
            sent.recv_timeout(WAIT).unwrap();

            let e = l
                .inner
                .accept_with_expected_uid(WAIT, shifted_uid())
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            assert_eq!(e.message(), MISMATCH);

            let mut rejected = l.inner.take_rejected().expect("rejected stream stashed");
            rejected.set_nonblocking(false).unwrap();
            rejected.set_read_timeout(Some(WAIT)).unwrap();
            let mut got = vec![0u8; bytes.len()];
            rejected.read_exact(&mut got).unwrap();
            assert_eq!(got, bytes);
            rejected.set_nonblocking(true).unwrap();
            let mut extra = [0u8; 1];
            let e = rejected.read(&mut extra).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);

            // 退避した接続を閉じると client は EOF を観測する。
            drop(rejected);
            assert_eq!(h.join().unwrap().unwrap(), 0);

            // 拒否後も同じ listener は同一 UID の接続を受理し続ける。
            let (sent, h) = spawn_presend_client(l.path().to_path_buf(), bytes);
            sent.recv_timeout(WAIT).unwrap();
            let mut s = l
                .accept(WAIT, &mut crate::audit::NoopPeerAuthObserver)
                .unwrap();
            let f = s.read_frame(RpcTimeout::new(WAIT).unwrap()).unwrap();
            assert_eq!(f.payload(), b"presend-frame");
            drop(s);
            h.join().unwrap().unwrap();
        }

        /// 陽性対照。検証を通る接続では先送りフレームが最初のフレームとして読め、退避された接続は
        /// 無い（拒否時だけを捉える計測であることの確認）。
        #[test]
        fn plug12_accept_success_reads_presend_frame_as_first_frame() {
            let dir = TempDir::new();
            let l = UdsListener::bind(&dir.sock()).unwrap();
            let (sent, h) = spawn_presend_client(l.path().to_path_buf(), presend_frame());
            sent.recv_timeout(WAIT).unwrap();
            let inner = l
                .inner
                .accept_with_expected_uid(WAIT, crate::sys::effective_uid())
                .unwrap();
            assert!(l.inner.take_rejected().is_none());
            let mut s = UdsStream {
                inner,
                poisoned: false,
                io_timeout_unrestored: false,
            };
            let f = s.read_frame(RpcTimeout::new(WAIT).unwrap()).unwrap();
            assert_eq!(f.payload(), b"presend-frame");
            drop(s);
            h.join().unwrap().unwrap();
        }

        /// connect 側。server 検証の拒否時は `StreamInner` が作られず、server は 1 バイトも
        /// 受信しない（EOF のみ）。
        #[test]
        fn plug12_connect_rejection_sends_no_bytes() {
            let dir = TempDir::new();
            let server = UnixListener::bind(dir.sock()).unwrap();
            let e = imp::StreamInner::connect_with_expected(
                &dir.sock(),
                WAIT,
                shifted_uid(),
                &mut crate::audit::NoopPeerAuthObserver,
            )
            .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            assert_eq!(e.message(), MISMATCH);

            server.set_nonblocking(true).unwrap();
            let deadline = std::time::Instant::now() + WAIT;
            let conn = loop {
                match server.accept() {
                    Ok((c, _)) => break c,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(std::time::Instant::now() < deadline, "no connection");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            };
            // client は既に close 済み。macOS では set_read_timeout が EINVAL になり得るため、
            // nonblocking のまま期限付きで読む。
            conn.set_nonblocking(true).unwrap();
            let mut conn = conn;
            let mut buf = [0u8; 16];
            let n = loop {
                match conn.read(&mut buf) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        assert!(std::time::Instant::now() < deadline, "no EOF");
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => panic!("read failed: {e}"),
                }
            };
            assert_eq!(n, 0);

            // 対照: 期待 UID をずらさなければ同じ listener へ接続できる。
            let ok = imp::StreamInner::connect_with_expected(
                &dir.sock(),
                WAIT,
                crate::sys::effective_uid(),
                &mut crate::audit::NoopPeerAuthObserver,
            );
            assert!(ok.is_ok());
        }
    }

    /// 相手側の生 socket と、検証を経ずに包んだ `UdsStream` の対を作る。
    ///
    /// 対の生成は `spawn_gate::create_fds` の下で行い、`spawn_gate::spawn` 経由の spawn が
    /// close-on-exec 前の fd を継承する窓を塞ぐ（#3139・#3436）。ゲートを通らない試験の直接
    /// `Command::spawn` には効かないため、相手の切断に依存する試験は `peer.shutdown` や
    /// [`stream_pair_with_closed_peer`] で fd の複製の有無に依らない形にする。
    #[cfg(unix)]
    fn stream_pair() -> (UdsStream, std::os::unix::net::UnixStream) {
        let (ours, peer) = crate::spawn_gate::create_fds(
            std::time::Instant::now() + crate::spawn_gate::GATE_WAIT_DEFAULT,
            std::os::unix::net::UnixStream::pair,
        )
        .unwrap();
        let stream = UdsStream {
            inner: imp::StreamInner::from_std(ours),
            poisoned: false,
            io_timeout_unrestored: false,
        };
        (stream, peer)
    }

    /// 相手を `drop` し、その close が自分側へ届いたこと（EOF）を期限つきで確かめてから包む。
    /// 確認の方式と理由は `spawn_gate::unix_pair_with_closed_peer`（#3436・#3474）。
    #[cfg(unix)]
    fn stream_pair_with_closed_peer() -> UdsStream {
        let ours = crate::spawn_gate::unix_pair_with_closed_peer();
        UdsStream {
            inner: imp::StreamInner::from_std(ours),
            poisoned: false,
            io_timeout_unrestored: false,
        }
    }

    /// PLUG-7・PLUG-2・REPAIR-5: 送信直後に相手が応答を書いて切断し、期限を復元できなかった
    /// （`PeerClosed`）場合でも、受信バッファの応答フレームは読める。生 I/O は拒否する。
    #[cfg(unix)]
    #[test]
    fn plug7_peer_closed_after_write_still_reads_buffered_frame() {
        let (mut stream, mut peer) = stream_pair();
        let response = Frame::new(b"pong".to_vec()).unwrap();
        peer.write_all(&response.encode()).unwrap();
        // fd の複製が残っても EOF が即時かつ決定的になるよう、socket 自体の送信側を閉じる（#3436）。
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        drop(peer);

        // write_frame が成功し、期限の復元だけが相手切断で失敗した状態。
        let written = stream.finish_frame_op(Ok(()), TimeoutRestore::PeerClosed);
        assert_eq!(written, Ok(()));
        assert!(!stream.poisoned);
        assert!(stream.io_timeout_unrestored);

        let mut raw = [0u8; 1];
        let e = stream.read(&mut raw).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotConnected);
        let e = stream.write(b"x").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotConnected);

        let timeout = RpcTimeout::new(Duration::from_secs(5)).unwrap();
        let got = stream.read_frame(timeout).unwrap();
        assert_eq!(got.payload(), b"pong");
        // 読み切った後は相手切断として失敗し、以後は全面的に使用不可。
        let e = stream.read_frame(timeout).unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::Unavailable);
        assert!(stream.poisoned);
    }

    /// PLUG-2・REPAIR-5: 期限の設定が EINVAL（macOS の peer close 後）になった場合、共有経路は
    /// non-blocking で 1 回だけ読み、切断済みなら残りデータ → EOF（`Ok(0)`）を即返す。EINVAL は
    /// Linux では起きないため、設定結果を注入して分岐を照合する（REPAIR-12）。
    #[cfg(unix)]
    #[test]
    fn repair5_einval_read_falls_back_to_nonblocking_read_until_eof() {
        let (stream, mut peer) = stream_pair();
        peer.write_all(b"tail").unwrap();
        // fd の複製が残っても残りデータの後に EOF を返すよう、socket 自体の送信側を閉じる（#3436）。
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        drop(peer);
        let einval = || Err(io::Error::from(io::ErrorKind::InvalidInput));
        let mut buf = [0u8; 16];
        let n = stream
            .inner
            .read_once_after(&mut buf, einval())
            .unwrap()
            .unwrap();
        assert_eq!(buf.get(..n), Some(&b"tail"[..]));
        let n = stream
            .inner
            .read_once_after(&mut buf, einval())
            .unwrap()
            .unwrap();
        assert_eq!(n, 0);
    }

    /// PLUG-2・REPAIR-5: EINVAL で non-blocking read しても何も来ない（相手が生きている）場合は
    /// 期限を保証できないため失敗させる。生 I/O 向けの写像は再試行対象でない `Other` になる
    /// （再試行ループが期限なしで空回りしない）。socket は blocking へ戻っている。
    #[cfg(unix)]
    #[test]
    fn repair5_einval_read_without_data_fails_with_non_retry_kind() {
        let (stream, _peer) = stream_pair();
        let mut buf = [0u8; 4];
        let e = stream
            .inner
            .read_once_after(&mut buf, Err(io::Error::from(io::ErrorKind::InvalidInput)))
            .unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::Internal);
        let raw = imp::raw_deadline_error(e);
        assert_eq!(raw.kind(), io::ErrorKind::Other);
        assert_eq!(raw.to_string(), "failed to apply io deadline");
        // 他の設定失敗は読まずに失敗する。
        let e = stream
            .inner
            .read_once_after(&mut buf, Err(io::Error::from(io::ErrorKind::Other)))
            .unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::Internal);
    }

    /// PLUG-2・REPAIR-5: EINVAL 時の write は non-blocking で 1 回だけ試し、切断済みなら
    /// EPIPE 系を即返す（blocking write へ進まない）。
    #[cfg(unix)]
    #[test]
    fn repair5_einval_write_to_closed_peer_returns_broken_pipe() {
        // 相手の close が届いたことを確かめてから 1 回だけ試す（#3436）。
        let stream = stream_pair_with_closed_peer();
        let e = stream
            .inner
            .write_once_after(b"x", Err(io::Error::from(io::ErrorKind::InvalidInput)))
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ),
            "{e:?}"
        );
    }

    /// REPAIR-5: `read_within` / `write_within` は 1 回の I/O を期限内に終える。データ・期限切れ・
    /// EOF・期限 0 の拒否を具体値で照合する。
    #[cfg(unix)]
    #[test]
    fn repair5_read_write_within_obey_timeout() {
        let (mut stream, mut peer) = stream_pair();
        let mut buf = [0u8; 8];
        let e = stream
            .read_within(&mut buf, Duration::from_millis(20))
            .unwrap_err();
        assert!(
            matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "{e:?}"
        );
        let e = stream.read_within(&mut buf, Duration::ZERO).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        let e = stream.write_within(b"x", Duration::ZERO).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);

        assert_eq!(stream.write_within(b"ping", WITHIN).unwrap(), 4);
        let mut got = [0u8; 4];
        peer.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"ping");

        peer.write_all(b"pong").unwrap();
        // fd の複製が残っても EOF が即時になるよう、socket 自体の送信側を閉じる（#3436）。
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        drop(peer);
        let n = stream.read_within(&mut buf, WITHIN).unwrap();
        assert_eq!(buf.get(..n), Some(&b"pong"[..]));
        assert_eq!(stream.read_within(&mut buf, WITHIN).unwrap(), 0);
    }

    /// REPAIR-5: 失敗後・期限未復元の接続では `read_within` / `write_within` も生 I/O と同じく拒否する。
    #[cfg(unix)]
    #[test]
    fn repair5_within_io_rejected_on_unusable_connection() {
        let (mut stream, _peer) = stream_pair();
        stream.io_timeout_unrestored = true;
        let mut buf = [0u8; 1];
        let e = stream.read_within(&mut buf, WITHIN).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotConnected);
        let e = stream.write_within(b"x", WITHIN).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotConnected);
    }

    /// `*_within` テストの期限（成功経路が待たない十分な長さ）。
    #[cfg(unix)]
    const WITHIN: Duration = Duration::from_secs(5);

    /// REPAIR-5: `PeerClosed` を観測済みの接続では、以後の復元失敗で成功した操作を失敗に変えない。
    /// 未観測の接続での復元失敗（`Failed`）は全面的に使用不可にしてエラーを返す。
    #[cfg(unix)]
    #[test]
    fn repair5_restore_failure_handling_depends_on_peer_closed_state() {
        let (mut stream, _peer) = stream_pair();
        let e = stream
            .finish_frame_op(Ok(()), TimeoutRestore::Failed)
            .unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::Internal);
        assert_eq!(e.message(), "failed to restore io timeout");
        assert!(stream.poisoned);

        let (mut stream, _peer) = stream_pair();
        assert_eq!(
            stream.finish_frame_op(Ok(1u8), TimeoutRestore::PeerClosed),
            Ok(1u8)
        );
        assert_eq!(
            stream.finish_frame_op(Ok(2u8), TimeoutRestore::Failed),
            Ok(2u8)
        );
        assert!(!stream.poisoned);
        let failed: Result<u8, PluginError> = Err(poisoned_error());
        assert!(
            stream
                .finish_frame_op(failed, TimeoutRestore::Restored)
                .is_err()
        );
        assert!(stream.poisoned);
    }

    /// REPAIR-5・MAC-4: 全量を書いた後に期限が過ぎていれば、相手が切断済みでも `Unavailable` でなく `Timeout`
    /// （再送してよい失敗と読ませない。期限の復元の失敗が `Internal` なのは
    /// `repair5_restore_failure_handling_depends_on_peer_closed_state` が見る）。
    #[cfg(unix)]
    #[test]
    fn repair5_deadline_after_full_write_is_timeout_not_unavailable() {
        let mut stream = stream_pair_with_closed_peer();
        // 残りのバイトが無い = 全量を書き終えた状態。
        let e = stream
            .inner
            .write_all_deadline(&[], std::time::Instant::now())
            .unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::Timeout);
    }

    /// PLUG-2: bind の ErrorKind 写像（具体値で照合）。
    #[test]
    fn plug2_map_bind_error_maps_io_error_kinds() {
        let cases = [
            (io::ErrorKind::AddrInUse, PluginErrorCode::AlreadyExists),
            (
                io::ErrorKind::PermissionDenied,
                PluginErrorCode::PermissionDenied,
            ),
            (io::ErrorKind::NotFound, PluginErrorCode::NotFound),
            (
                io::ErrorKind::InvalidInput,
                PluginErrorCode::InvalidArgument,
            ),
            (io::ErrorKind::Other, PluginErrorCode::Internal),
        ];
        for (kind, code) in cases {
            assert_eq!(map_bind_error(kind).code(), code);
        }
    }

    /// PLUG-2: connect の ErrorKind 写像（具体値で照合）。
    #[test]
    fn plug2_map_connect_error_maps_io_error_kinds() {
        let cases = [
            (io::ErrorKind::NotFound, PluginErrorCode::NotFound),
            (
                io::ErrorKind::ConnectionRefused,
                PluginErrorCode::Unavailable,
            ),
            (
                io::ErrorKind::PermissionDenied,
                PluginErrorCode::PermissionDenied,
            ),
            (
                io::ErrorKind::InvalidInput,
                PluginErrorCode::InvalidArgument,
            ),
            (io::ErrorKind::WouldBlock, PluginErrorCode::Timeout),
            (io::ErrorKind::TimedOut, PluginErrorCode::Timeout),
            (io::ErrorKind::Unsupported, PluginErrorCode::Unimplemented),
            (io::ErrorKind::Other, PluginErrorCode::Internal),
        ];
        for (kind, code) in cases {
            assert_eq!(map_connect_error(kind).code(), code);
        }
    }

    /// REPAIR-5: 0 と上限超過は構築できず、上限ちょうどは許可する。
    #[test]
    fn repair5_rpc_timeout_rejects_zero_and_over_max() {
        let e = RpcTimeout::new(Duration::ZERO).unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
        let ok = RpcTimeout::new(UDS_RPC_TIMEOUT_MAX).unwrap();
        assert_eq!(ok.as_duration(), Duration::from_secs(10));
        let e = RpcTimeout::try_from(UDS_RPC_TIMEOUT_MAX + Duration::from_nanos(1)).unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
    }

    /// REPAIR-5: 既定値・上限の具体値。
    #[test]
    fn repair5_rpc_timeout_default_is_ten_seconds() {
        assert_eq!(RpcTimeout::default().as_duration(), Duration::from_secs(10));
        assert_eq!(UDS_RPC_TIMEOUT_DEFAULT, Duration::from_secs(10));
        assert_eq!(UDS_RPC_TIMEOUT_MAX, Duration::from_secs(10));
        assert_eq!(UDS_CONNECT_TIMEOUT_MAX, Duration::from_secs(600));
    }

    /// PLUG-2・REPAIR-5: フレーム I/O の ErrorKind 写像（Timeout と Unavailable を区別する）。
    #[test]
    fn plug2_map_frame_io_error_maps_io_error_kinds() {
        use io::ErrorKind as K;
        let t = PluginErrorCode::Timeout;
        let u = PluginErrorCode::Unavailable;
        let i = PluginErrorCode::Internal;
        let cases = [
            (
                K::TimedOut,
                FrameOp::Read,
                t,
                "timed out waiting for a frame",
            ),
            (
                K::WouldBlock,
                FrameOp::Read,
                t,
                "timed out waiting for a frame",
            ),
            (K::TimedOut, FrameOp::Write, t, "timed out sending a frame"),
            (
                K::WouldBlock,
                FrameOp::Write,
                t,
                "timed out sending a frame",
            ),
            (
                K::UnexpectedEof,
                FrameOp::Read,
                u,
                "peer closed the connection",
            ),
            (
                K::ConnectionReset,
                FrameOp::Read,
                u,
                "peer closed the connection",
            ),
            (
                K::ConnectionAborted,
                FrameOp::Write,
                u,
                "peer closed the connection",
            ),
            (
                K::BrokenPipe,
                FrameOp::Write,
                u,
                "peer closed the connection",
            ),
            (
                K::NotConnected,
                FrameOp::Write,
                u,
                "peer closed the connection",
            ),
            (K::Other, FrameOp::Read, i, "failed to read a frame"),
            (K::Other, FrameOp::Write, i, "failed to send a frame"),
        ];
        for (kind, op, code, msg) in cases {
            let e = map_frame_io_error(kind, op);
            assert_eq!(e.code(), code);
            assert_eq!(e.message(), msg);
        }
        assert_eq!(
            map_frame_io_error(io::ErrorKind::TimedOut, FrameOp::Read)
                .code()
                .as_str(),
            "TIMEOUT"
        );
    }

    /// PLUG-2: `sun_path` に収まる最大長（容量 - 1 バイト。終端 NUL 分）は許可し、容量ちょうどは
    /// `InvalidArgument` で拒否する（Linux 108・それ以外の unix 104）。
    #[cfg(unix)]
    #[test]
    fn plug2_sun_path_length_boundary() {
        #[cfg(target_os = "linux")]
        assert_eq!(imp::SUN_PATH_CAPACITY, 108);
        #[cfg(target_os = "macos")]
        assert_eq!(imp::SUN_PATH_CAPACITY, 104);
        let fits = format!("/{}", "a".repeat(imp::SUN_PATH_CAPACITY - 2));
        assert_eq!(fits.len(), imp::SUN_PATH_CAPACITY - 1);
        assert_eq!(imp::check_sun_path_len(Path::new(&fits)), Ok(()));
        let over = format!("/{}", "a".repeat(imp::SUN_PATH_CAPACITY - 1));
        assert_eq!(over.len(), imp::SUN_PATH_CAPACITY);
        let err = imp::check_sun_path_len(Path::new(&over)).unwrap_err();
        assert_eq!(err.code(), PluginErrorCode::InvalidArgument);
        assert_eq!(err.message(), "socket path is too long");
    }

    /// 拒否イベントを所有コピーで積むテスト用の受け手。
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    #[derive(Default)]
    struct Recorder(Vec<RecordedRejection>);

    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    #[derive(Debug, PartialEq, Eq)]
    struct RecordedRejection {
        op: PeerAuthOp,
        reason: PeerAuthRejectReason,
        code: PluginErrorCode,
        expected_uid: u32,
        peer_uid: Option<u32>,
        expected_pid: Option<u32>,
        peer_pid: Option<u32>,
        socket_path: std::path::PathBuf,
    }

    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    impl PeerAuthObserver for Recorder {
        fn on_rejection(&mut self, e: &PeerAuthRejection<'_>) {
            self.0.push(RecordedRejection {
                op: e.op,
                reason: e.reason,
                code: e.code,
                expected_uid: e.expected_uid,
                peer_uid: e.peer_uid,
                expected_pid: e.expected_pid,
                peer_pid: e.peer_pid,
                socket_path: e.socket_path.to_path_buf(),
            });
        }
    }

    /// 実 listener（0700 の一時ディレクトリ配下）を作る。
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    fn audit_listener(tag: &str) -> (UdsListener, std::path::PathBuf) {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("fc-audit-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let l = UdsListener::bind(&dir.join("a.sock")).unwrap();
        (l, dir)
    }

    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    fn rejection(
        op: PeerAuthOp,
        reason: PeerAuthRejectReason,
        expected_uid: u32,
        peer_uid: Option<u32>,
        path: &Path,
    ) -> RecordedRejection {
        RecordedRejection {
            op,
            reason,
            code: PluginErrorCode::PermissionDenied,
            expected_uid,
            peer_uid,
            expected_pid: None,
            peer_pid: None,
            socket_path: path.to_path_buf(),
        }
    }

    /// REPAIR-5・PLUG-12・MAC-4: accept の期限を過ぎてから届いた接続は閉じず、次の accept が受ける。
    /// 待ちの最後のスリープ中に届いた接続を、取り出してから期限切れで閉じると、要求を書き終えた相手が
    /// 応答の無い切断を受ける（保持役への中継の結果が不明になる）。期限越えは `abort` の中で作る。
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    #[test]
    fn repair5_accept_keeps_connection_that_arrives_after_deadline() {
        use std::io::Write as _;
        let (l, dir) = audit_listener("late");
        let path = dir.join("a.sock");
        let timeout = Duration::from_millis(20);
        let mut client = None;
        let mut abort = || {
            if client.is_none() {
                let mut c = std::os::unix::net::UnixStream::connect(&path).unwrap();
                c.write_all(b"x").unwrap();
                client = Some(c);
                // abort は accept が始まった後に呼ばれるので、ここから timeout 待てば期限を越える。
                let until = Instant::now() + timeout;
                while let Some(left) = until.checked_duration_since(Instant::now()) {
                    std::thread::sleep(left);
                }
            }
            None
        };
        let first = l.inner.accept(
            timeout,
            None,
            &mut abort,
            &mut crate::audit::NoopPeerAuthObserver,
        );
        assert_eq!(
            first.err().map(|e| e.code()),
            Some(PluginErrorCode::Timeout)
        );
        let client = client.expect("abort connected a client");
        assert_late_connection_is_served(l, client, &dir);
    }

    /// 期限切れの後の accept が、期限前から待っていた `client` の接続を受け、相手が EOF を読まないこと。
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    fn assert_late_connection_is_served(
        l: UdsListener,
        mut client: std::os::unix::net::UnixStream,
        dir: &std::path::Path,
    ) {
        use std::io::Read as _;
        let mut s = l
            .accept(
                Duration::from_secs(2),
                &mut crate::audit::NoopPeerAuthObserver,
            )
            .expect("the late connection is still queued");
        s.write_frame(
            &Frame::new(vec![7]).unwrap(),
            RpcTimeout::new(Duration::from_secs(2)).unwrap(),
        )
        .unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buf = [0u8; 1];
        assert_eq!(
            client.read(&mut buf).unwrap(),
            1,
            "the client must not see EOF"
        );
        drop(l);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// REPAIR-5・PLUG-12・MAC-4: spawn ゲートの取得待ちで期限を越えた場合も、待っていた接続を取り出さない。
    /// 取得待ちの長さは試験用の口（`delay_next_create_fds_after_gate`）で作る。
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    #[test]
    fn repair5_accept_keeps_connection_when_gate_wait_crosses_deadline() {
        use std::io::Write as _;
        let (l, dir) = audit_listener("gate");
        let mut client = std::os::unix::net::UnixStream::connect(dir.join("a.sock")).unwrap();
        client.write_all(b"x").unwrap();
        let timeout = Duration::from_millis(20);
        // accept の期限は呼び出しの後に決まるので、余裕を持って越える時刻まで待たせる。
        crate::spawn_gate::delay_next_create_fds_after_gate(Instant::now() + timeout * 3);
        let first = l.inner.accept(
            timeout,
            None,
            &mut || None,
            &mut crate::audit::NoopPeerAuthObserver,
        );
        assert_eq!(
            first.err().map(|e| e.code()),
            Some(PluginErrorCode::Timeout)
        );
        assert_late_connection_is_served(l, client, &dir);
    }

    /// #3981・PLUG-1・PLUG-12・REPAIR-4・REPAIR-5・REPAIR-12: 相手が要求を書いてすぐ閉じた接続で
    /// 既定期限の設定が `EINVAL` になっても、要求を失わず正常に読み切れること。macOS の挙動は
    /// `EINVAL` の注入で Linux でも通す。
    #[cfg(unix)]
    mod timeout_einval_3981 {
        use super::*;
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        fn einval() -> io::Result<()> {
            Err(io::Error::from_raw_os_error(22))
        }

        fn wrap(ours: UnixStream) -> UdsStream {
            UdsStream {
                inner: imp::StreamInner::from_std(ours),
                poisoned: false,
                io_timeout_unrestored: false,
            }
        }

        fn unset_pair() -> (UdsStream, UnixStream) {
            let (ours, peer) = UnixStream::pair().unwrap();
            let mut s = wrap(ours);
            s.inner.apply_timeout_result(einval()).unwrap();
            assert!(s.inner.io_timeout_unset());
            (s, peer)
        }

        #[test]
        fn written_then_closed_keeps_every_byte_then_eof() {
            let (mut s, mut peer) = unset_pair();
            peer.write_all(b"{\"a\":1}\n").unwrap();
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            drop(peer);
            let mut got = Vec::new();
            let mut buf = [0u8; 64];
            loop {
                let n = s.read_within(&mut buf, Duration::from_secs(5)).unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            assert_eq!(got, b"{\"a\":1}\n");
        }

        #[test]
        fn closed_without_data_reads_eof_and_frame_unavailable() {
            let (mut s, peer) = unset_pair();
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            let mut buf = [0u8; 8];
            assert_eq!(s.read_within(&mut buf, Duration::from_secs(5)).unwrap(), 0);
            let e = s
                .read_frame(RpcTimeout::new(Duration::from_secs(5)).unwrap())
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::Unavailable);
        }

        #[test]
        fn live_peer_fails_closed_without_blocking() {
            let (mut s, _peer) = unset_pair();
            let mut one = [0u8; 1];
            let e = s.read(&mut one).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::NotConnected);
            let e = s.write(b"x").unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::NotConnected);
            let t = Instant::now();
            let e = s
                .read_within(&mut one, Duration::from_millis(50))
                .unwrap_err();
            assert_ne!(e.kind(), io::ErrorKind::NotConnected);
            assert!(t.elapsed() < Duration::from_secs(5));
        }

        #[test]
        fn non_einval_failure_is_internal_and_keeps_data() {
            let (ours, mut peer) = UnixStream::pair().unwrap();
            let mut s = wrap(ours);
            peer.write_all(b"keep").unwrap();
            let e = s
                .inner
                .apply_timeout_result(Err(io::Error::from_raw_os_error(13)))
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::Internal);
            assert_eq!(e.message(), "failed to set io timeout");
            assert!(!s.inner.io_timeout_unset());
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).unwrap();
            assert_eq!(&buf, b"keep");
        }

        #[test]
        fn set_io_timeout_rejects_zero_and_accepts_normal_value() {
            let (ours, _peer) = UnixStream::pair().unwrap();
            let mut s = wrap(ours);
            let e = s.set_io_timeout(Duration::ZERO).unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
            s.set_io_timeout(Duration::from_millis(100)).unwrap();
            assert!(!s.inner.io_timeout_unset());
        }

        #[test]
        fn buffered_frame_is_read_and_flag_does_not_poison() {
            let (mut s, mut peer) = unset_pair();
            let f = Frame::new(b"ping".to_vec()).unwrap();
            peer.write_all(&f.encode()).unwrap();
            peer.shutdown(std::net::Shutdown::Write).unwrap();
            let got = s
                .read_frame(RpcTimeout::new(Duration::from_secs(5)).unwrap())
                .unwrap();
            assert_eq!(got.payload(), b"ping");
            assert!(!s.poisoned);
            assert_eq!(s.finish_frame_op(Ok(()), TimeoutRestore::Failed), Ok(()));
            assert!(!s.poisoned);
            let e = s
                .read_frame(RpcTimeout::new(Duration::from_secs(5)).unwrap())
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::Unavailable);
        }

        #[test]
        fn write_to_closed_peer_fails_without_blocking() {
            let (ours, peer) = UnixStream::pair().unwrap();
            let mut s = wrap(ours);
            s.inner.apply_timeout_result(einval()).unwrap();
            drop(peer);
            let e = s.write_within(b"x", Duration::from_secs(5)).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::BrokenPipe);
        }
    }

    /// 実 peer credential が取れる OS・アーキテクチャに限定する（`uds_security` のテストと同じ条件）。
    #[cfg(any(
        target_os = "macos",
        all(
            target_os = "linux",
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    ))]
    mod peercred {
        use super::*;

        fn noop_connect(path: &Path) -> Result<UdsStream, PluginError> {
            UdsStream::connect(
                path,
                Duration::from_secs(2),
                &mut crate::audit::NoopPeerAuthObserver,
            )
        }

        /// PLUG-12・SEC-4: accept 側で期待 UID をずらすと拒否 1 件が記録され、エラーに UID を含まない。
        #[test]
        fn plug12_sec4_accept_uid_mismatch_emits_one_audit_event() {
            let me = crate::sys::effective_uid();
            let (mut l, dir) = audit_listener("acc-mm");
            l.inner.set_expected_uid_for_test(me.wrapping_add(1));
            let path = l.path().to_path_buf();
            let t = std::thread::spawn(move || {
                let _ = noop_connect(&path);
            });
            let mut rec = Recorder::default();
            let e = l.accept(Duration::from_secs(5), &mut rec).unwrap_err();
            t.join().unwrap();
            assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            assert_eq!(
                e.message(),
                "peer credential does not match the current user"
            );
            assert!(!e.to_string().contains(&me.to_string()));
            assert_eq!(
                rec.0,
                vec![rejection(
                    PeerAuthOp::Accept,
                    PeerAuthRejectReason::UidMismatch,
                    me.wrapping_add(1),
                    Some(me),
                    l.path()
                )]
            );
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-12・SEC-4: 同一 UID の受理では記録 0 件。
        #[test]
        fn plug12_sec4_accept_same_uid_emits_no_audit_event() {
            let (l, dir) = audit_listener("acc-ok");
            let _c = noop_connect(l.path()).unwrap();
            let mut rec = Recorder::default();
            assert!(l.accept(Duration::from_secs(5), &mut rec,).is_ok());
            assert_eq!(rec.0, vec![]);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-12・SEC-4: connect 側で期待 UID をずらすと拒否 1 件が記録される。
        #[test]
        fn plug12_sec4_connect_uid_mismatch_emits_one_audit_event() {
            let me = crate::sys::effective_uid();
            let (l, dir) = audit_listener("con-mm");
            let mut rec = Recorder::default();
            let e = imp::StreamInner::connect_with_expected(
                l.path(),
                Duration::from_secs(2),
                me.wrapping_add(1),
                &mut rec,
            )
            .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            assert!(!e.to_string().contains(&me.to_string()));
            assert_eq!(
                rec.0,
                vec![rejection(
                    PeerAuthOp::Connect,
                    PeerAuthRejectReason::UidMismatch,
                    me.wrapping_add(1),
                    Some(me),
                    l.path()
                )]
            );
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-12・SEC-4: 通常の connect では記録 0 件。
        #[test]
        fn plug12_sec4_connect_same_uid_emits_no_audit_event() {
            let (l, dir) = audit_listener("con-ok");
            let mut rec = Recorder::default();
            assert!(UdsStream::connect(l.path(), Duration::from_secs(2), &mut rec,).is_ok());
            assert_eq!(rec.0, vec![]);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-12・SEC-4: pid 不一致は接続ごとに 1 件、正しい pid の受理は 0 件。
        #[test]
        fn plug12_sec4_accept_peer_pid_mismatch_emits_one_event_per_rejection() {
            let me = std::process::id();
            let uid = crate::sys::effective_uid();
            let (l, dir) = audit_listener("pid-mm");
            let _c1 = noop_connect(l.path()).unwrap();
            let _c2 = noop_connect(l.path()).unwrap();
            let mut rec = Recorder::default();
            let e = l
                .accept_peer_pid(
                    Duration::from_millis(500),
                    me.wrapping_add(1),
                    &mut || None,
                    &mut rec,
                )
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::Timeout);
            let one = || RecordedRejection {
                expected_pid: Some(me.wrapping_add(1)),
                peer_pid: Some(me),
                ..rejection(
                    PeerAuthOp::Accept,
                    PeerAuthRejectReason::PidMismatch,
                    uid,
                    Some(uid),
                    l.path(),
                )
            };
            assert_eq!(rec.0, vec![one(), one()]);
            // 正しい pid の受理は記録を増やさない。
            let _c3 = noop_connect(l.path()).unwrap();
            let mut rec2 = Recorder::default();
            assert!(
                l.accept_peer_pid(Duration::from_secs(2), me, &mut || None, &mut rec2)
                    .is_ok()
            );
            assert_eq!(rec2.0, vec![]);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// 台本つき listener（UID 不一致を `n` 件積む）に、`conns` 本を事前接続して返す。
        fn scripted_listener(
            tag: &str,
            mismatches: usize,
            conns: usize,
        ) -> (UdsListener, std::path::PathBuf, Vec<UdsStream>) {
            let me = crate::sys::effective_uid();
            let (l, dir) = audit_listener(tag);
            for _ in 0..mismatches {
                l.inner.push_peer_uid_for_test(Ok(me.wrapping_add(1)));
            }
            let cs = (0..conns)
                .map(|_| noop_connect(l.path()).unwrap())
                .collect();
            (l, dir, cs)
        }

        fn uid_mm_event(l: &UdsListener) -> RecordedRejection {
            let me = crate::sys::effective_uid();
            rejection(
                PeerAuthOp::Accept,
                PeerAuthRejectReason::UidMismatch,
                me,
                Some(me.wrapping_add(1)),
                l.path(),
            )
        }

        /// 監査イベントの (連続回数, 待ち ms) だけを記録する observer。
        #[derive(Default)]
        struct StreakRecorder(Vec<(Option<u32>, Option<u64>)>);
        impl PeerAuthObserver for StreakRecorder {
            fn on_rejection(&mut self, e: &crate::audit::PeerAuthRejection<'_>) {
                self.0.push((e.consecutive_rejections, e.backoff_ms));
            }
        }

        /// PLUG-12・REPAIR-5・REPAIR-4（#4684）: 常駐用の受付は peer 拒否の連続回数と待ちを監査イベントに載せ、
        /// 4 件目から待ちを入れ、合格した接続の受理で連続回数を戻す。待ち切れでは戻さない。
        #[test]
        fn plug12_accept_with_backoff_reports_streak_and_resets_on_accept() {
            let me = crate::sys::effective_uid();
            let (l, dir, mut cs) = scripted_listener("bo", 5, 4);
            let mut b = PeerRejectBackoff::default();
            let mut rec = StreakRecorder::default();
            let wait = Duration::from_secs(5);
            for _ in 0..4 {
                let e = l.accept_with_backoff(wait, &mut b, &mut rec).unwrap_err();
                assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            }
            // 待ち切れは連続回数を戻さず、通知もしない。
            let e = l
                .accept_with_backoff(Duration::from_millis(50), &mut b, &mut rec)
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::Timeout);
            // 5 件目の拒否は 20ms の待ちを入れてから返す。
            cs.push(noop_connect(l.path()).unwrap());
            let t = Instant::now();
            l.accept_with_backoff(wait, &mut b, &mut rec).unwrap_err();
            assert!(
                t.elapsed() >= Duration::from_millis(20),
                "{:?}",
                t.elapsed()
            );
            let want = [(1, 0), (2, 0), (3, 0), (4, 10), (5, 20)];
            assert_eq!(rec.0, want.map(|(n, w)| (Some(n), Some(w))).to_vec());
            // 合格した接続の受理で戻る。次の拒否は 1 件目。
            cs.push(noop_connect(l.path()).unwrap());
            assert!(l.accept_with_backoff(wait, &mut b, &mut rec).is_ok());
            l.inner.push_peer_uid_for_test(Ok(me.wrapping_add(1)));
            cs.push(noop_connect(l.path()).unwrap());
            l.accept_with_backoff(wait, &mut b, &mut rec).unwrap_err();
            assert_eq!(rec.0.get(5), Some(&(Some(1), Some(0))));
            // peer UID の取得不能も拒否の通知を伴うので数える（`Internal`）。
            l.inner.push_peer_uid_for_test(Err(PluginError::new(
                PluginErrorCode::Internal,
                "peer uid lookup failed",
            )));
            cs.push(noop_connect(l.path()).unwrap());
            let e = l.accept_with_backoff(wait, &mut b, &mut rec).unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::Internal);
            assert_eq!(rec.0.get(6), Some(&(Some(2), Some(0))));
            assert_eq!(rec.0.len(), 7);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-12・SEC-4・PLUG-7: 起動経路は UID 不一致を切断して継続し、後続の正しい子を受理する。
        #[test]
        fn plug12_accept_peer_pid_continues_after_uid_mismatch_and_accepts_child() {
            let me = std::process::id();
            let (l, dir, _cs) = scripted_listener("uid-cont", 1, 2);
            let mut rec = Recorder::default();
            assert!(
                l.accept_peer_pid(Duration::from_secs(5), me, &mut || None, &mut rec)
                    .is_ok()
            );
            assert_eq!(rec.0, vec![uid_mm_event(&l)]);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-12・REPAIR-5: 上限ちょうどまでは継続し、超えると固定文言の PermissionDenied。
        #[test]
        fn plug12_accept_peer_pid_uid_mismatch_limit_boundary() {
            let me = std::process::id();
            let limit = UDS_ACCEPT_PEER_REJECTION_LIMIT as usize;
            // (a) 上限ちょうど: 継続して受理する。
            let (l, dir, _cs) = scripted_listener("uid-lim-a", limit, limit + 1);
            let mut rec = Recorder::default();
            assert!(
                l.accept_peer_pid(Duration::from_secs(5), me, &mut || None, &mut rec)
                    .is_ok()
            );
            assert_eq!(rec.0.len(), limit);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
            // (b) 上限超過: 最後の 1 件も通知してから打ち切る。
            let (l, dir, _cs) = scripted_listener("uid-lim-b", limit + 1, limit + 1);
            let mut rec = Recorder::default();
            let e = l
                .accept_peer_pid(Duration::from_secs(5), me, &mut || None, &mut rec)
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            assert_eq!(e.message(), "too many rejected peer connections");
            assert!(
                !e.to_string()
                    .contains(&crate::sys::effective_uid().to_string())
            );
            assert_eq!(rec.0.len(), limit + 1);
            assert!(
                rec.0
                    .iter()
                    .all(|ev| ev.reason == PeerAuthRejectReason::UidMismatch)
            );
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-7・REPAIR-5: pid 不一致も同じ上限に合算される。
        #[test]
        fn plug12_accept_peer_pid_pid_mismatch_counts_toward_limit() {
            let me = std::process::id();
            let limit = UDS_ACCEPT_PEER_REJECTION_LIMIT as usize;
            // pid 不一致のみ: limit + 1 件で打ち切り。
            let (l, dir, _cs) = scripted_listener("pid-lim", 0, limit + 1);
            let mut rec = Recorder::default();
            let e = l
                .accept_peer_pid(
                    Duration::from_secs(5),
                    me.wrapping_add(1),
                    &mut || None,
                    &mut rec,
                )
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            assert_eq!(e.message(), "too many rejected peer connections");
            assert_eq!(rec.0.len(), limit + 1);
            assert!(
                rec.0
                    .iter()
                    .all(|ev| ev.reason == PeerAuthRejectReason::PidMismatch)
            );
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
            // 混在: UID 不一致 limit 件 + pid 不一致 1 件で打ち切り。
            let (l, dir, _cs) = scripted_listener("mix-lim", limit, limit + 1);
            let mut rec = Recorder::default();
            let e = l
                .accept_peer_pid(
                    Duration::from_secs(5),
                    me.wrapping_add(1),
                    &mut || None,
                    &mut rec,
                )
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            assert_eq!(rec.0.len(), limit + 1);
            assert_eq!(rec.0[limit].reason, PeerAuthRejectReason::PidMismatch);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-12・SEC-4: UID 取得失敗は 1 回で即エラー（継続しない）。
        #[test]
        fn plug12_accept_peer_pid_uid_unavailable_fails_immediately() {
            let me = std::process::id();
            let (l, dir, _cs) = scripted_listener("uid-unavail", 0, 2);
            l.inner.push_peer_uid_for_test(Err(PluginError::new(
                PluginErrorCode::Internal,
                "peer uid lookup failed",
            )));
            let mut rec = Recorder::default();
            let e = l
                .accept_peer_pid(Duration::from_secs(5), me, &mut || None, &mut rec)
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::Internal);
            assert_eq!(rec.0.len(), 1);
            assert_eq!(rec.0[0].reason, PeerAuthRejectReason::PeerUidUnavailable);
            assert_eq!(rec.0[0].peer_uid, None);
            assert_eq!(rec.0[0].code, PluginErrorCode::Internal);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-12: 公開 accept は拒否 1 件で返り、1 呼び出しで 1 接続しか消費しない。
        #[test]
        fn plug12_public_accept_uid_mismatch_returns_without_looping() {
            let (l, dir, _cs) = scripted_listener("pub-once", 1, 2);
            let mut rec = Recorder::default();
            let e = l.accept(Duration::from_secs(5), &mut rec).unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            assert_eq!(rec.0.len(), 1);
            let mut rec2 = Recorder::default();
            assert!(l.accept(Duration::from_secs(5), &mut rec2).is_ok());
            assert_eq!(rec2.0, vec![]);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-7・REPAIR-5: UID 不一致で継続する前にも abort を確認する。
        #[test]
        fn plug7_abort_is_checked_after_uid_mismatch() {
            let me = std::process::id();
            let (l, dir, _cs) = scripted_listener("uid-abort", 1, 1);
            let mut rec = Recorder::default();
            let mut calls = 0u32;
            let start = std::time::Instant::now();
            let e = l
                .accept_peer_pid(
                    Duration::from_secs(30),
                    me,
                    &mut || {
                        calls += 1;
                        Some(PluginError::new(
                            PluginErrorCode::Unavailable,
                            "child exited",
                        ))
                    },
                    &mut rec,
                )
                .unwrap_err();
            assert_eq!(e.code(), PluginErrorCode::Unavailable);
            assert_eq!(calls, 1);
            assert!(start.elapsed() < Duration::from_secs(10));
            assert_eq!(rec.0.len(), 1);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }

        /// PLUG-12・SEC-4・A5: 監査枠を使い切っていても不一致接続は Err のまま（受理に倒れない）で、
        /// 集約件数が増える。
        #[test]
        fn plug12_sec4_audit_sink_overflow_does_not_admit_connection() {
            let me = crate::sys::effective_uid();
            let (mut l, dir) = audit_listener("overflow");
            l.inner.set_expected_uid_for_test(me.wrapping_add(1));
            let mut obs = crate::audit::JsonLinesPeerAuthObserver::new();
            let p = Path::new("/x.sock");
            for _ in 0..crate::audit::PEER_AUTH_AUDIT_LOG_CAPACITY {
                obs.on_rejection(&PeerAuthRejection {
                    op: PeerAuthOp::Accept,
                    reason: PeerAuthRejectReason::UidMismatch,
                    code: PluginErrorCode::PermissionDenied,
                    expected_uid: 1,
                    peer_uid: Some(2),
                    expected_pid: None,
                    peer_pid: None,
                    consecutive_rejections: None,
                    backoff_ms: None,
                    socket_path: p,
                });
            }
            let path = l.path().to_path_buf();
            let t = std::thread::spawn(move || {
                let _ = noop_connect(&path);
            });
            let e = l.accept(Duration::from_secs(5), &mut obs).unwrap_err();
            t.join().unwrap();
            assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
            assert_eq!(obs.len(), crate::audit::PEER_AUTH_AUDIT_LOG_CAPACITY);
            assert_eq!(obs.coalesced_rejections(), 1);
            drop(l);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// PLUG-12・SEC-4: peer UID 取得失敗の拒否は peer_uid なしの行になる（実 socket では取得失敗を
    /// 再現できないため、拒否の材料から組んだイベントで行を固定する）。
    #[cfg(unix)]
    #[test]
    fn plug12_sec4_peer_uid_unavailable_is_recorded_without_peer_uid() {
        let ev = PeerAuthRejection {
            op: PeerAuthOp::Connect,
            reason: PeerAuthRejectReason::PeerUidUnavailable,
            code: PluginErrorCode::Internal,
            expected_uid: 1000,
            peer_uid: None,
            expected_pid: None,
            peer_pid: None,
            consecutive_rejections: None,
            backoff_ms: None,
            socket_path: Path::new("/x.sock"),
        };
        assert_eq!(
            ev.to_json_line(),
            "{\"event\":\"plugin_peer_auth\",\"op\":\"connect\",\"outcome\":\"error\",\"reason\":\"peer_uid_unavailable\",\"code\":\"INTERNAL\",\"expected_uid\":1000,\"socket_path\":\"/x.sock\"}"
        );
    }
}

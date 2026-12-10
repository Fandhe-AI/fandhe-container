//! macOS ホストからゲストの待ち受けポートへの VZ vsock 接続（MAC-4・TASK-191・#2272）。
//!
//! - OS 非依存層: ポートの検証済み型 [`VsockPort`]・構造化エラー [`VsockConnectError`]・同時接続の上限と
//!   期限つきの待ち。Linux の `make test` で検証する（REPAIR-12）。
//! - macOS 限定層: `vm::Vm::connect_vsock`。VZ の呼び出しは `sys` に閉じる。
//! - 期限（REPAIR-5）: ゲストが待ち受けていないと VZ は完了を通知しない（Apple の doc）。待ちは必ず期限で戻り、
//!   期限後に届いた接続はその場で閉じる。待ちの枠は期限で返り、完了の有無に依らない。VZ が持ち続ける
//!   完了の block は別の上限（[`MAX_VSOCK_REQUESTS_OUTSTANDING`]）で数え、無制限には溜めない。
//! - 実機で未確認（REPAIR-3）: 待ち受けなしのときに完了の block が解放されるか・接続 fd の意味論は #2282 で記録する。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::vm::{MAX_OP_TIMEOUT, MIN_OP_TIMEOUT};

/// 接続の完了を待つ既定の期限（`docs/design/macos-shared-vm.md` の期限の表）。
pub const DEFAULT_VSOCK_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// VM ごとに同時に結果を待てる `connect_vsock` の呼び出しの上限。超えた要求は `TooManyInFlight`。
///
/// 枠は呼び出しが戻るときに返る。期限切れの後も VZ が保持する完了の block は数えない（閉じた送り手だけを持ち、
/// 遅れて届いた fd は閉じる）。保持された block の数は VZ の解放に依存し、実機での確認は #2282。
pub const MAX_VSOCK_CONNECTS_IN_FLIGHT: usize = 8;

/// VM ごとに VZ へ出したまま完了していない接続要求の上限。超えると VZ へ出さず `TooManyOutstanding`。
///
/// ゲストが待ち受けないと VZ は完了の block を持ち続け、取消の API も無いため、待ちの枠とは別に数える。
/// 数は完了の block が呼ばれるか解放されると戻り、VM が停止（`Stopped`・`Error`）すると 0 に戻る。
/// VM を破棄すれば数ごと消える。
pub const MAX_VSOCK_REQUESTS_OUTSTANDING: usize = 32;

/// 予約値 `VMADDR_PORT_ANY`（接続先に使えない）。
const VMADDR_PORT_ANY: u32 = u32::MAX;

/// 接続先のゲストのポート番号（`VMADDR_PORT_ANY` を表現できない検証済み型。REPAIR-2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VsockPort(u32);

impl VsockPort {
    /// `VMADDR_PORT_ANY`（`u32::MAX`）は `InvalidPort` で拒否する。
    pub fn try_new(port: u32) -> Result<VsockPort, VsockConnectError> {
        if port == VMADDR_PORT_ANY {
            return Err(VsockConnectError::InvalidPort { port });
        }
        Ok(VsockPort(port))
    }

    /// 検証済みの接続先ポート番号（`VMADDR_PORT_ANY` 以外）を返す。
    pub fn get(self) -> u32 {
        self.0
    }
}

/// vsock 接続のエラー（ERR-1・REPAIR-4。`code()` は機械可読、`message()` は英語）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VsockConnectError {
    /// 接続先に使えないポート番号。
    InvalidPort { port: u32 },
    /// 期限が `MIN_OP_TIMEOUT..=MAX_OP_TIMEOUT` の外。
    InvalidTimeout {
        requested: Duration,
        min: Duration,
        max: Duration,
    },
    /// VM に virtio-vsock デバイスが無い。
    NoSocketDevice,
    /// VM が実行中でない（停止中の VM へは接続を要求しない）。
    NotRunning,
    /// 完了待ちの接続が上限に達している。
    TooManyInFlight { limit: usize },
    /// VZ へ出したまま完了していない要求が上限に達している（VZ へは出していない）。
    TooManyOutstanding { limit: usize },
    /// 期限内に完了しなかった（ゲストが待ち受けていない場合を含む）。
    Timeout { port: u32, after: Duration },
    /// VZ が接続の失敗を返した。`domain` は NSError の domain（128 文字まで）。
    ConnectFailed {
        port: u32,
        domain: String,
        code: isize,
    },
    /// 完了の通知が届く前に通知経路が失われた。
    CallbackLost { port: u32 },
    /// 成功の通知だったが、使える fd が得られなかった。
    InvalidDescriptor { port: u32 },
}

impl VsockConnectError {
    /// 機械可読なエラーコード。
    pub fn code(&self) -> &'static str {
        match self {
            VsockConnectError::InvalidPort { .. } => "vsock.invalid_port",
            VsockConnectError::InvalidTimeout { .. } => "vsock.invalid_timeout",
            VsockConnectError::NoSocketDevice => "vsock.no_socket_device",
            VsockConnectError::NotRunning => "vsock.not_running",
            VsockConnectError::TooManyInFlight { .. } => "vsock.too_many_in_flight",
            VsockConnectError::TooManyOutstanding { .. } => "vsock.too_many_outstanding",
            VsockConnectError::Timeout { .. } => "vsock.timeout",
            VsockConnectError::ConnectFailed { .. } => "vsock.connect_failed",
            VsockConnectError::CallbackLost { .. } => "vsock.callback_lost",
            VsockConnectError::InvalidDescriptor { .. } => "vsock.invalid_descriptor",
        }
    }

    /// 人間可読なメッセージ（英語）。`domain` はエスケープしない（出力形式に応じて呼び出し元がエスケープする）。
    pub fn message(&self) -> String {
        match self {
            VsockConnectError::InvalidPort { port } => {
                format!("vsock port {port} cannot be used as a destination")
            }
            VsockConnectError::InvalidTimeout {
                requested,
                min,
                max,
            } => format!("vsock connect timeout {requested:?} is outside {min:?}..={max:?}"),
            VsockConnectError::NoSocketDevice => {
                "virtual machine has no virtio socket device".to_string()
            }
            VsockConnectError::NotRunning => "virtual machine is not running".to_string(),
            VsockConnectError::TooManyInFlight { limit } => {
                format!("too many vsock connections in flight (limit {limit})")
            }
            VsockConnectError::TooManyOutstanding { limit } => {
                format!("too many uncompleted vsock connect requests (limit {limit})")
            }
            VsockConnectError::Timeout { port, after } => {
                format!("vsock connect to port {port} did not complete within {after:?}")
            }
            VsockConnectError::ConnectFailed { port, domain, code } => {
                format!("vsock connect to port {port} failed ({domain}, code {code})")
            }
            VsockConnectError::CallbackLost { port } => {
                format!("completion of vsock connect to port {port} was lost")
            }
            VsockConnectError::InvalidDescriptor { port } => {
                format!("vsock connect to port {port} returned no usable file descriptor")
            }
        }
    }
}

impl std::fmt::Display for VsockConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for VsockConnectError {}

/// 期限が `MIN_OP_TIMEOUT..=MAX_OP_TIMEOUT` に収まるかを検証する。
// macOS 限定の `Vm::connect_vsock` だけが使う内部項目。他 OS ではテストからのみ参照されるため、この項目に限り dead_code を許容する。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn validate_timeout(timeout: Duration) -> Result<(), VsockConnectError> {
    if (MIN_OP_TIMEOUT..=MAX_OP_TIMEOUT).contains(&timeout) {
        return Ok(());
    }
    Err(VsockConnectError::InvalidTimeout {
        requested: timeout,
        min: MIN_OP_TIMEOUT,
        max: MAX_OP_TIMEOUT,
    })
}

/// 結果を待っている `connect_vsock` の呼び出しを数える（VM ごとに 1 つ）。
// macOS 限定の `Vm::connect_vsock` だけが使う内部項目。他 OS ではテストからのみ参照されるため、この項目に限り dead_code を許容する。
#[derive(Debug, Default)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct InFlight(Arc<AtomicUsize>);

/// 待ちの枠 1 つ。呼び出し元のスタックで持ち、drop で枠を返す（VZ の block へ渡さない）。
// macOS 限定の `Vm::connect_vsock` だけが使う内部項目。他 OS ではテストからのみ参照されるため、この項目に限り dead_code を許容する。
#[derive(Debug)]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) struct Permit(Arc<AtomicUsize>);

// macOS 限定の `Vm::connect_vsock` だけが使う内部項目。他 OS ではテストからのみ参照されるため、この項目に限り dead_code を許容する。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
impl InFlight {
    /// 上限未満なら枠を取る。上限なら `TooManyInFlight`。
    pub(crate) fn try_acquire(&self) -> Result<Permit, VsockConnectError> {
        self.0
            .try_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_VSOCK_CONNECTS_IN_FLIGHT).then_some(n + 1)
            })
            .map(|_| Permit(Arc::clone(&self.0)))
            .map_err(|_| VsockConnectError::TooManyInFlight {
                limit: MAX_VSOCK_CONNECTS_IN_FLIGHT,
            })
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// VZ へ出したまま完了していない接続要求を数える（VM ごとに 1 つ。`Core` が持ち、停止で戻す）。
#[derive(Debug, Clone, Default)]
pub(crate) struct Outstanding(Arc<Mutex<OutstandingCount>>);

#[derive(Debug, Default)]
struct OutstandingCount {
    /// `reset` ごとに進む。前の世代の要求の完了は数を減らさない。
    epoch: u64,
    count: usize,
}

/// 未完了の要求 1 つ。VZ へ渡す完了の block の中で持ち、block の呼び出しか解放（drop）で数を戻す。
#[derive(Debug)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) struct Issued {
    counter: Arc<Mutex<OutstandingCount>>,
    epoch: u64,
}

fn lock_count(m: &Mutex<OutstandingCount>) -> std::sync::MutexGuard<'_, OutstandingCount> {
    // 毒化しても数は壊れないため、中身をそのまま使う（VZ の block 内で panic させない）。
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Outstanding {
    /// 上限未満なら 1 つ数える。上限なら `TooManyOutstanding`。
    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn try_issue(&self) -> Result<Issued, VsockConnectError> {
        let mut c = lock_count(&self.0);
        if c.count >= MAX_VSOCK_REQUESTS_OUTSTANDING {
            return Err(VsockConnectError::TooManyOutstanding {
                limit: MAX_VSOCK_REQUESTS_OUTSTANDING,
            });
        }
        c.count += 1;
        Ok(Issued {
            counter: Arc::clone(&self.0),
            epoch: c.epoch,
        })
    }

    /// VM の停止で数を 0 に戻す（停止前の要求の完了は以後数えない）。
    pub(crate) fn reset(&self) {
        let mut c = lock_count(&self.0);
        c.epoch = c.epoch.wrapping_add(1);
        c.count = 0;
    }

    // driver の試験（unix 限定）だけが使う。
    #[cfg(all(test, unix))]
    pub(crate) fn count(&self) -> usize {
        lock_count(&self.0).count
    }
}

impl Drop for Issued {
    fn drop(&mut self) {
        let mut c = lock_count(&self.counter);
        if c.epoch == self.epoch {
            c.count = c.count.saturating_sub(1);
        }
    }
}

/// 完了の通知を `timeout` まで待つ。
///
/// 戻ると `rx` が破棄されるため、期限後に届いた値（接続の fd）は送り手の `try_send` の失敗とともに drop される。
// macOS 限定の `Vm::connect_vsock` だけが使う内部項目。他 OS ではテストからのみ参照されるため、この項目に限り dead_code を許容する。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn await_connect<T>(
    rx: Receiver<Result<T, VsockConnectError>>,
    port: VsockPort,
    timeout: Duration,
) -> Result<T, VsockConnectError> {
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(RecvTimeoutError::Timeout) => Err(VsockConnectError::Timeout {
            port: port.get(),
            after: timeout,
        }),
        Err(RecvTimeoutError::Disconnected) => {
            Err(VsockConnectError::CallbackLost { port: port.get() })
        }
    }
}

/// `connect_vsock` の 1 回の結果を 1 行の JSON にする（REPAIR-4）。
///
/// 成功・入力拒否・上限到達・期限切れ・停止中などの終了経路ごとに 1 行出す。`code` は
/// [`VsockConnectError::code`] の固定文字列で、VZ 由来の `domain` は含めない（エスケープ不要）。
/// `elapsed_ms` は呼び出しから戻るまでの所要時間。console_log の構造化ログと同じ形式に揃える。
// macOS 限定の `Vm::connect_vsock` だけが使う内部項目。他 OS ではテストからのみ参照されるため、この項目に限り dead_code を許容する。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn connect_log_line(
    port: u32,
    result: Result<(), &VsockConnectError>,
    elapsed: Duration,
) -> String {
    const PREFIX: &str = "{\"component\":\"platform-macos.vsock\",\"operation\":\"connect\"";
    let ms = elapsed.as_millis();
    match result {
        Ok(()) => format!("{PREFIX},\"result\":\"ok\",\"port\":{port},\"elapsed_ms\":{ms}}}"),
        Err(e) => format!(
            "{PREFIX},\"result\":\"error\",\"code\":\"{}\",\"port\":{port},\"elapsed_ms\":{ms}}}",
            e.code()
        ),
    }
}

/// 接続の結果を stderr へ 1 行で出す。書き込み失敗（EPIPE 等）では panic しない（`eprintln!` を使わない）。
// macOS 限定の `Vm::connect_vsock` だけが使う。他 OS では呼び出し元がコンパイルされないため、この項目に限り dead_code を許容する。
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn report_connect(port: u32, result: Result<(), &VsockConnectError>, elapsed: Duration) {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr().lock(),
        "{}",
        connect_log_line(port, result, elapsed)
    );
}

/// ゲストへの接続済みの vsock ストリーム（fd を所有し、drop で閉じる）。
#[cfg(unix)]
#[derive(Debug)]
pub struct VsockStream {
    fd: std::os::fd::OwnedFd,
    port: VsockPort,
}

#[cfg(unix)]
impl VsockStream {
    // macOS 限定の `Vm::connect_vsock` だけが使う内部項目。他 OS ではテストからのみ参照されるため、この項目に限り dead_code を許容する。
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn new(fd: std::os::fd::OwnedFd, port: VsockPort) -> VsockStream {
        VsockStream { fd, port }
    }

    /// 接続先のゲストのポート。
    pub fn port(&self) -> VsockPort {
        self.port
    }

    /// fd の所有を取り出す（I/O 共有層のトランスポートへ渡す呼び出し元向け）。
    pub fn into_owned_fd(self) -> std::os::fd::OwnedFd {
        self.fd
    }
}

#[cfg(unix)]
impl std::os::fd::AsFd for VsockStream {
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::sync_channel;

    /// MAC-4・#2272: `VMADDR_PORT_ANY` は拒否し、それ以外はそのまま保持する。
    #[test]
    fn mac4_2272_port_rejects_port_any() {
        assert_eq!(
            VsockPort::try_new(u32::MAX),
            Err(VsockConnectError::InvalidPort { port: u32::MAX })
        );
        assert_eq!(VsockPort::try_new(1024).map(VsockPort::get), Ok(1024));
        assert_eq!(VsockPort::try_new(0).map(VsockPort::get), Ok(0));
    }

    /// MAC-4・REPAIR-5: 期限は `MIN_OP_TIMEOUT..=MAX_OP_TIMEOUT` だけを受ける。
    #[test]
    fn mac4_2272_timeout_bounds() {
        assert_eq!(validate_timeout(MIN_OP_TIMEOUT), Ok(()));
        assert_eq!(validate_timeout(MAX_OP_TIMEOUT), Ok(()));
        assert_eq!(validate_timeout(DEFAULT_VSOCK_CONNECT_TIMEOUT), Ok(()));
        let too_long = MAX_OP_TIMEOUT + Duration::from_millis(1);
        assert_eq!(
            validate_timeout(too_long),
            Err(VsockConnectError::InvalidTimeout {
                requested: too_long,
                min: MIN_OP_TIMEOUT,
                max: MAX_OP_TIMEOUT,
            })
        );
        assert_eq!(
            validate_timeout(Duration::ZERO).map_err(|e| e.code()),
            Err("vsock.invalid_timeout")
        );
    }

    /// MAC-4・REPAIR-5: 完了待ちは上限 8 件で、枠を返すと再び取れる。
    #[test]
    fn mac4_2272_in_flight_limit() {
        let in_flight = InFlight::default();
        let mut permits: Vec<Permit> = (0..MAX_VSOCK_CONNECTS_IN_FLIGHT)
            .map(|_| in_flight.try_acquire().expect("under the limit"))
            .collect();
        assert_eq!(
            in_flight.try_acquire().map(|_| ()),
            Err(VsockConnectError::TooManyInFlight { limit: 8 })
        );
        drop(permits.pop());
        let again = in_flight.try_acquire().expect("a slot was returned");
        assert_eq!(in_flight.0.load(Ordering::Acquire), 8);
        drop(again);
        assert_eq!(in_flight.0.load(Ordering::Acquire), 7);
    }

    /// MAC-4・REPAIR-5: 届いた結果はそのまま返し、送り手が消えたら `CallbackLost`、届かなければ `Timeout`。
    #[test]
    fn mac4_2272_await_outcomes() {
        let port = VsockPort::try_new(5000).expect("valid port");
        let (tx, rx) = sync_channel::<Result<u8, VsockConnectError>>(1);
        tx.try_send(Ok(7)).expect("capacity 1");
        assert_eq!(await_connect(rx, port, MIN_OP_TIMEOUT), Ok(7));

        let (tx, rx) = sync_channel::<Result<u8, VsockConnectError>>(1);
        drop(tx);
        assert_eq!(
            await_connect(rx, port, MIN_OP_TIMEOUT),
            Err(VsockConnectError::CallbackLost { port: 5000 })
        );

        let (_tx, rx) = sync_channel::<Result<u8, VsockConnectError>>(1);
        assert_eq!(
            await_connect(rx, port, MIN_OP_TIMEOUT),
            Err(VsockConnectError::Timeout {
                port: 5000,
                after: MIN_OP_TIMEOUT
            })
        );
    }

    /// MAC-4・REPAIR-5: 期限後に届いた接続は送り手の側で drop され、相手側は EOF を読む（fd を残さない）。
    #[cfg(unix)]
    #[test]
    fn mac4_2272_late_connection_is_closed() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;

        let port = VsockPort::try_new(5001).expect("valid port");
        let (tx, rx) = sync_channel::<Result<std::os::fd::OwnedFd, VsockConnectError>>(1);
        assert_eq!(
            await_connect(rx, port, MIN_OP_TIMEOUT).map(|_| ()),
            Err(VsockConnectError::Timeout {
                port: 5001,
                after: MIN_OP_TIMEOUT
            })
        );
        let (late, mut peer) = UnixStream::pair().expect("socketpair");
        assert!(tx.try_send(Ok(late.into())).is_err());
        let mut buf = [0u8; 1];
        assert_eq!(peer.read(&mut buf).expect("read EOF"), 0);
    }

    /// REPAIR-4・MAC-4: 接続結果の構造化ログは終了経路ごとに固定の形で、所要時間を含む。
    #[test]
    fn mac4_2272_connect_log_line_is_stable() {
        assert_eq!(
            connect_log_line(1024, Ok(()), Duration::from_millis(3)),
            "{\"component\":\"platform-macos.vsock\",\"operation\":\"connect\",\"result\":\"ok\",\"port\":1024,\"elapsed_ms\":3}"
        );
        let timeout = VsockConnectError::Timeout {
            port: 1024,
            after: MIN_OP_TIMEOUT,
        };
        assert_eq!(
            connect_log_line(1024, Err(&timeout), Duration::from_millis(250)),
            "{\"component\":\"platform-macos.vsock\",\"operation\":\"connect\",\"result\":\"error\",\"code\":\"vsock.timeout\",\"port\":1024,\"elapsed_ms\":250}"
        );
        assert_eq!(
            connect_log_line(
                7,
                Err(&VsockConnectError::TooManyInFlight { limit: 8 }),
                Duration::ZERO
            ),
            "{\"component\":\"platform-macos.vsock\",\"operation\":\"connect\",\"result\":\"error\",\"code\":\"vsock.too_many_in_flight\",\"port\":7,\"elapsed_ms\":0}"
        );
    }

    /// ERR-1: code はドット区切りの固定値、message は英語でポートを含む。
    #[test]
    fn mac4_2272_error_code_and_message() {
        let err = VsockConnectError::ConnectFailed {
            port: 1024,
            domain: "VZErrorDomain".to_string(),
            code: 2,
        };
        assert_eq!(err.code(), "vsock.connect_failed");
        assert_eq!(
            err.message(),
            "vsock connect to port 1024 failed (VZErrorDomain, code 2)"
        );
        assert_eq!(
            VsockConnectError::NoSocketDevice.to_string(),
            "vsock.no_socket_device: virtual machine has no virtio socket device"
        );
    }
}

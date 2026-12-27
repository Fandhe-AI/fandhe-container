//! `exec --tty` の端末の受け渡しと入出力の中継（CLI-1・SUP-6・SEC-1・#5863）。
//!
//! - 端末はコンテナの devpts から割り当てる。スコープの内側の CLI が master を socket（自分の fd 0）で外側へ渡し、外側が
//!   master から読んで利用者の標準出力へ写す。利用者の端末の fd は内側へもコンテナへも渡さない（SEC-1）。
//! - 標準エラーは標準出力と混ざる（コマンドの fd 1 と 2 は同じ端末）。改行は端末の設定どおり CRLF で届く。
//! - `--interactive` との併用では、利用者の端末を raw モードにし（`sys::RawStdin`）、読んだバイトをそのまま master へ写す。
//!   Ctrl-C なども文字として届き、コンテナの端末がシグナルにする。標準入力が端末でなければ拒否する（docker/cli と同じ）。
//!   端末が渡るまでに打った文字は溜まり、後で届く。その間は Ctrl-C で中断できず、`--timeout` か [`HANDOVER_LIMIT`] で止まる。
//! - `--tty` だけなら標準入力を中継せず、端末でなくても受ける。コマンドが端末から読むと、入力が来ないまま `--timeout` まで待つ。
//! - 利用者の端末の設定は、正常終了・エラー・SIGINT・SIGTERM・SIGHUP で元へ戻す。SIGKILL では戻せない。
//! - 窓の大きさ: 始めの大きさは環境変数で内側へ渡し、コマンドの起動前に設定する。その後は、外側が子を待つ刻みごとに利用者の
//!   端末の大きさを読み、変わっていれば master に設定する（[`Window`]）。カーネルがコマンドへ `SIGWINCH` を届ける。
//!   利用者側の `SIGWINCH` は受けない。待ちは元から刻みで回っていて、読むだけなら登録前の変更も取りこぼさない。

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::mpsc::Sender;
use std::sync::{Arc, OnceLock, Weak};
use std::time::{Duration, Instant};

use fandhe_container_core::exec::{PtyMaster, WindowSize};
use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_supervisor::exec::ExecPtyEvent;
use fandhe_container_supervisor::stream_exec::channel::{
    ChannelError, HelperMessage, recv_from_helper, send_pty_master,
};

use super::{HANDOVER_BUDGET, relay, relay_user_input};

/// slave がすべて閉じた後の master の read が返す errno（`include/uapi/asm-generic/errno-base.h`）。
const EIO: i32 = 5;

/// 端末が外側へ渡るまでの上限（REPAIR-5）。raw モードの利用者は Ctrl-C で抜けられないので、起動が詰まったときに
/// `--tty` の既定の期限（1 時間）まで待たせない。
const HANDOVER_LIMIT: Duration = Duration::from_secs(60);

/// 試験専用: [`HANDOVER_LIMIT`] を差し替える環境変数（10 進ミリ秒。feature `start-test-support` のときだけ読む）。
#[cfg(feature = "start-test-support")]
const TEST_HANDOVER_MS_ENV: &str = "FANDHE_CONTAINER_TEST_EXEC_HANDOVER_MS";

/// 端末が外側へ渡るまでの上限（本番は [`HANDOVER_LIMIT`] 固定）。
fn handover_limit() -> Duration {
    #[cfg(feature = "start-test-support")]
    if let Some(limit) = super::test_millis(TEST_HANDOVER_MS_ENV) {
        return limit;
    }
    HANDOVER_LIMIT
}

/// 利用者の端末の始めの大きさ（`<行> <列>`）を内側へ渡す環境変数。
const WINDOW_SIZE_ENV: &str = "FANDHE_CONTAINER_EXEC_WINDOW_SIZE";

/// 内側の CLI: 外側が渡した始めの大きさ。無い・壊れているときは 0 行 0 列（大きさが不明な端末と同じ）。
pub(super) fn initial_size() -> WindowSize {
    std::env::var(WINDOW_SIZE_ENV)
        .ok()
        .and_then(|v| parse_size(&v))
        .unwrap_or(WindowSize::new(0, 0))
}

fn parse_size(text: &str) -> Option<WindowSize> {
    let (rows, cols) = text.split_once(' ')?;
    Some(WindowSize::new(rows.parse().ok()?, cols.parse().ok()?))
}

/// 利用者の端末の大きさ。標準出力、標準入力の順に、端末である方から読む。どちらも端末でなければ `None`。
fn user_size() -> Option<WindowSize> {
    WindowSize::of_terminal(std::io::stdout().as_fd())
        .or_else(|_| WindowSize::of_terminal(std::io::stdin().as_fd()))
        .ok()
}

/// 外側の CLI: 利用者の端末の大きさを、コンテナの端末へ写し続ける役。
pub(super) struct Window {
    /// コンテナの端末に設定済みの大きさ。
    applied: Option<WindowSize>,
    /// [`relay_output`] が受けた master。強い参照は持たない（読み手が閉じたら端末を閉じるため）。
    master: Arc<OnceLock<Weak<File>>>,
    /// master が届くまでの上限（[`handover_limit`]）。
    handover: Duration,
}

impl Window {
    /// 今の大きさを、内側が始めの大きさに使うよう `cmd` へ渡す。大きさが分からなければ、CLI を起動した環境に残る同名の
    /// 変数を内側へ継承させない（継承すると、その値がコンテナの端末の始めの大きさになる。#5983）。
    pub(super) fn start(cmd: &mut Command) -> Self {
        let applied = user_size();
        if let Some(size) = applied {
            cmd.env(WINDOW_SIZE_ENV, format!("{} {}", size.rows(), size.cols()));
        } else {
            cmd.env_remove(WINDOW_SIZE_ENV);
        }
        Self {
            applied,
            master: Arc::default(),
            handover: handover_limit(),
        }
    }

    /// [`relay_output`] が受けた master を置く場所。
    pub(super) fn slot(&self) -> Arc<OnceLock<Weak<File>>> {
        Arc::clone(&self.master)
    }

    /// 子を待つ期限。master が届くまでは、`started` から [`handover_limit`] と全体の期限 `total` の早い方。届けば `total`。
    pub(super) fn deadline(&self, started: Instant, total: Instant) -> Instant {
        match started.checked_add(self.handover) {
            Some(limit) if self.master.get().is_none() => limit.min(total),
            _ => total,
        }
    }

    /// 大きさが変わっていれば master に設定する。master が届く前の変更は、届いた後の呼び出しで設定する。
    /// 設定の失敗は次の変更まで放す（表示が崩れるだけで、コマンドの結果に影響しない）。
    pub(super) fn follow(&mut self) {
        let now = user_size();
        if now == self.applied {
            return;
        }
        if let (Some(size), Some(master)) = (now, self.master.get().and_then(Weak::upgrade)) {
            let master = master.as_fd().try_clone_to_owned().ok();
            if let Some(master) = master.and_then(|fd| PtyMaster::from_received(fd).ok()) {
                let _ = master.resize(size);
            }
            self.applied = now;
        }
    }
}

/// 内側の CLI が master を外側へ渡す口。
pub(super) struct TerminalChannel(UnixStream);

impl TerminalChannel {
    /// 内側の CLI の標準入力を口にする。socket でなければ拒否する（目印の環境変数を手で与えて内側を直接走らせたとき）。
    pub(super) fn new(stdin: BorrowedFd<'_>) -> Result<Self, TraitError> {
        let refused = || {
            TraitError::new(
                ErrorCode::FailedPrecondition,
                "the terminal channel inside the user scope must be a socket",
            )
        };
        let file = File::from(stdin.try_clone_to_owned().map_err(|_| refused())?);
        match file.metadata() {
            Ok(m) if m.file_type().is_socket() => {
                Ok(Self(UnixStream::from(std::os::fd::OwnedFd::from(file))))
            }
            _ => Err(refused()),
        }
    }

    /// [`ExecPtyEvent`] のフック。master を外側へ送り、自分の複製は閉じる。送れなければ exec を失敗させる。
    pub(super) fn hand_over(&self, event: ExecPtyEvent<'_>) -> Result<(), TraitError> {
        // 受け渡しの失敗は supervisor が exec の失敗として返すので、ここでは何もしない。
        let ExecPtyEvent::Master(master) = event else {
            return Ok(());
        };
        send_pty_master(&self.0, master.as_fd(), Instant::now() + HANDOVER_BUDGET)
            .map_err(|e| TraitError::new(e.code(), "failed to hand over the exec terminal"))
    }
}

/// 端末の出力。コマンド側がすべて閉じた後の `EIO` を EOF にする。
struct MasterOutput<'a>(&'a File);

impl Read for MasterOutput<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(buf) {
            Err(e) if e.raw_os_error() == Some(EIO) => Ok(0),
            other => other,
        }
    }
}

/// 利用者の端末 `from` の入力を master へ写す。`from` の終わりか、[`relay_output`] が master を手放した後の入力で止まる。
///
/// master は書く間だけ持つ。読み待ちの間も持つと、出力の読み手が閉じても端末が閉じない。
/// コマンドが読まない入力で書き込みが詰まっている間は閉じられず、`--timeout` で止まる。
///
/// エラーは `from` を読めないときだけ（終わりと区別する。ERR-1）。master へ書けないのはコマンド側が閉じたときで、
/// 結果はコマンドの終了コードが示す。
fn relay_input(mut from: impl Read, to: &Weak<File>) -> std::io::Result<()> {
    let mut buf = [0u8; 4096];
    loop {
        let n = match from.read(&mut buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
            return Ok(());
        };
        let Some(master) = to.upgrade() else {
            return Ok(());
        };
        if (&*master).write_all(chunk).is_err() {
            return Ok(());
        }
    }
}

/// 外側の CLI: `channel` から master を受け、コマンド側が端末を閉じるまで出力を `to` へ写す。`input`（`--interactive` の
/// とき。読めるかの確認が済んだ印と組）があれば、別のスレッドで master へ写す（[`relay_input`]。終わりは待たない）。
///
/// - 戻ると master を閉じる。コマンドが残っていれば `SIGHUP` が届く（`exec -t ... | head -1` で書き続けさせない）
/// - 受けた master への弱い参照を `slot` に置く（[`Window`] が大きさの設定に使う）
/// - 入力を読めなくなったら `failure` に記録する。コマンドは止めず（出力は最後まで写す）、終わった後に呼び出し側がエラーにする
/// - 渡す前に内側が終わったときは成功。失敗の理由は内側の終了コードとエラー行が示す
/// - エラー: 利用者へ出す固定文言
pub(super) fn relay_output(
    channel: UnixStream,
    deadline: Instant,
    input: Option<(File, Sender<()>)>,
    to: impl Write,
    slot: &OnceLock<Weak<File>>,
    failure: Arc<OnceLock<&'static str>>,
) -> Result<(), &'static str> {
    let master = match recv_from_helper(&channel, deadline) {
        Ok(HelperMessage::PtyMaster(master)) => master,
        Err(ChannelError::Closed) => return Ok(()),
        _ => return Err("failed to receive the exec terminal"),
    };
    let master = Arc::new(File::from(master.into_owned_fd()));
    let _ = slot.set(Arc::downgrade(&master));
    if let Some((from, checked)) = input {
        let to = Arc::downgrade(&master);
        std::thread::Builder::new()
            .name("exec-stdin".into())
            .spawn(move || {
                relay_user_input(from, checked, &failure, |from| relay_input(from, &to));
            })
            .map_err(|_| "failed to relay the standard input")?;
    }
    relay(MasterOutput(&master), to).map_err(|_| "failed to write the command output")
}

#[cfg(test)]
mod tests {
    use fandhe_container_core::exec::open_host_pty_for_test;

    use super::*;

    const _: () = assert!(EIO == libc::EIO);

    /// SEC-1・SUP-6・#5863: 内側は socket の標準入力だけを口にし、受け取った master をそのまま外側へ渡す。割り当ての失敗の
    /// 通知では何も送らず、口を閉じれば外側は成功で終わる（失敗は内側の終了コードとエラー行が示す）。
    #[test]
    fn sec1_sup6_5863_hands_the_master_over_a_socket_only() {
        let (reader, _writer) = std::io::pipe().unwrap();
        let refused = TerminalChannel::new(reader.as_fd()).err().unwrap();
        assert_eq!(refused.code(), ErrorCode::FailedPrecondition);

        let deadline = Instant::now() + Duration::from_secs(10);
        let (outer, inner) = UnixStream::pair().unwrap();
        let channel = TerminalChannel::new(inner.as_fd()).unwrap();
        drop(inner);
        let (master, slave) = open_host_pty_for_test(WindowSize::new(7, 9)).unwrap();
        channel.hand_over(ExecPtyEvent::Master(master)).unwrap();
        let Ok(HelperMessage::PtyMaster(received)) = recv_from_helper(&outer, deadline) else {
            panic!("the master must arrive");
        };
        received.resize(WindowSize::new(11, 13)).unwrap();
        assert_eq!(slave.window_size().unwrap(), WindowSize::new(11, 13));

        let failed = TraitError::new(ErrorCode::Internal, "no terminal");
        channel.hand_over(ExecPtyEvent::Failed(&failed)).unwrap();
        drop(channel);
        let slot = OnceLock::new();
        let relayed = relay_output(outer, deadline, None, Vec::new(), &slot, Arc::default());
        assert_eq!(relayed, Ok(()));
        assert!(slot.get().is_none());
    }

    /// REPAIR-5・#5863: 端末が渡るまでは 60 秒で打ち切り、渡った後は全体の期限まで待つ。
    #[test]
    fn repair5_5863_deadline_is_short_until_the_handover() {
        let window = Window {
            applied: None,
            master: Arc::default(),
            handover: HANDOVER_LIMIT,
        };
        let started = Instant::now();
        let after = |secs| started + Duration::from_secs(secs);
        assert_eq!(window.deadline(started, after(3600)), after(60));
        assert_eq!(window.deadline(started, after(5)), after(5));
        window.slot().set(Weak::new()).expect("empty slot");
        assert_eq!(window.deadline(started, after(3600)), after(3600));
    }

    /// CLI-1・#5863: 始めの大きさは `<行> <列>` だけを受け、壊れた値・範囲外は大きさ不明にする。
    #[test]
    fn cli1_5863_initial_size_format() {
        assert_eq!(parse_size("30 100"), Some(WindowSize::new(30, 100)));
        for bad in ["", "30", "30x100", "30 65536", "-1 80", "30 100 1"] {
            assert_eq!(parse_size(bad), None, "{bad:?}");
        }
    }

    /// ERR-1・#5863: 入力の終わりは成功、読み取りの失敗（ディレクトリの read は `EISDIR`）はエラーと区別する。
    #[test]
    fn err1_5863_input_failure_is_not_the_end_of_input() {
        assert!(relay_input(std::io::empty(), &Weak::new()).is_ok());
        assert!(relay_input(File::open("/").unwrap(), &Weak::new()).is_err());
    }
}

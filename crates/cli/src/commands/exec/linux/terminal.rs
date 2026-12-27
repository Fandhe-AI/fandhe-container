//! `exec --tty` の端末の受け渡しと入出力の中継（CLI-1・SUP-6・SEC-1・#5863）。
//!
//! - 端末はコンテナの devpts から割り当てる。スコープの内側の CLI が master を socket（自分の fd 0）で外側へ渡し、外側が
//!   master から読んで利用者の標準出力へ写す。利用者の端末の fd は内側へもコンテナへも渡さない（SEC-1）。
//! - 標準エラーは標準出力と混ざる（コマンドの fd 1 と 2 は同じ端末）。改行は端末の設定どおり CRLF で届く。
//! - `--interactive` との併用では、利用者の端末を raw モードにし（`sys::RawStdin`）、読んだバイトをそのまま master へ写す。
//!   Ctrl-C なども文字として届き、コンテナの端末がシグナルにする。標準入力が端末でなければ拒否する（docker/cli と同じ）。
//!   端末が渡るまでに打った文字は溜まり、後で届く。その間は Ctrl-C で中断できず、`--timeout` で止まる。
//! - `--tty` だけなら標準入力を中継せず、端末でなくても受ける。コマンドが端末から読むと、入力が来ないまま `--timeout` まで待つ。
//! - 利用者の端末の設定は、正常終了・エラー・SIGINT・SIGTERM・SIGHUP で元へ戻す。SIGKILL では戻せない。
//!
//! 未実装（REPAIR-3・#5863）: 窓の大きさの受け渡し（0 行 0 列のまま）。

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::BorrowedFd;
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::Sender;
use std::sync::{Arc, OnceLock, Weak};
use std::time::Instant;

use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_supervisor::exec::ExecPtyEvent;
use fandhe_container_supervisor::stream_exec::channel::{
    ChannelError, HelperMessage, recv_from_helper, send_pty_master,
};

use super::{HANDOVER_BUDGET, relay, relay_user_input};

/// slave がすべて閉じた後の master の read が返す errno（`include/uapi/asm-generic/errno-base.h`）。
const EIO: i32 = 5;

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
/// - 入力を読めなくなったら `failure` に記録する。コマンドは止めず（出力は最後まで写す）、終わった後に呼び出し側がエラーにする
/// - 渡す前に内側が終わったときは成功。失敗の理由は内側の終了コードとエラー行が示す
/// - エラー: 利用者へ出す固定文言
pub(super) fn relay_output(
    channel: UnixStream,
    deadline: Instant,
    input: Option<(File, Sender<()>)>,
    to: impl Write,
    failure: Arc<OnceLock<&'static str>>,
) -> Result<(), &'static str> {
    let master = match recv_from_helper(&channel, deadline) {
        Ok(HelperMessage::PtyMaster(master)) => master,
        Err(ChannelError::Closed) => return Ok(()),
        _ => return Err("failed to receive the exec terminal"),
    };
    let master = Arc::new(File::from(master.into_owned_fd()));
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
    use std::os::fd::AsFd as _;
    use std::time::Duration;

    use fandhe_container_core::exec::{WindowSize, open_host_pty_for_test};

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
        let relayed = relay_output(outer, deadline, None, Vec::new(), Arc::default());
        assert_eq!(relayed, Ok(()));
    }

    /// ERR-1・#5863: 入力の終わりは成功、読み取りの失敗（ディレクトリの read は `EISDIR`）はエラーと区別する。
    #[test]
    fn err1_5863_input_failure_is_not_the_end_of_input() {
        assert!(relay_input(std::io::empty(), &Weak::new()).is_ok());
        assert!(relay_input(File::open("/").unwrap(), &Weak::new()).is_err());
    }
}

//! `exec --tty` の端末の受け渡しと出力の中継（CLI-1・SUP-6・SEC-1・#5863）。
//!
//! - 端末はコンテナの devpts から割り当てる。スコープの内側の CLI が master を socket（自分の fd 0）で外側へ渡し、外側が
//!   master から読んで利用者の標準出力へ写す。利用者の端末の fd は内側へもコンテナへも渡さない（SEC-1）。
//! - 標準エラーは標準出力と混ざる（コマンドの fd 1 と 2 は同じ端末）。改行は端末の設定どおり CRLF で届く。
//! - 標準入力は中継しないので、利用者の標準入力・標準出力が端末でなくても受ける（`docker exec -t` と同じ。docker/cli が
//!   端末でない標準入力を拒否するのは `-i` との併用だけ）。コマンドが端末から読むと、入力が来ないまま `--timeout` まで待つ。
//!
//! 未実装（REPAIR-3・#5863）: `--interactive` との併用（使い方エラー）と、窓の大きさの受け渡し（0 行 0 列のまま）。

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::BorrowedFd;
use std::os::unix::fs::FileTypeExt as _;
use std::os::unix::net::UnixStream;
use std::time::Instant;

use fandhe_container_core::traits::{ErrorCode, TraitError};
use fandhe_container_supervisor::exec::ExecPtyEvent;
use fandhe_container_supervisor::stream_exec::channel::{
    ChannelError, HelperMessage, recv_from_helper, send_pty_master,
};

use super::{HANDOVER_BUDGET, relay};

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
struct MasterOutput(File);

impl Read for MasterOutput {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.0.read(buf) {
            Err(e) if e.raw_os_error() == Some(EIO) => Ok(0),
            other => other,
        }
    }
}

/// 外側の CLI: `channel` から master を受け、コマンド側が端末を閉じるまで出力を `to` へ写す。
///
/// - 戻ると master を閉じる。コマンドが残っていれば `SIGHUP` が届く（`exec -t ... | head -1` で書き続けさせない）
/// - 渡す前に内側が終わったときは成功。失敗の理由は内側の終了コードとエラー行が示す
/// - エラー: 利用者へ出す固定文言
pub(super) fn relay_output(
    channel: UnixStream,
    deadline: Instant,
    to: impl Write,
) -> Result<(), &'static str> {
    let master = match recv_from_helper(&channel, deadline) {
        Ok(HelperMessage::PtyMaster(master)) => master,
        Err(ChannelError::Closed) => return Ok(()),
        _ => return Err("failed to receive the exec terminal"),
    };
    relay(MasterOutput(File::from(master.into_owned_fd())), to)
        .map_err(|_| "failed to write the command output")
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
        assert_eq!(relay_output(outer, deadline, Vec::new()), Ok(()));
    }
}

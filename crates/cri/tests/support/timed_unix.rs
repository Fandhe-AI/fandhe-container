//! 読み取りの期限つきの UDS 接続（サーバーが先に閉じうる試験用。PLUG-12・CRI-5・REPAIR-5）。

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

/// `path` へ接続し、読み取りの期限を付ける。サーバーが先に閉じていれば期限なしで返す。
///
/// macOS は両方向が閉じた socket への setsockopt に EINVAL (22) を返す。その状態の読み書きは
/// 待たないので期限は要らない。切断されたことは呼び出し側が読み書きで確かめる。
pub fn connect_timed(path: &Path, limit: Duration) -> UnixStream {
    let s = UnixStream::connect(path).unwrap();
    match s.set_read_timeout(Some(limit)) {
        Ok(()) => {}
        Err(e) if cfg!(target_os = "macos") && e.raw_os_error() == Some(22) => {}
        Err(e) => panic!("set_read_timeout: {e}"),
    }
    s
}

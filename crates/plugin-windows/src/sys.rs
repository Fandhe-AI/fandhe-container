//! Win32 の FFI（`windows-sys`）。`unsafe` はこのモジュールに閉じる（coding-rust.md の事前承認の範囲・#4）。
//!
//! 用途: コンソールの制御イベント（Ctrl+C・Ctrl+Break）の受け口の登録（WIN-1・#4680）。

use std::io;

use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
pub(crate) use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};
use windows_sys::core::BOOL;

/// コンソールの制御イベントの受け口。真を返したイベントは処理済みとなり、既定の終了処理を止める。
///
/// システムが作る別スレッドから呼ばれる。中身は [`crate::on_console_ctrl`]（静的な `AtomicBool` への
/// 書き込みだけで panic しない）。
pub(crate) extern "system" fn console_ctrl(ctrl_type: u32) -> BOOL {
    BOOL::from(crate::on_console_ctrl(ctrl_type))
}

/// [`console_ctrl`] をプロセスの制御ハンドラの列へ足す。外す口は持たない。
pub(crate) fn add_console_ctrl_handler() -> io::Result<()> {
    // SAFETY: 渡すのは `'static` の関数ポインタと「追加」の真だけで、ポインタやバッファの受け渡しは無い。
    // 登録を外さないので、関数はプロセスの終了まで有効。関数は別スレッドから呼ばれるが、触るのは
    // `Sync` な静的値（`AtomicBool`）だけで、panic せず（unwind が FFI 境界を越えない）、ブロックしない。
    let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl), 1) };
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

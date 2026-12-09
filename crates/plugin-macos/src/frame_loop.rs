//! UDS フレーム受信ループの入口（本体は共有 crate `fandhe-container-plugin::frame_loop`。PLUG-1・MAC-1・REPAIR-1）。
//!
//! 本モジュールは `main.rs`・`adapter.rs`・結合試験の import を保つための再 export だけを持つ。本 crate は型つきの
//! 本体（`RuntimeRequest` / `RuntimeResponse`）だけを受け、型なしの `Vec<String>` 本体の受信ループは公開しない（MAC-4・#2281）。
//! 本 crate に固有なのはハンドラ（`adapter::MacosRuntimeAdapter`）と SIGTERM の停止フラグ（`crate::sys`・`main.rs`）。
//! バイナリ経由の結合試験は `tests/frame_loop.rs` に残る。

pub use fandhe_container_plugin::frame_loop::{
    FRAME_DEADLINE, IDLE_POLL, LoopExit, TypedRequestHandler, handle_typed_frame, serve_typed_until,
};

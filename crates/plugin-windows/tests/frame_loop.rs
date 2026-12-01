//! 生成バイナリを core 役のテストから駆動するフレーム送受信の結合試験（TASK-116.2・#393。REPAIR-12）。
//!
//! テスト側が `UdsListener` を bind して子（plugin-windows）を spawn し、子が connect してくる
//! 既存契約（core が bind・plugin が connect）どおりに往復させる。待ちはすべて期限つきで、超過時は
//! kill して失敗にする（REPAIR-5）。実行環境は unix のみ（plugin 境界機構の UDS が unix 限定のため）。
//! 本番の実行場所（Windows ホスト側か WSL2 内か）は未確定で、#1415 でオーナー判断待ち（WIN-1）。
//! 受信ループ本体の単体・結合試験は共有側 `crates/plugin`（#3776）に置き、本ファイルは実バイナリの
//! 終了コード・stderr・SIGTERM・アダプタ結線の契約を固定する。
//! 対応 ID: TASK-116・PLUG-1・PLUG-12・WIN-1・REPAIR-5。
#![cfg(unix)]

#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_plugin::{
    ControlMessage, FRAME_HEADER_LEN, Frame, FrameHeader, JsonLinesPeerAuthObserver,
    MAX_PAYLOAD_LEN, MessageId, PLUGIN_SOCKET_ENV, PROTOCOL_VERSION, PluginErrorCode, RpcTimeout,
    UdsListener, UdsStream, decode_message, encode_message,
};

const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-windows");
const WAIT: Duration = Duration::from_secs(30);

struct Harness {
    child: Child,
    stream: Option<UdsStream>,
    dir: PathBuf,
    sock: String,
}

impl Harness {
    fn start() -> Self {
        let dir = create_unique_dir();
        let sock = dir.join("p.sock").to_str().expect("utf8").to_string();
        let listener = UdsListener::bind(std::path::Path::new(&sock)).expect("bind");
        let child = Command::new(BIN)
            .env_clear()
            .env(PLUGIN_SOCKET_ENV, &sock)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn");
        let mut h = Self {
            child,
            stream: None,
            dir,
            sock,
        };
        let mut obs = JsonLinesPeerAuthObserver::new();
        h.stream = Some(
            listener
                .accept(Duration::from_secs(20), &mut obs)
                .expect("accept"),
        );
        h
    }

    fn stream(&mut self) -> &mut UdsStream {
        self.stream.as_mut().expect("stream")
    }

    /// 要求を送り、応答 1 件を受ける。
    fn call(&mut self, id: u64, body: &[&str]) -> ControlMessage<Vec<String>> {
        let f = request(id, body);
        self.stream()
            .write_frame(&f, RpcTimeout::default())
            .expect("write");
        let r = self
            .stream()
            .read_frame(RpcTimeout::default())
            .expect("read");
        decode_message(&r).expect("decode")
    }

    /// 接続を閉じて子の終了を待ち、(終了コード, stderr) を返す。
    fn finish(self) -> (i32, String) {
        self.finish_with(true)
    }

    /// `close` が偽なら接続を開いたまま子の自発的な終了を待つ（期限切れによる切断の検証用）。
    fn finish_with(mut self, close: bool) -> (i32, String) {
        if close {
            self.stream = None;
        }
        let start = Instant::now();
        let status = loop {
            if let Some(s) = self.child.try_wait().expect("try_wait") {
                break s;
            }
            if start.elapsed() > WAIT {
                let _ = self.child.kill();
                crate::reap::reap_or_report(&mut self.child, crate::reap::reap_within());
                panic!("plugin binary did not exit within deadline");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let mut err = String::new();
        if let Some(mut s) = self.child.stderr.take() {
            let _ = s.read_to_string(&mut err);
        }
        assert!(!err.contains(&self.sock), "stderr leaks socket path: {err}");
        (status.code().expect("exit code"), err)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.child.kill();
        crate::reap::reap_on_drop(&mut self.child);
        let _ = std::fs::remove_dir_all(&self.dir); // 排他作成した自前のディレクトリのみ
    }
}

fn create_unique_dir() -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    for n in 0..100u32 {
        let p = PathBuf::from("/tmp").join(format!("fc-pwl-{}-{nanos:x}-{n}", std::process::id()));
        match std::fs::DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => return p,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("create test dir: {e}"),
        }
    }
    panic!("could not create a unique test dir");
}

fn request(id: u64, body: &[&str]) -> Frame {
    encode_message(&ControlMessage::Request {
        id: MessageId::new(id),
        body: body.iter().map(|s| s.to_string()).collect::<Vec<String>>(),
    })
    .expect("encode")
}

fn expect_unimplemented(msg: ControlMessage<Vec<String>>, want_id: u64) {
    match msg {
        ControlMessage::Error { id, error } => {
            assert_eq!(id.get(), want_id);
            assert_eq!(error.code(), PluginErrorCode::Unimplemented);
            assert_eq!(error.message(), "operation is not implemented");
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// 切断後に読み取りが EOF（`Unavailable`）になることを確かめる。
fn expect_disconnected(h: &mut Harness) {
    let e = h
        .stream()
        .read_frame(RpcTimeout::default())
        .expect_err("connection must be closed");
    assert_eq!(e.code(), PluginErrorCode::Unavailable);
}

#[test]
fn task116_2_plug1_sequential_requests_keep_connection_and_exit_0_on_close() {
    let mut h = Harness::start();
    expect_unimplemented(h.call(1, &["kill", "a"]), 1);
    expect_unimplemented(h.call(2, &["list"]), 2);
    let (code, err) = h.finish();
    assert_eq!(code, 0, "{err}");
    assert_eq!(err, "");
}

#[test]
fn task116_2_plug1_idle_longer_than_poll_still_served() {
    let mut h = Harness::start();
    std::thread::sleep(Duration::from_millis(2500));
    expect_unimplemented(h.call(10, &["op"]), 10);
    let (code, err) = h.finish();
    assert_eq!(code, 0, "{err}");
}

#[test]
fn task116_2_plug1_empty_body_gets_invalid_argument_and_continues() {
    let mut h = Harness::start();
    match h.call(4, &[]) {
        ControlMessage::Error { id, error } => {
            assert_eq!(id.get(), 4);
            assert_eq!(error.code(), PluginErrorCode::InvalidArgument);
        }
        other => panic!("unexpected {other:?}"),
    }
    expect_unimplemented(h.call(5, &["op"]), 5);
    let (code, _) = h.finish();
    assert_eq!(code, 0);
}

#[test]
fn task116_2_plug1_corrupt_header_disconnects_with_code_4() {
    let mut h = Harness::start();
    expect_unimplemented(h.call(1, &["op"]), 1);
    let mut hdr = FrameHeader::new(0).expect("hdr").to_bytes();
    if let Some(b) = hdr.get_mut(FRAME_HEADER_LEN - 1) {
        *b ^= 0xff;
    }
    h.stream().write_all(&hdr).expect("write header");
    expect_disconnected(&mut h);
    let (code, err) = h.finish();
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("\"event\":\"plugin.frame_loop\""), "{err}");
    assert!(err.contains("\"code\":\"DATA_LOSS\""), "{err}");
}

/// テスト用の CRC-32C（ヘッダ CRC を正しく作るため。共有 crate の実装は非公開）。
fn crc32c(bytes: &[u8]) -> u32 {
    let mut c = !0u32;
    for b in bytes {
        c ^= u32::from(*b);
        for _ in 0..8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn raw_header(payload_len: u32) -> [u8; FRAME_HEADER_LEN] {
    let l = payload_len.to_le_bytes();
    let p = [PROTOCOL_VERSION, l[0], l[1], l[2], l[3]];
    let c = crc32c(&p).to_le_bytes();
    [p[0], p[1], p[2], p[3], p[4], c[0], c[1], c[2], c[3]]
}

#[test]
fn task116_2_plug1_test_crc_matches_shared_header_encoding() {
    assert_eq!(raw_header(5), FrameHeader::new(5).expect("hdr").to_bytes());
}

#[test]
fn task116_2_plug1_oversized_length_disconnects_without_body() {
    let mut h = Harness::start();
    h.stream()
        .write_all(&raw_header(MAX_PAYLOAD_LEN + 1))
        .expect("write header");
    expect_disconnected(&mut h);
    let (code, err) = h.finish();
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("\"code\":\"INVALID_ARGUMENT\""), "{err}");
}

#[test]
fn task116_2_plug1_checksum_mismatch_disconnects_with_code_4() {
    let mut h = Harness::start();
    let mut bytes = request(1, &["op"]).encode();
    if let Some(b) = bytes.last_mut() {
        *b ^= 0x01;
    }
    h.stream().write_all(&bytes).expect("write");
    expect_disconnected(&mut h);
    let (code, err) = h.finish();
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("\"code\":\"DATA_LOSS\""), "{err}");
}

#[test]
fn task116_2_plug1_response_envelope_is_protocol_violation() {
    let mut h = Harness::start();
    let f = encode_message(&ControlMessage::Response {
        id: MessageId::new(1),
        body: vec!["x".to_string()],
    })
    .expect("encode");
    h.stream()
        .write_frame(&f, RpcTimeout::default())
        .expect("write");
    expect_disconnected(&mut h);
    let (code, err) = h.finish();
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("\"code\":\"INVALID_ARGUMENT\""), "{err}");
}

#[test]
fn task116_2_plug1_stalled_partial_frame_times_out() {
    let mut h = Harness::start();
    let hdr = FrameHeader::new(0).expect("hdr").to_bytes();
    h.stream()
        .write_all(hdr.get(..3).expect("slice"))
        .expect("write");
    // 合計期限（10 秒）を超えて黙る。子は接続を開いたまま期限後に自発的に終了する。
    let (code, err) = h.finish_with(false);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("\"code\":\"TIMEOUT\""), "{err}");
}

/// アダプタ結線（TASK-116.3）: 妥当な create は platform-windows へ委譲され、unix ではその `UNIMPLEMENTED`
/// が Error フレームで返る。不正な create は `INVALID_ARGUMENT` で、どちらも接続は継続する。
#[test]
fn task116_3_plug1_adapter_delegates_and_maps_errors() {
    let mut h = Harness::start();
    let create = [
        "create",
        "c1",
        "Ubuntu",
        "prefer-virtiofs",
        "d",
        "C:\\data\\app",
        "ro",
    ];
    match h.call(1, &create) {
        ControlMessage::Error { id, error } => {
            assert_eq!(id.get(), 1);
            assert_eq!(error.code(), PluginErrorCode::Unimplemented);
            assert_eq!(
                error.message(),
                "WSL2 detection is only supported on Windows"
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    match h.call(2, &["create", "..", "Ubuntu", "prefer-virtiofs"]) {
        ControlMessage::Error { id, error } => {
            assert_eq!(id.get(), 2);
            assert_eq!(error.code(), PluginErrorCode::InvalidArgument);
            assert_eq!(error.message(), "invalid container id");
        }
        other => panic!("unexpected {other:?}"),
    }
    expect_unimplemented(h.call(3, &["list"]), 3);
    let (code, err) = h.finish();
    assert_eq!(code, 0, "{err}");
}

/// 子プロセスへ SIGTERM を送る（テスト側に FFI を足さないため `kill` コマンドを使う。自分が spawn した子の PID のみ）。
fn sigterm(h: &Harness) {
    let mut cmd = Command::new("kill");
    cmd.arg("-TERM").arg(h.child.id().to_string());
    let status = crate::reap::run_within(&mut cmd, crate::reap::reap_within())
        .unwrap_or_else(|e| panic!("sigterm to plugin child: {e}"));
    assert!(status.success());
}

#[test]
fn task116_5_plug1_ping_roundtrip_keeps_connection() {
    let mut h = Harness::start();
    let t = Instant::now();
    match h.call(1, &["ping"]) {
        ControlMessage::Response { id, body } => {
            assert_eq!(id.get(), 1);
            assert_eq!(body, vec!["pong".to_string()]);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(t.elapsed() < Duration::from_secs(10));
    expect_unimplemented(h.call(2, &["list"]), 2);
    let (code, err) = h.finish();
    assert_eq!(code, 0, "{err}");
}

#[test]
fn task116_5_win1_sigterm_idle_exits_zero() {
    let h = Harness::start();
    sigterm(&h);
    let (code, err) = h.finish_with(false);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("{\"event\":\"plugin.shutdown\",\"reason\":\"signal\"}"),
        "{err}"
    );
    assert!(!err.contains("plugin.cleanup"), "{err}");
}

#[test]
fn task116_5_win1_sigterm_after_request_exits_zero() {
    let mut h = Harness::start();
    assert!(matches!(
        h.call(1, &["ping"]),
        ControlMessage::Response { .. }
    ));
    sigterm(&h);
    let (code, err) = h.finish_with(false);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("plugin.shutdown"), "{err}");
}

#[test]
fn task116_5_win1_double_sigterm_exits_zero() {
    let h = Harness::start();
    sigterm(&h);
    sigterm(&h);
    let (code, err) = h.finish_with(false);
    assert_eq!(code, 0, "{err}");
}

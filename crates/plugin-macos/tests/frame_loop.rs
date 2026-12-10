//! 生成バイナリを core 役のテストから駆動するフレーム送受信の結合試験（TASK-115.2・#386。REPAIR-12）。
//!
//! テスト側が `UdsListener` を bind して子（plugin-macos）を spawn し、子が connect してくる
//! 既存契約（core が bind・plugin が connect）どおりに往復させる。待ちはすべて期限つきで、超過時は
//! kill して失敗にする（REPAIR-5）。UDS 実体が unix のみ（非 unix の `UdsListener::bind` は `Unimplemented`）のため unix に限定する。
//! 対応 ID: TASK-115・PLUG-1・PLUG-12・MAC-1・REPAIR-5。
#![cfg(unix)]

#[path = "../../core/tests/support/reap.rs"]
mod reap;
#[path = "support/typed.rs"]
mod typed;

use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_plugin::{
    ControlMessage, FRAME_HEADER_LEN, FrameHeader, JsonLinesPeerAuthObserver, MAX_PAYLOAD_LEN,
    MessageId, PLUGIN_SOCKET_ENV, PROTOCOL_VERSION, PluginErrorCode, RpcTimeout, RuntimeRequest,
    RuntimeResponse, UdsListener, UdsStream, decode_message, encode_message,
};
use typed::*;

const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-macos");
const WAIT: Duration = Duration::from_secs(30);

struct Harness {
    child: Child,
    stream: Option<UdsStream>,
    dir: PathBuf,
    sock: String,
}

impl Harness {
    fn start() -> Self {
        Self::start_inner(false)
    }

    /// `--share-root <dir>/share`・`--console-log-dir <dir>/logs` つきで起動する（MAC-4）。`dir` は実体パス。
    fn start_with_dirs() -> Self {
        Self::start_inner(true)
    }

    fn start_inner(dirs: bool) -> Self {
        let dir = create_unique_dir().canonicalize().expect("canonical dir");
        let sock = dir.join("p.sock").to_str().expect("utf8").to_string();
        let listener = UdsListener::bind(std::path::Path::new(&sock)).expect("bind");
        let mut args = Vec::new();
        if dirs {
            for (flag, sub) in [("--share-root", "share"), ("--console-log-dir", "logs")] {
                let d = dir.join(sub);
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&d)
                    .expect("dir");
                args.push(std::ffi::OsString::from(flag));
                args.push(d.into_os_string());
            }
        }
        let child = Command::new(BIN)
            .args(args)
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
    fn call(&mut self, id: u64, body: RuntimeRequest) -> ControlMessage<RuntimeResponse> {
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
        let p = PathBuf::from("/tmp").join(format!("fc-pmf-{}-{nanos:x}-{n}", std::process::id()));
        match std::fs::DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => return p,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => panic!("create test dir: {e}"),
        }
    }
    panic!("could not create a unique test dir");
}

/// 登録の無い id への kill・delete・state が `NOT_FOUND` を同じ `MessageId` で返す（MAC-4）。
fn expect_not_found(msg: ControlMessage<RuntimeResponse>, want_id: u64) {
    assert_eq!(expect_err(msg, want_id), not_found());
}

/// 登録の無い id への kill（中継しない往復の確認に使う）。
fn kill(id: &str) -> RuntimeRequest {
    let [k, _, _] = unregistered_ops(id);
    k
}

/// stderr を計測行（`plugin.op` の行の op 名）と、それ以外の行に分ける（REPAIR-4）。
fn split_stderr(err: &str) -> (Vec<&str>, Vec<&str>) {
    let head = "{\"event\":\"plugin.op\",\"op\":\"";
    let (ops, rest): (Vec<&str>, Vec<&str>) = err.lines().partition(|l| l.starts_with(head));
    let ops = ops
        .into_iter()
        .map(|l| {
            l.get(head.len()..)
                .and_then(|t| t.split('"').next())
                .unwrap_or("")
        })
        .collect();
    (ops, rest)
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
fn task115_2_plug1_sequential_requests_keep_connection_and_exit_0_on_close() {
    let mut h = Harness::start();
    for (i, req) in unregistered_ops("a").into_iter().enumerate() {
        let id = u64::try_from(i).expect("small") + 1;
        expect_not_found(h.call(id, req), id);
    }
    let (code, err) = h.finish();
    assert_eq!(code, 0, "{err}");
    let (ops, rest) = split_stderr(&err);
    assert_eq!(ops, ["kill", "delete", "state"], "{err}");
    assert!(rest.is_empty(), "{err}");
}

#[test]
fn task115_2_plug1_idle_longer_than_poll_still_served() {
    let mut h = Harness::start();
    std::thread::sleep(Duration::from_millis(2500));
    expect_not_found(h.call(10, kill("a")), 10);
    let (code, err) = h.finish();
    assert_eq!(code, 0, "{err}");
}

/// PLUG-1・#4691: 型つき本体として復号できない要求（暫定の文字列配列の本体・未知の操作）は応答せずに
/// 切断し、終了コード 4 で終わる（境界の契約が合わない相手と往復を続けない。fail-closed）。
#[test]
fn plug1_4691_untyped_body_disconnects_with_code_4() {
    for body in [
        serde_json::json!(["create", "a", "/k", "", "", ""]),
        serde_json::json!({"list": {}}),
    ] {
        let mut h = Harness::start();
        expect_not_found(h.call(1, kill("a")), 1);
        let f = encode_message(&ControlMessage::Request {
            id: MessageId::new(2),
            body,
        })
        .expect("encode");
        h.stream()
            .write_frame(&f, RpcTimeout::default())
            .expect("write");
        expect_disconnected(&mut h);
        let (code, err) = h.finish();
        assert_eq!(code, 4, "{err}");
        let (ops, rest) = split_stderr(&err);
        assert_eq!(ops, ["kill"], "{err}");
        assert_eq!(rest.len(), 1, "{err}");
        assert!(rest[0].starts_with("error: INVALID_ARGUMENT: "), "{err}");
    }
}

#[test]
fn task115_2_plug1_corrupt_header_disconnects_with_code_4() {
    let mut h = Harness::start();
    expect_not_found(h.call(1, kill("a")), 1);
    let mut hdr = FrameHeader::new(0).expect("hdr").to_bytes();
    if let Some(b) = hdr.get_mut(FRAME_HEADER_LEN - 1) {
        *b ^= 0xff;
    }
    h.stream().write_all(&hdr).expect("write header");
    expect_disconnected(&mut h);
    let (code, err) = h.finish();
    assert_eq!(code, 4, "{err}");
    let (ops, rest) = split_stderr(&err);
    assert_eq!(ops, ["kill"], "{err}");
    assert_eq!(rest.len(), 1, "{err}");
    assert!(rest[0].starts_with("error: DATA_LOSS: "), "{err}");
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
fn task115_2_plug1_test_crc_matches_shared_header_encoding() {
    assert_eq!(raw_header(5), FrameHeader::new(5).expect("hdr").to_bytes());
}

#[test]
fn task115_2_plug1_oversized_length_disconnects_without_body() {
    let mut h = Harness::start();
    h.stream()
        .write_all(&raw_header(MAX_PAYLOAD_LEN + 1))
        .expect("write header");
    expect_disconnected(&mut h);
    let (code, err) = h.finish();
    assert_eq!(code, 4, "{err}");
    assert!(err.starts_with("error: INVALID_ARGUMENT: "), "{err}");
}

#[test]
fn task115_2_plug1_checksum_mismatch_disconnects_with_code_4() {
    let mut h = Harness::start();
    let mut bytes = request(1, kill("a")).encode();
    if let Some(b) = bytes.last_mut() {
        *b ^= 0x01;
    }
    h.stream().write_all(&bytes).expect("write");
    expect_disconnected(&mut h);
    let (code, err) = h.finish();
    assert_eq!(code, 4, "{err}");
    assert!(err.starts_with("error: DATA_LOSS: "), "{err}");
}

#[test]
fn task115_2_plug1_response_envelope_is_protocol_violation() {
    let mut h = Harness::start();
    let f = encode_message(&ControlMessage::Response {
        id: MessageId::new(1),
        // 本体は要求として復号できる形にし、種別の違反の経路だけを見る。
        body: RuntimeRequest::Ping,
    })
    .expect("encode");
    h.stream()
        .write_frame(&f, RpcTimeout::default())
        .expect("write");
    expect_disconnected(&mut h);
    let (code, err) = h.finish();
    assert_eq!(code, 4, "{err}");
    assert_eq!(
        err.trim_end(),
        "error: INVALID_ARGUMENT: unexpected message kind for plugin"
    );
}

#[test]
fn task115_2_plug1_stalled_partial_frame_times_out() {
    let mut h = Harness::start();
    let hdr = FrameHeader::new(0).expect("hdr").to_bytes();
    h.stream()
        .write_all(hdr.get(..3).expect("slice"))
        .expect("write");
    // 合計期限（10 秒）を超えて黙る。子は接続を開いたまま期限後に自発的に終了する。
    let (code, err) = h.finish_with(false);
    assert_eq!(code, 4, "{err}");
    assert!(err.starts_with("error: TIMEOUT: "), "{err}");
}

/// 3 OS 共通の検証経路（TASK-115.3・#387・#4691・#2281）: 共有ルートとログの置き場所を起動引数で渡すと、create は
/// plugin 側で bundle を検証し、固定文言で断る。共有ルートの外の bind・`config.json` なし、の順に確かめる。いずれも登録
/// されず（start は NOT_FOUND）、接続は続き、入力値（パス）を反射しない。ゲストカーネルが無い場合は、ホストの
/// 状態に依らないよう adapter の単体試験（`with_guest_boot`）で確かめる。
#[test]
fn task115_3_plug1_4691_create_validates_bundle_with_fixed_messages() {
    let mut h = Harness::start_with_dirs();
    let dir = h.dir.join("share").join("SECRET");
    let bind = bundle(
        &dir,
        "bind",
        r#"{"root":{"path":"rootfs","readonly":true},
            "mounts":[{"destination":"/d","type":"bind","source":"/SECRET","options":["ro"]}]}"#,
    );
    let empty = dir.join("missing");
    std::fs::create_dir_all(&empty).expect("bundle dir");
    let missing =
        fandhe_container_plugin::RuntimeBundle::new(empty.to_str().expect("utf8")).expect("bundle");
    let cases = [
        (
            &bind,
            PluginErrorCode::InvalidArgument,
            "bind mount source must be an existing directory under a shared directory without symlinks",
        ),
        (
            &missing,
            PluginErrorCode::InvalidArgument,
            "bundle config.json could not be read",
        ),
    ];
    for (i, (b, code, msg)) in cases.into_iter().enumerate() {
        let id = u64::try_from(i).expect("small") + 1;
        assert_eq!(
            expect_err(h.call(id, create("a", b, None)), id),
            (code, msg.to_string())
        );
    }
    assert_eq!(
        expect_err(h.call(3, start("a")), 3),
        (PluginErrorCode::NotFound, "container not found".to_string())
    );
    expect_not_found(h.call(4, kill("a")), 4);
    let (code, err) = h.finish();
    assert_eq!(code, 0, "{err}");
    // 計測は create 2 回・start 1 回・kill 1 回。入力値は含まれない（REPAIR-4）。
    let ops: Vec<&str> = err
        .lines()
        .map(|l| l.split(",\"result\"").next().unwrap_or(""))
        .collect();
    assert_eq!(
        ops,
        vec![
            "{\"event\":\"plugin.op\",\"op\":\"create\"",
            "{\"event\":\"plugin.op\",\"op\":\"create\"",
            "{\"event\":\"plugin.op\",\"op\":\"start\"",
            "{\"event\":\"plugin.op\",\"op\":\"kill\"",
        ],
        "{err}"
    );
    assert!(!err.contains("SECRET"), "{err}");
}

/// MAC-4・#2281: 起動引数が無ければ、create は bundle に依らず固定文言の `FAILED_PRECONDITION` で断る（既定値なし）。
#[test]
fn mac4_2281_create_without_dir_arguments_is_rejected() {
    let mut h = Harness::start();
    let b = bundle(&h.dir.join("SECRET"), "ok", "{}");
    assert_eq!(
        expect_err(h.call(1, create("a", &b, None)), 1),
        (
            PluginErrorCode::FailedPrecondition,
            "no shared directories are configured for bundles".to_string()
        )
    );
    let (code, err) = h.finish();
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains("SECRET"), "{err}");
}

/// 子へ SIGTERM を送る（テスト側に FFI・依存を足さないため `kill` コマンドを使う）。
fn sigterm(h: &Harness) {
    let mut cmd = Command::new("kill");
    cmd.args(["-TERM", &h.child.id().to_string()]);
    let st = crate::reap::run_within(&mut cmd, crate::reap::reap_within())
        .unwrap_or_else(|e| panic!("sigterm to plugin child: {e}"));
    assert!(st.success());
}

/// TASK-115.5・PLUG-1: ping は pong を同じ MessageId で返し、接続は維持される。
#[test]
fn task115_5_plug1_ping_roundtrip_keeps_connection() {
    let mut h = Harness::start();
    let t = Instant::now();
    assert_eq!(
        expect_ok(h.call(11, RuntimeRequest::Ping), 11),
        RuntimeResponse::Pong
    );
    assert!(t.elapsed() < Duration::from_secs(10));
    expect_not_found(h.call(12, kill("a")), 12);
    let (code, err) = h.finish();
    assert_eq!(code, 0, "{err}");
    // ping は plugin.op 計測の対象外（計測は kill の 1 行だけ）。
    let ops: Vec<&str> = err.lines().filter(|l| l.contains("plugin.op")).collect();
    assert_eq!(ops.len(), 1, "{err}");
    assert!(
        ops.first()
            .is_some_and(|l| l.starts_with("{\"event\":\"plugin.op\",\"op\":\"kill\"")),
        "{err}"
    );
}

/// TASK-115.5・MAC-1: 接続を開いたまま SIGTERM を受けると、期限内に終了コード 0 で終わる。
#[test]
fn task115_5_mac1_sigterm_idle_exits_zero() {
    let h = Harness::start();
    sigterm(&h);
    let (code, err) = h.finish_with(false);
    assert_eq!(code, 0, "{err}");
    assert!(
        err.contains("{\"event\":\"plugin.shutdown\",\"reason\":\"signal\"}"),
        "{err}"
    );
}

/// TASK-115.5・MAC-1: 要求を 1 件処理した後の SIGTERM でも終了コード 0 で終わる。
#[test]
fn task115_5_mac1_sigterm_after_request_exits_zero() {
    let mut h = Harness::start();
    assert!(matches!(
        h.call(1, RuntimeRequest::Ping),
        ControlMessage::Response { .. }
    ));
    sigterm(&h);
    let (code, err) = h.finish_with(false);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("plugin.shutdown"), "{err}");
}

/// TASK-115.5・MAC-1: SIGTERM を続けて 2 回送ってもプロセスは殺されず終了コード 0 で終わる。
#[test]
fn task115_5_mac1_double_sigterm_exits_zero() {
    let h = Harness::start();
    sigterm(&h);
    sigterm(&h);
    let (code, err) = h.finish_with(false);
    assert_eq!(code, 0, "{err}");
}

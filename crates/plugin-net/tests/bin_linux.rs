//! ビルドした bin を起動側の試験から駆動する結合試験（PLUG-1・PLUG-12・NET-1・REPAIR-5・#4723）。Linux だけで動く。
//!
//! 別 UID の listener が要る 1 件は `#[ignore]`（実行方法は `AGENTS.md`「実機前提テスト」）。
#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/reap.rs"]
mod reap;
mod support;

use std::io::Write as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use fandhe_container_plugin::{
    NetworkRequest, NetworkResponse, PLUGIN_SOCKET_ENV, PluginErrorCode,
};
use support::{Host, assert_disconnected, attach, call, create, delete};

const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-net");
/// 製品の bridge の名前の接頭辞（`crates/net/src/network.rs` の `BRIDGE_PREFIX`）。
const BRIDGE_PREFIX: &str = "fcbr";
const DEADLINE: Duration = Duration::from_secs(60);

/// bin の終了を期限つきで待つスレッド。結果は（終了コード, stderr）。stdout は常に空。
type Running = std::thread::JoinHandle<(Option<i32>, String)>;

/// 環境変数を socket のパスだけにして起動する。`output_within` が期限を持つので、`join` も期限内に返る。
fn spawn(socket: &Path) -> Running {
    let socket = socket.to_owned();
    std::thread::spawn(move || {
        let mut cmd = Command::new(BIN);
        cmd.env_clear().env(PLUGIN_SOCKET_ENV, &socket);
        let out = reap::output_within(&mut cmd, DEADLINE).expect("plugin binary");
        assert_eq!(out.stdout, b"");
        let stderr = String::from_utf8(out.stderr).expect("stderr is UTF-8");
        let path = socket.to_str().expect("utf8");
        assert!(!stderr.contains(path), "stderr leaks socket path: {stderr}");
        (out.status.code(), stderr)
    })
}

fn wait(running: Running) -> (Option<i32>, String) {
    running.join().expect("plugin thread")
}

#[track_caller]
fn assert_failure_line(stderr: &str, op: &str, code: PluginErrorCode) {
    let prefix = format!(
        "level=error op={op} outcome=error code={} elapsed_us=",
        code.as_str()
    );
    assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
    assert!(stderr.starts_with(&prefix), "{stderr:?}");
}

/// 自プロセスの net namespace にある製品の bridge の名前（bin の子プロセスと同じ namespace）。
fn bridges() -> Vec<String> {
    std::fs::read_to_string("/proc/self/net/dev")
        .expect("net/dev")
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(n, _)| n.trim().to_owned())
        .filter(|n| n.starts_with(BRIDGE_PREFIX))
        .collect()
}

/// PLUG-1・PLUG-12・NET-1・REPAIR-3: 同一 UID の起動側へつながり、ping に応え、create・delete には bridge を作らずに
/// `UNIMPLEMENTED` を返し、切断で終了コード 0 になる（netlink へ進めば、権限の有無で別のコードか bridge になる）。
/// REPAIR-4: 終了時に、要求の値を含まない操作ごとの件数と所要時間を stderr へ出す。
#[test]
fn plug1_4723_bin_serves_requests_and_exits_0_on_close() {
    let before = bridges();
    let host = Host::bind();
    let running = spawn(&host.socket());
    let mut s = host.accept();
    assert_eq!(
        call(&mut s, 1, NetworkRequest::Ping),
        Ok(NetworkResponse::Pong)
    );
    assert_eq!(
        call(&mut s, 2, attach("web")),
        Err((
            PluginErrorCode::Unimplemented,
            "operation is not implemented".into()
        ))
    );
    for (id, request) in [(3, create("web", "10.89.1.0", 24)), (4, delete("web"))] {
        assert_eq!(
            call(&mut s, id, request),
            Err((
                PluginErrorCode::Unimplemented,
                "network state is not persisted yet".into()
            ))
        );
    }
    assert_eq!(bridges(), before);
    drop(s);
    let (exit, stderr) = wait(running);
    assert_eq!(exit, Some(0), "{stderr}");
    let lines: Vec<&str> = stderr.lines().collect();
    let expected = [
        ("attach", 0, 1),
        ("attach.UNIMPLEMENTED", 0, 1),
        ("create_network", 0, 1),
        ("create_network.UNIMPLEMENTED", 0, 1),
        ("delete_network", 0, 1),
        ("delete_network.UNIMPLEMENTED", 0, 1),
        ("ping", 1, 0),
    ];
    assert_eq!(lines.len(), expected.len() + 1, "{stderr}");
    for (line, (op, success, failure)) in lines.iter().zip(expected) {
        let prefix = format!(
            "{{\"event\":\"op_stats\",\"op\":\"net.rpc.{op}\",\"success\":{success},\"failure\":{failure},\"count\":1,\"min_us\":"
        );
        let rest = line
            .strip_prefix(&prefix)
            .unwrap_or_else(|| panic!("{op}: {line}"));
        assert!(rest.starts_with(|c: char| c.is_ascii_digit()), "{line}");
    }
    assert_eq!(
        lines[expected.len()],
        "{\"event\":\"op_stats_meta\",\"ops\":7,\"dropped_records\":0}"
    );
    for value in ["web", "10.89."] {
        assert!(!stderr.contains(value), "stderr leaks request: {stderr}");
    }
}

/// PLUG-1・REPAIR-2: 壊れたフレーム・上限超過・復号できない本体は、応答せずに切断して終了コード 4 になる。
#[test]
fn plug1_4723_bin_exits_4_on_rejected_frames() {
    for (case, bytes, code) in support::rejected_frames() {
        let host = Host::bind();
        let running = spawn(&host.socket());
        let mut s = host.accept();
        s.write_all(&bytes).expect("write");
        assert_disconnected(&mut s, case);
        let (exit, stderr) = wait(running);
        assert_eq!(exit, Some(4), "{case}: {stderr}");
        assert_failure_line(&stderr, "plugin.net.serve", code);
    }
}

/// PLUG-12: listener が無ければ socket を作らずに終了コード 3 で終わる。
#[test]
fn plug12_4723_bin_exits_3_without_listener() {
    let host = Host::bind();
    let missing = host.socket().with_file_name("missing.sock");
    let (exit, stderr) = wait(spawn(&missing));
    assert_eq!(exit, Some(3), "{stderr}");
    assert_failure_line(&stderr, "plugin.net.start", PluginErrorCode::NotFound);
    assert!(!missing.exists());
}

/// PLUG-12（実機前提）: 別 UID の listener へは 1 バイトも送らず、`PERMISSION_DENIED`・終了コード 3 で終わる。
///
/// socket と受信記録のファイルは人間が用意する。試験は読み取りと connect だけを行う。
#[test]
#[ignore = "requires a listening socket owned by another UID prepared by a human: PLUG-12, #4723"]
fn plug12_4723_bin_rejects_other_uid_listener() {
    let path = |key: &str| {
        let p = PathBuf::from(std::env::var_os(key).unwrap_or_else(|| panic!("{key} must be set")));
        assert!(p.is_absolute(), "{key} must be an absolute path");
        p
    };
    let socket = path("FANDHE_CONTAINER_TEST_OTHER_UID_SOCKET");
    let received = path("FANDHE_CONTAINER_TEST_OTHER_UID_RECEIVED_FILE");
    let meta = std::fs::symlink_metadata(&socket).expect("fixture socket");
    assert!(meta.file_type().is_socket(), "fixture must be a socket");
    let me = std::fs::metadata("/proc/self").expect("self").uid();
    assert_ne!(me, 0, "test must run as a non-root user");
    assert_ne!(meta.uid(), me, "fixture must be owned by a different UID");

    let (exit, stderr) = wait(spawn(&socket));
    assert_eq!(exit, Some(3), "{stderr}");
    // SEC-4: 1 行目が拒否の監査イベント（パスを含まないことは `spawn` が照合する）。
    let (audit, failure) = stderr.split_once('\n').expect("audit line");
    let expected = format!(
        "{{\"event\":\"plugin_peer_auth\",\"op\":\"connect\",\"outcome\":\"error\",\
         \"reason\":\"peer_uid_mismatch\",\"code\":\"PERMISSION_DENIED\",\
         \"expected_uid\":{me},\"peer_uid\":{}}}",
        meta.uid()
    );
    assert_eq!(audit, expected);
    assert_failure_line(
        failure,
        "plugin.net.start",
        PluginErrorCode::PermissionDenied,
    );
    let message = "message=\"peer credential does not match the current user\"\n";
    assert!(failure.ends_with(message), "{stderr:?}");
    // 記録の完了は plugin の終了と同期しないため、猶予の間 0 バイトのままであることを見続ける。
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(2) {
        let len = std::fs::metadata(&received).expect("received file").len();
        assert_eq!(len, 0, "listener must receive 0 bytes");
        std::thread::sleep(Duration::from_millis(20));
    }
}

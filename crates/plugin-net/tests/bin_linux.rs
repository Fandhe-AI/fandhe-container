//! ビルドした bin を起動側の試験から駆動する結合試験（PLUG-1・PLUG-12・NET-1・REPAIR-5・#4723）。Linux だけで動く。
//!
//! `CAP_NET_ADMIN` と別 UID の listener が要る 2 件は `#[ignore]`（実行方法は `AGENTS.md`「実機前提テスト」）。
#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/reap.rs"]
mod reap;
mod support;

use std::io::Write as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_plugin::{
    NetworkBody, NetworkNameBody, NetworkRequest, NetworkResponse, PLUGIN_SOCKET_ENV,
    PluginErrorCode,
};
use fandhe_container_plugin_net::netsetup::ReclaimStore;
use support::{Host, assert_disconnected, attach, call, cidr, create, delete, name};

const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-net");
const DEADLINE: Duration = Duration::from_secs(60);

/// bin の終了を期限つきで待つスレッド。結果は（終了コード, stderr）。stdout は常に空。
type Running = std::thread::JoinHandle<(Option<i32>, String)>;

/// 環境変数を socket のパスだけにして起動する。`output_within` が期限を持つので、`join` も期限内に返る。
/// 非 root では既定の状態ルートが決まらず、回収記録なしで動く。
fn spawn(socket: &Path) -> Running {
    spawn_with(socket, None)
}

/// `runtime_dir` を `XDG_RUNTIME_DIR`（非 root の既定の状態ルートの親）として渡して起動する。
fn spawn_with(socket: &Path, runtime_dir: Option<&Path>) -> Running {
    let socket = socket.to_owned();
    let runtime_dir = runtime_dir.map(Path::to_owned);
    std::thread::spawn(move || {
        let mut cmd = Command::new(BIN);
        cmd.env_clear().env(PLUGIN_SOCKET_ENV, &socket);
        cmd.envs(runtime_dir.map(|dir| ("XDG_RUNTIME_DIR", dir)));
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

/// PLUG-1・PLUG-12: 同一 UID の起動側へつながり、要求を順に処理し、切断で終了コード 0 になる。
#[test]
fn plug1_4723_bin_serves_requests_and_exits_0_on_close() {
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
    let error = call(&mut s, 3, delete("web")).expect_err("unknown network");
    assert_eq!(error.0, PluginErrorCode::NotFound, "{error:?}");
    drop(s);
    let (code, stderr) = wait(running);
    assert_eq!(code, Some(0), "{stderr}");
    // REPAIR-4: 終了時の JSON Lines は delete の失敗 1 件と末尾の集計行だけで、ネットワーク名を載せない。
    let lines: Vec<&str> = stderr.lines().collect();
    let [stats, meta] = lines.as_slice() else {
        panic!("unexpected stderr: {stderr:?}");
    };
    for field in [
        "\"op\":\"net.delete_network\"",
        "\"success\":0",
        "\"failure\":1",
    ] {
        assert!(stats.contains(field), "{field}: {stats}");
    }
    assert_eq!(
        *meta,
        "{\"event\":\"op_stats_meta\",\"ops\":1,\"dropped_records\":0}"
    );
    assert!(!stderr.contains("web"), "{stderr}");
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

/// NET-1・REPAIR-3: 既定の状態ルートに残る回収記録を起動時に読み、同じ名前の作成を断る。この接続で作っていない
/// ネットワークの記録は終了時に触れない。状態ルートを準備できなければ、接続せずに終了コード 1 で終わる。
///
/// 前提: 非 root で回す。root の状態ルートは `/run/fandhe-container` に固定で試験ごとに隔離できないため、
/// ホストの記録に触れないよう、root では最初の検査で失敗させる。
#[test]
fn net1_4723_bin_loads_reclaim_records_from_the_default_state_root() {
    let me = std::fs::metadata("/proc/self").expect("self").uid();
    assert_ne!(me, 0, "test must run as a non-root user");
    let host = Host::bind();
    let missing = host.dir().join("missing");
    let (exit, stderr) = wait(spawn_with(&host.socket(), Some(&missing)));
    assert_eq!(exit, Some(1), "{stderr}");
    assert_failure_line(&stderr, "plugin.net.start", PluginErrorCode::NotFound);

    let root = host.dir().join("fandhe-container");
    FileStateStore::open(StateRoot::resolve(Some(root.clone())).expect("root")).expect("state");
    let store = ReclaimStore::open(&root).expect("store");
    let record =
        "fandhe-net-claim v1\nnetwork=web\ntoken=fandhe-net:web:1:2:3\nbridge=1\ntable=1\n";
    store.save("web", record).expect("save");
    let running = spawn_with(&host.socket(), Some(host.dir()));
    let mut s = host.accept();
    let error = call(&mut s, 1, create("web", "10.89.1.0", 24)).expect_err("pending");
    assert_eq!(error.0, PluginErrorCode::AlreadyExists, "{error:?}");
    drop(s);
    let (exit, stderr) = wait(running);
    assert_eq!(exit, Some(0), "{stderr}");
    let stored = store.load().expect("load").claims;
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].record.as_deref(), Some(record));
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

/// 自プロセスの net namespace のインターフェース名（bin の子プロセスと同じ namespace）。
fn interfaces() -> Vec<String> {
    std::fs::read_to_string("/proc/self/net/dev")
        .expect("net/dev")
        .lines()
        .skip(2)
        .filter_map(|l| l.split_once(':'))
        .map(|(n, _)| n.trim().to_owned())
        .collect()
}

fn nft_tables() -> usize {
    let mut cmd = Command::new("nft");
    cmd.args(["list", "tables"]);
    let out = reap::output_within(&mut cmd, DEADLINE).expect("nft");
    assert!(out.status.success(), "nft list tables: {:?}", out.status);
    String::from_utf8(out.stdout).expect("utf8").lines().count()
}

/// NET-1（実機前提）: 実 netlink・nftables で create → delete を往復し、bridge と専用テーブルが増えて消える。
#[test]
#[ignore = "requires root (CAP_NET_ADMIN), nf_tables, nft and a private net namespace: NET-1, #4723"]
fn net1_4723_bin_create_delete_privileged() {
    // ホストの net namespace を触らない（fail-closed）。
    let ns = |p: &str| std::fs::metadata(p).expect("net namespace").ino();
    assert_ne!(
        ns("/proc/self/ns/net"),
        ns("/proc/1/ns/net"),
        "refusing to run in the initial net namespace: use `unshare --net`"
    );
    let (before_if, before_tables) = (interfaces(), nft_tables());
    let host = Host::bind();
    let running = spawn(&host.socket());
    let mut s = host.accept();
    assert_eq!(
        call(&mut s, 1, create("web", "10.89.1.0", 24)),
        Ok(NetworkResponse::NetworkCreated(NetworkBody {
            name: name("web"),
            subnet: cidr("10.89.1.0", 24),
        }))
    );
    assert_eq!(interfaces().len(), before_if.len() + 1);
    assert_eq!(nft_tables(), before_tables + 1);
    assert_eq!(
        call(&mut s, 2, delete("web")),
        Ok(NetworkResponse::NetworkDeleted(NetworkNameBody {
            name: name("web"),
        }))
    );
    assert_eq!(interfaces(), before_if);
    assert_eq!(nft_tables(), before_tables);
    // delete せずに切断しても、終了までに解放する。
    call(&mut s, 3, create("web", "10.89.1.0", 24)).expect("create");
    drop(s);
    let (exit, stderr) = wait(running);
    assert_eq!(exit, Some(0), "{stderr}");
    assert_eq!(interfaces(), before_if);
    assert_eq!(nft_tables(), before_tables);
}

//! ビルドした bin を起動側の試験から駆動する結合試験（PLUG-1・PLUG-12・NET-1・REPAIR-5・#4723）。Linux だけで動く。
//!
//! 別 UID の listener が要る 1 件と、カーネル資源を作る 1 件は `#[ignore]`（実行方法は `AGENTS.md`「実機前提テスト」）。
#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/reap.rs"]
mod reap;
mod support;

use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use fandhe_container_net::error::NetErrorCode;
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::network::{NetworkName, NetworkResourceNames};
use fandhe_container_net::network_store::{NetworkDefinition, NetworkStore};
use fandhe_container_net::nftables_batch::{NetlinkNetfilterSocket, NftFamily, TableGet};
use fandhe_container_plugin::{
    NetworkBody, NetworkNameBody, NetworkRequest, NetworkResponse, PLUGIN_SOCKET_ENV,
    PluginErrorCode, UdsStream,
};
use support::{
    Host, assert_disconnected, attach, attach_container, call, cidr, create, delete, detach, name,
};

const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-net");
/// 製品の bridge の名前の接頭辞（`crates/net/src/network.rs` の `BRIDGE_PREFIX`）。
const BRIDGE_PREFIX: &str = "fcbr";
const DEADLINE: Duration = Duration::from_secs(60);

/// bin の終了を期限つきで待つスレッド。結果は（終了コード, stderr）。stdout は常に空。
type Running = std::thread::JoinHandle<(Option<i32>, String)>;

/// 環境変数を socket のパスだけ、引数を状態ルートだけにして起動する。`output_within` が期限を持つので、`join` も期限内に返る。
fn spawn(socket: &Path, state_root: &Path) -> Running {
    let (socket, state_root) = (socket.to_owned(), state_root.to_owned());
    std::thread::spawn(move || {
        let mut cmd = Command::new(BIN);
        cmd.arg(format!("--state-root={}", state_root.display()))
            .env_clear()
            .env(PLUGIN_SOCKET_ENV, &socket);
        let out = reap::output_within(&mut cmd, DEADLINE).expect("plugin binary");
        assert_eq!(out.stdout, b"");
        let stderr = String::from_utf8(out.stderr).expect("stderr is UTF-8");
        for path in [&socket, &state_root] {
            let path = path.to_str().expect("utf8");
            assert!(!stderr.contains(path), "stderr leaks a path: {stderr}");
        }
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

fn prefix(addr: &str, len: u8) -> IpPrefix {
    IpPrefix::new(addr.parse().expect("addr"), len).expect("prefix")
}

/// 呼び出し側（本番では #5826）の代わりに、ネットワークの定義を書く。
fn define(state_root: &Path, definition: &NetworkDefinition) {
    if !state_root.exists() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(state_root)
            .expect("state root");
    }
    NetworkStore::open(state_root)
        .expect("store")
        .create(definition)
        .expect("definition");
}

fn bridge_definition(name: &str) -> NetworkDefinition {
    NetworkDefinition::bridge(name, prefix("10.89.1.0", 24)).expect("definition")
}

type Reply = Result<NetworkResponse, (PluginErrorCode, String)>;

fn failure(code: PluginErrorCode, message: &str) -> Reply {
    Err((code, message.to_owned()))
}

/// 切断して正常終了を確かめ、stderr の計測の `(操作名, 成功, 失敗)` を出力順に返す（REPAIR-4）。
/// 計測の取りこぼし（`dropped_records`）か、ほかの行があれば失敗する。
#[track_caller]
fn close(stream: UdsStream, running: Running) -> Vec<(String, u64, u64)> {
    drop(stream);
    let (exit, stderr) = wait(running);
    assert_eq!(exit, Some(0), "{stderr}");
    for value in ["web", "10.89."] {
        assert!(!stderr.contains(value), "stderr leaks request: {stderr}");
    }
    let (meta, stats): (Vec<&str>, Vec<&str>) = stderr
        .lines()
        .partition(|l| l.starts_with("{\"event\":\"op_stats_meta\",\"ops\":"));
    // RPC と net の記録器が 1 行ずつ出す。どちらも取りこぼしが無い。
    assert_eq!(meta.len(), 2, "{stderr}");
    for line in meta {
        assert!(line.ends_with(",\"dropped_records\":0}"), "{line}");
    }
    stats
        .into_iter()
        .map(|line| {
            let rest = line
                .strip_prefix("{\"event\":\"op_stats\",\"op\":\"")
                .unwrap_or_else(|| panic!("{line}"));
            let (op, rest) = rest.split_once("\",\"success\":").expect("op");
            let (success, rest) = rest.split_once(",\"failure\":").expect("success");
            let (failure, rest) = rest.split_once(",\"count\":").expect("failure");
            assert!(rest.contains(",\"min_us\":"), "{line}");
            (
                op.to_owned(),
                success.parse().expect("success"),
                failure.parse().expect("failure"),
            )
        })
        .collect()
}

fn count(ops: &[(String, u64, u64)], op: &str) -> Option<(u64, u64)> {
    ops.iter().find(|o| o.0 == op).map(|o| (o.1, o.2))
}

/// PLUG-1・PLUG-12・NET-1・REPAIR-3: 同一 UID の起動側へつながって ping に応える。状態ルートの無い create・attach・
/// detach・delete は、何も作らずに `NOT_FOUND`。netns 名にできない ID の attach は `INVALID_ARGUMENT`（#4724）。切断で終了コード 0 になり、要求ごとの計測を出す（REPAIR-4）。
#[test]
fn plug1_4723_bin_serves_requests_and_exits_0_on_close() {
    let before = bridges();
    let host = Host::bind();
    let running = spawn(&host.socket(), &host.state_root());
    let mut s = host.accept();
    assert_eq!(
        call(&mut s, 1, NetworkRequest::Ping),
        Ok(NetworkResponse::Pong)
    );
    assert_eq!(
        call(&mut s, 2, attach_container("web", "a_b"))
            .expect_err("id")
            .0,
        PluginErrorCode::InvalidArgument
    );
    for (id, request) in [
        (3, create("web", "10.89.1.0", 24)),
        (4, attach("web")),
        (5, detach("web")),
        (6, delete("web")),
    ] {
        assert_eq!(
            call(&mut s, id, request),
            failure(PluginErrorCode::NotFound, "network does not exist")
        );
    }
    assert!(!host.state_root().exists(), "plugin must not create it");
    assert_eq!(bridges(), before);
    let ops = close(s, running);
    let expected = [
        ("net.rpc.attach", 0, 2),
        ("net.rpc.attach.INVALID_ARGUMENT", 0, 1),
        ("net.rpc.attach.NOT_FOUND", 0, 1),
        ("net.rpc.create_network", 0, 1),
        ("net.rpc.create_network.NOT_FOUND", 0, 1),
        ("net.rpc.delete_network", 0, 1),
        ("net.rpc.delete_network.NOT_FOUND", 0, 1),
        ("net.rpc.detach", 0, 1),
        ("net.rpc.detach.NOT_FOUND", 0, 1),
        ("net.rpc.ping", 1, 0),
        ("network.store.open", 4, 0),
    ];
    assert_eq!(ops, expected.map(|(op, s, f)| (op.to_owned(), s, f)));
}

/// NET-1・PLUG-1: 引数の状態ルートにある定義を読む。定義と違う subnet の作成は `FAILED_PRECONDITION`、未作成の削除は
/// `NOT_FOUND`。どちらもカーネル資源に触れない（断る条件の一覧は `tests/recorded.rs`）。
#[test]
fn net1_4723_bin_reads_definitions_under_the_state_root() {
    let before = bridges();
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    let running = spawn(&host.socket(), &root);
    let mut s = host.accept();
    assert_eq!(
        call(&mut s, 1, create("web", "10.89.2.0", 24)),
        failure(
            PluginErrorCode::FailedPrecondition,
            "requested subnet does not match the network definition"
        )
    );
    assert_eq!(
        call(&mut s, 2, delete("web")),
        failure(PluginErrorCode::NotFound, "network does not exist")
    );
    let ops = close(s, running);
    assert_eq!(count(&ops, "net.rpc.create_network"), Some((0, 1)));
    assert_eq!(count(&ops, "net.rpc.delete_network"), Some((0, 1)));
    assert_eq!(count(&ops, "network.store.open"), Some((2, 0)));
    assert_eq!(bridges(), before);
}

/// NET-1・PLUG-1・D13（実機前提）: ある plugin のプロセスが作ったネットワークは、そのプロセスが終わっても残り、
/// 別のプロセスが記録から削除する。作成済みの作成は `ALREADY_EXISTS`、削除済みの削除は `NOT_FOUND`。
#[test]
#[ignore = "requires root in a fresh network namespace (unshare --net): NET-1, #4723"]
fn net1_4723_network_outlives_the_plugin_that_created_it() {
    let netns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).expect("netns");
    assert_ne!(netns("self"), netns("1"), "run under `unshare --net`");
    assert_eq!(bridges(), Vec::<String>::new());
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    let names = NetworkResourceNames::derive(&NetworkName::new("web").expect("name")).expect("web");
    let bridge = names.bridge().as_str().to_owned();
    let nft = NetlinkNetfilterSocket::open().expect("nft socket");
    let table = || {
        nft.table_info(
            &TableGet::new(NftFamily::Ipv4, names.table().clone()),
            Duration::from_secs(5),
        )
        .map(|_| ())
        .map_err(|e| e.code())
    };

    let running = spawn(&host.socket(), &root);
    let mut s = host.accept();
    assert_eq!(
        call(&mut s, 1, create("web", "10.89.1.0", 24)),
        Ok(NetworkResponse::NetworkCreated(NetworkBody {
            name: name("web"),
            subnet: cidr("10.89.1.0", 24),
        }))
    );
    assert_eq!(
        call(&mut s, 2, create("web", "10.89.1.0", 24)),
        failure(
            PluginErrorCode::AlreadyExists,
            "network is already realized"
        )
    );
    let ops = close(s, running);
    assert_eq!(count(&ops, "net.rpc.create_network"), Some((1, 1)));
    assert_eq!(count(&ops, "nftables.batch"), Some((1, 0)));
    assert_eq!(bridges(), [bridge]);
    assert_eq!(table(), Ok(()));

    let running = spawn(&host.socket(), &root);
    let mut s = host.accept();
    assert_eq!(
        call(&mut s, 1, delete("web")),
        Ok(NetworkResponse::NetworkDeleted(NetworkNameBody {
            name: name("web"),
        }))
    );
    assert_eq!(bridges(), Vec::<String>::new());
    assert_eq!(table(), Err(NetErrorCode::NotFound));
    assert_eq!(
        call(&mut s, 2, delete("web")),
        failure(PluginErrorCode::NotFound, "network does not exist")
    );
    let ops = close(s, running);
    assert_eq!(count(&ops, "net.rpc.delete_network"), Some((1, 1)));
}

/// PLUG-1・REPAIR-2: 壊れたフレーム・上限超過・復号できない本体は、応答せずに切断して終了コード 4 になる。
#[test]
fn plug1_4723_bin_exits_4_on_rejected_frames() {
    for (case, bytes, code) in support::rejected_frames() {
        let host = Host::bind();
        let running = spawn(&host.socket(), &host.state_root());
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
    let (exit, stderr) = wait(spawn(&missing, &host.state_root()));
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

    let (exit, stderr) = wait(spawn(&socket, Path::new("/nonexistent/fc-pnet-state")));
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

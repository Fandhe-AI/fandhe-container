//! ビルドした bin を起動側の試験から駆動する結合試験（PLUG-1・PLUG-12・NET-1・REPAIR-5・#4723・#4724）。Linux だけで動く。
//!
//! 別 UID の listener が要る 1 件と、カーネル資源を作る 22 件は `#[ignore]`（実行方法は `AGENTS.md`「実機前提テスト」）。
#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/reap.rs"]
mod reap;
mod support;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, FileTypeExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::traits::{
    self, AttachRequest, ContainerId, DeleteNetworkRequest, DetachRequest, NetworkPlugin as _,
};
use fandhe_container_net::dns_helper::DnsListenAddr;
use fandhe_container_net::dns_helper::detach::spawn_detached_dns_helper;
use fandhe_container_net::dns_helper::identity::read_identity;
use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::instrument::{NetOpRecorder, NoopNetOpRecorder};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::netns::{reuse_netns_id_of_for_test, run_after_next_pin_for_test};
use fandhe_container_net::network::{
    FailedAttachClaim, FailedCreateClaim, NetworkName, NetworkResourceNames, PortProtocol,
    PortPublish,
};
use fandhe_container_net::network_store::{
    HostGeneration, MemberIntent, MemberRecord, NetnsIdentity, NetworkDefinition, NetworkLockGuard,
    NetworkStore, RealizedIntent, RealizedOp, RealizedRecord, SyncFault, fail_syncs_of_for_test,
};
use fandhe_container_net::nftables_batch::{NetlinkNetfilterSocket, NftFamily, TableGet};
use fandhe_container_net::nftables_rules::RuleDump;
use fandhe_container_plugin::frame_loop::{LoopExit, serve_typed_until};
use fandhe_container_plugin::{
    JsonLinesPeerAuthObserver, NetworkAttachedBody, NetworkBody, NetworkMemberBody,
    NetworkNameBody, NetworkNetnsBody, NetworkRequest, NetworkResponse, NetworkRpcNetnsPath,
    PLUGIN_SOCKET_ENV, PluginErrorCode, RuntimeId, UdsStream,
};
use fandhe_container_plugin_net::recorded::{RecordedNetwork, netns_dir};
use fandhe_container_plugin_net::rpc::{NetworkRpcHandler, RpcNetwork as _};
use support::{
    Host, assert_disconnected, attach, attach_container, attach_publishing, call, cidr, create,
    delete, detach, detach_container, name, publish_tcp,
};

const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-net");
/// 製品の bridge の名前の接頭辞（`crates/net/src/network.rs` の `BRIDGE_PREFIX`）。
const BRIDGE_PREFIX: &str = "fcbr";
/// 製品の host 側 veth の名前の接頭辞（同じファイルの `VETH_HOST_PREFIX`）。
const VETH_PREFIX: &str = "fcvh";
const DEADLINE: Duration = Duration::from_secs(60);

/// plugin の終了を期限つきで待つスレッド。結果は（終了コード, stderr）。
type Running = std::thread::JoinHandle<(Option<i32>, String)>;

/// 環境変数を socket のパスだけ、引数を状態ルートだけにして起動する。`output_within` が期限を持つので、`join` も期限内に返る。
fn spawn(socket: &Path, state_root: &Path) -> Running {
    spawn_with(Command::new(BIN), socket, state_root)
}

/// [`spawn`] と同じ。ただし DNS ヘルパーの起動だけを [`start_unscoped`] に替えた plugin（[`plugin_role`]）を起動する。
fn spawn_attacher(socket: &Path, state_root: &Path) -> Running {
    spawn_with(attacher(&[]), socket, state_root)
}

/// [`plugin_role`] を起動するコマンド。`wrapper` は前に付けるコマンド（`unshare` など）。
fn attacher(wrapper: &[&str]) -> Command {
    let exe = std::env::current_exe().expect("test binary");
    let role = ["--exact", "--nocapture", "plugin_role", "--"].map(OsString::from);
    let mut words = wrapper.iter().map(OsString::from);
    let (mut cmd, rest) = match words.next() {
        Some(program) => (Command::new(program), Some(exe.into_os_string())),
        None => (Command::new(exe), None),
    };
    cmd.args(words).args(rest).args(role);
    cmd
}

/// 製品の起動の口の代わり。systemd の scope を作らず、ビルドした bin を直接 DNS ヘルパーとして起動する。
///
/// 製品の口は uid 0 を断る。この試験は `unshare -r` の root で流すので使えない（製品の口は `net_plugin_real` が通す）。
fn start_unscoped(
    guard: &NetworkLockGuard<'_>,
    listen: DnsListenAddr,
    timeout: Duration,
    recorder: &dyn NetOpRecorder,
) -> Result<(), NetError> {
    spawn_detached_dns_helper(guard, Path::new(BIN), listen, timeout, recorder).map(drop)
}

/// [`attacher`] が再実行する役。ヘルパーの起動のほかは bin の `linux::serve` と同じ。socket が無ければ何もしない。
#[test]
fn plugin_role() {
    let Some(socket) = std::env::var_os(PLUGIN_SOCKET_ENV) else {
        return;
    };
    let root = std::env::args()
        .find_map(|a| a.strip_prefix("--state-root=").map(PathBuf::from))
        .expect("state root");
    let mut observer = JsonLinesPeerAuthObserver::new();
    let mut stream =
        UdsStream::connect(Path::new(&socket), DEADLINE, &mut observer).expect("connect");
    let (rpc_ops, net_ops) = (Arc::new(OpRecorder::new()), Arc::new(OpRecorder::new()));
    let network =
        RecordedNetwork::new(root, Arc::clone(&net_ops)).with_helper_start_for_test(start_unscoped);
    let mut handler = NetworkRpcHandler::new(network, Arc::clone(&rpc_ops));
    let exit = serve_typed_until(&mut stream, &mut handler, &AtomicBool::new(false));
    for ops in [rpc_ops, net_ops] {
        if !ops.snapshot().is_empty() {
            ops.export_json_lines(Some(&mut std::io::stderr()))
                .expect("export");
        }
    }
    assert!(matches!(exit, Ok(LoopExit::PeerClosed)), "{exit:?}");
    // libtest に結果を書かせず、標準出力を読む側の照合を保つ。
    std::process::exit(0);
}

/// [`spawn`] と同じ。`cmd` は plugin を起動するコマンド（`unshare` を前に付けられる）。
fn spawn_with(mut cmd: Command, socket: &Path, state_root: &Path) -> Running {
    let (socket, state_root) = (socket.to_owned(), state_root.to_owned());
    std::thread::spawn(move || {
        cmd.arg(format!("--state-root={}", state_root.display()))
            .env_clear()
            .env(PLUGIN_SOCKET_ENV, &socket);
        let out = reap::output_within(&mut cmd, DEADLINE).expect("plugin binary");
        // bin は何も書かない。[`plugin_role`] では、始まる前に libtest が 1 行書く。
        let stdout = String::from_utf8_lossy(&out.stdout);
        let quiet = ["", "\nrunning 1 test\n"].contains(&&*stdout);
        assert!(quiet, "{stdout}{}", String::from_utf8_lossy(&out.stderr));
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
    links(BRIDGE_PREFIX)
}

/// 自プロセスの net namespace にある、名前が `prefix` で始まるデバイス。
fn links(prefix: &str) -> Vec<String> {
    std::fs::read_to_string("/proc/self/net/dev")
        .expect("net/dev")
        .lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(n, _)| n.trim().to_owned())
        .filter(|n| n.starts_with(prefix))
        .collect()
}

fn prefix(addr: &str, len: u8) -> IpPrefix {
    IpPrefix::new(addr.parse().expect("addr"), len).expect("prefix")
}

/// 本番の書き手（rootful の `network create`）の代わりに、ネットワークの定義を書く。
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

/// ホストの namespace では動かない（前提を満たさなければ、何も作る前に失敗する）。
///
/// PID 1 の namespace を読めなくても、初期でない user namespace の中（`unshare -r`）の root なら進める。ホストの
/// namespace への権限が無く、新しい namespace でなければ後の操作が EPERM になる（`unshare -r` だけで流すと、最初の
/// `mount --make-rprivate /` か bridge の作成で落ち、ホストのマウントもデバイスも変わらない）。
#[track_caller]
fn require_fresh_ns(kind: &str) {
    let ns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/{kind}"));
    let is_userns_root = || {
        let map = std::fs::read_to_string("/proc/self/uid_map").expect("uid_map");
        let map: Vec<_> = map.split_whitespace().collect();
        map.first() == Some(&"0") && map != ["0", "0", "4294967295"]
    };
    match ns("1") {
        Ok(host) => assert_ne!(
            ns("self").expect("namespace"),
            host,
            "run in a fresh {kind} namespace"
        ),
        Err(e) => assert!(
            e.kind() == std::io::ErrorKind::PermissionDenied && is_userns_root(),
            "namespace of PID 1: {e}"
        ),
    }
}

/// 外部コマンドを期限つきで実行し、成功を確かめる。
#[track_caller]
fn run(program: &str, args: &[&str]) {
    let out = reap::output_within(Command::new(program).args(args), DEADLINE).expect(program);
    assert!(out.status.success(), "{program} {args:?}: {out:?}");
}

/// 新しい network・mount namespace にいることを確かめ、マウントを private にする。shared な親の上で
/// 動かす試験は、この後に [`SharedParent`] を作る。
#[track_caller]
fn enter_private_mounts() {
    require_fresh_ns("net");
    require_fresh_ns("mnt");
    run("mount", &["--make-rprivate", "/"]);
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
    require_fresh_ns("net");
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
    // 更新の終わりを待つ空のバッチが 3 回（公開の照合はアドレスを付ける前と投入の前。#6174。詐称を落とす規則の読み戻し。
    // #6189）と、投入が 1 回。
    assert_eq!(count(&ops, "nftables.batch"), Some((4, 0)));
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

/// NET-1・PLUG-1・SEC-1・D12（実機前提）: attach は netns を作って veth でつなぎ、応答の (dev, ino) は pin の実体と一致する。
/// 接続したのと別のプロセスが記録だけで切り離し、veth・pin・記録を残さない。再 attach は `ALREADY_EXISTS`、2 回目の
/// detach は `NOT_FOUND`。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #4724"]
fn net1_4724_attach_is_detached_by_another_plugin_process() {
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    let pins = netns_dir(&root);
    // （確定したメンバーの ID, 意図記録の数, 接続の請求書の数）
    let records = || {
        let store = NetworkStore::open(&root).expect("store");
        let global = store.lock_global_exclusive().expect("global lock");
        let web = NetworkName::new("web").expect("name");
        let guard = global.lock_network(&web).expect("lock");
        let members = guard.members().expect("members");
        let ids: Vec<_> = members.iter().map(|m| m.id().as_str().to_owned()).collect();
        let intents = guard.member_intents().expect("intents").len();
        let claims = guard.reclaim_records().expect("reclaim").attach.len();
        (ids, intents, claims)
    };

    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
    let attached = call(&mut s, 2, attach("web"));
    let pin = std::fs::metadata(pins.join("c1")).expect("pin");
    let own = std::fs::metadata("/proc/self/ns/net").expect("own netns");
    assert_eq!(pin.dev(), own.dev(), "pin must be on nsfs");
    assert_ne!(pin.ino(), own.ino(), "container must get its own netns");
    assert_eq!(
        attached,
        Ok(NetworkResponse::Attached(NetworkAttachedBody {
            network: name("web"),
            container: RuntimeId::new("c1").expect("id"),
            address: cidr("10.89.1.2", 24),
            gateway: Some("10.89.1.1".parse().expect("addr")),
            netns: NetworkNetnsBody {
                name: name("c1"),
                path: NetworkRpcNetnsPath::new(pins.join("c1").to_str().expect("utf8"))
                    .expect("path"),
                dev: pin.dev(),
                ino: pin.ino(),
            },
        }))
    );
    assert_eq!(
        call(&mut s, 3, attach("web")),
        failure(PluginErrorCode::AlreadyExists, "member already exists")
    );
    let ops = close(s, running);
    assert_eq!(count(&ops, "net.rpc.attach"), Some((1, 1)));
    assert_eq!(links(VETH_PREFIX).len(), 1);
    assert_eq!(records(), (vec!["c1".to_owned()], 0, 0));

    let running = spawn(&host.socket(), &root);
    let mut s = host.accept();
    assert_eq!(
        call(&mut s, 1, detach("web")),
        Ok(NetworkResponse::Detached(NetworkMemberBody {
            network: name("web"),
            container: RuntimeId::new("c1").expect("id"),
        }))
    );
    assert_eq!(links(VETH_PREFIX), Vec::<String>::new());
    assert_eq!(records(), (vec![], 0, 0));
    // 置き場に残るのは、空になった所有記録のディレクトリだけ。
    let entries = |dir: &Path| -> Vec<_> {
        let dir = std::fs::read_dir(dir).expect("read_dir");
        dir.map(|e| e.expect("entry").file_name()).collect()
    };
    assert_eq!(entries(&pins), [".owned"]);
    assert_eq!(entries(&pins.join(".owned")), Vec::<OsString>::new());
    assert_eq!(
        call(&mut s, 2, detach("web")),
        failure(PluginErrorCode::NotFound, "member not found")
    );
    call(&mut s, 3, delete("web")).expect("delete");
    assert_eq!(bridges(), Vec::<String>::new());
    let ops = close(s, running);
    assert_eq!(count(&ops, "net.rpc.detach"), Some((1, 1)));
}

/// NET-1・SEC-1・#3074（実機前提）: 渡された capability だけで動く plugin で、操作ごとに要るものを確かめる。supervisor が渡す 3 つで
/// すべて通り、外すと、それを要る操作が失敗する（`CAP_NET_BIND_SERVICE` は接続だけ。#5837）。足りない権限で途中まで進んだ
/// 切り離しも、`CAP_NET_ADMIN`・`CAP_SYS_ADMIN` を渡し直せば片付く。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #3074"]
fn sec1_3074_operations_need_exactly_the_listed_capabilities() {
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    // `caps` だけを持つ plugin を起動して 1 往復する。断られたら code を返す。
    let with = |caps: &str, body| {
        let sets = ["--inh-caps", "--ambient-caps", "--bounding-set"]
            .map(|set| format!("{set}=-all,{caps}"));
        let [inh, ambient, bounding] = sets.each_ref().map(String::as_str);
        let cmd = attacher(&["setpriv", inh, ambient, bounding]);
        let running = spawn_with(cmd, &host.socket(), &root);
        let mut s = host.accept();
        let reply = call(&mut s, 1, body);
        close(s, running);
        reply.map(drop).map_err(|(code, _)| code)
    };
    const BOTH: &str = "+net_admin,+sys_admin";
    const ALL: &str = "+net_admin,+sys_admin,+net_bind_service";
    // 作る側は権限の不足、片付ける側は「残りがある」として返る。
    let denied = Err(PluginErrorCode::PermissionDenied);
    let stuck = Err(PluginErrorCode::Internal);

    let create = || create("web", "10.89.1.0", 24);
    assert_eq!(with("+sys_admin", create()), denied, "create");
    assert_eq!(bridges(), Vec::<String>::new());
    assert_eq!(with("+net_admin", create()), Ok(()), "create");

    // 接続は、DNS ヘルパーが 53 番を開く権限も要る。
    let no_helper = Err(PluginErrorCode::FailedPrecondition);
    for (caps, refused) in [
        ("+sys_admin,+net_bind_service", denied),
        ("+net_admin,+net_bind_service", denied),
        (BOTH, no_helper),
    ] {
        assert_eq!(with(caps, attach("web")), refused, "attach {caps}");
        assert_eq!(links(VETH_PREFIX), Vec::<String>::new());
    }
    assert_eq!(with(ALL, attach("web")), Ok(()), "attach");

    // SYS_ADMIN だけでは veth を消せない。NET_ADMIN だけでは veth は消えるが、netns の pin を外せない。
    assert_eq!(with("+sys_admin", detach("web")), stuck, "detach");
    assert_eq!(links(VETH_PREFIX).len(), 1);
    assert_eq!(with("+net_admin", detach("web")), stuck, "detach");
    assert_eq!(with(BOTH, detach("web")), Ok(()), "detach");
    assert_eq!(links(VETH_PREFIX), Vec::<String>::new());

    assert_eq!(with("+sys_admin", delete("web")), stuck, "delete");
    assert_eq!(bridges().len(), 1);
    assert_eq!(with("+net_admin", delete("web")), Ok(()), "delete");
    assert_eq!(bridges(), Vec::<String>::new());
}

/// 起動側のディレクトリの中に作る、shared な tmpfs。systemd のホストの `/run` の代わり（NET-1・#5832）。
///
/// `enter_private_mounts` の後に作るので、ホストへは何も伝わらない。`peer` は同じ peer group の別のマウントで、
/// 別の mount namespace へ写るはずのマウントがここに現れる。
struct SharedParent {
    host: Host,
    mount: PathBuf,
    peer: PathBuf,
}

impl SharedParent {
    fn new() -> Self {
        enter_private_mounts();
        let host = Host::bind();
        let mount = host.state_root().with_file_name("run");
        std::fs::create_dir(&mount).expect("mount point");
        let path = mount.to_str().expect("utf8");
        run("mount", &["-t", "tmpfs", "-o", "mode=0755", "tmpfs", path]);
        run("mount", &["--make-shared", path]);
        let peer = mount.with_file_name("peer");
        std::fs::create_dir(&peer).expect("peer mount point");
        run("mount", &["--bind", path, peer.to_str().expect("utf8")]);
        let parent = Self { host, mount, peer };
        define(&parent.root(), &bridge_definition("web"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(parent.pins())
            .expect("netns dir");
        parent
    }

    fn root(&self) -> PathBuf {
        self.mount.join("state")
    }

    fn pins(&self) -> PathBuf {
        netns_dir(&self.root())
    }

    /// `path` に載っているマウントごとの伝播の欄（`shared:N` など。private なら空文字列）。
    fn propagation(path: &Path) -> Vec<String> {
        let path = path.to_str().expect("utf8");
        std::fs::read_to_string("/proc/self/mountinfo")
            .expect("mountinfo")
            .lines()
            .map(|l| l.split(' ').collect::<Vec<_>>())
            .filter(|f| f[4] == path)
            .map(|f| f[6..].iter().take_while(|o| **o != "-").copied().collect())
            .collect()
    }

    /// `peer` へ写ったマウントの、`peer` から見たパス。
    fn copied(&self) -> Vec<String> {
        let peer = format!("{}/", self.peer.to_str().expect("utf8"));
        std::fs::read_to_string("/proc/self/mountinfo")
            .expect("mountinfo")
            .lines()
            .filter_map(|l| l.split(' ').nth(4)?.strip_prefix(&peer))
            .map(str::to_owned)
            .collect()
    }

    /// 置き場の (st_dev, st_ino)。記録と請求書が控えるもの。
    fn identity(&self) -> (u64, u64) {
        let meta = std::fs::metadata(self.pins()).expect("netns dir");
        (meta.dev(), meta.ino())
    }
}

impl Drop for SharedParent {
    fn drop(&mut self) {
        // 配下ごと外し、`Host` がディレクトリを消せるようにする。
        let mut umount = Command::new("umount");
        umount.arg("-l").args([&self.peer, &self.mount]);
        let error = match reap::run_within(&mut umount, DEADLINE) {
            Ok(status) if status.success() => return,
            Ok(status) => format!("umount failed: {status}"),
            Err(e) => e,
        };
        // 巻き戻しの中で panic すると abort するので、そのときは stderr に出すだけにする。
        if std::thread::panicking() {
            eprintln!("{error}");
        } else {
            panic!("{error}");
        }
    }
}

/// `parent` の上で、2 つの plugin プロセスが順に 1 件ずつつなぎ、3 つ目が両方を切り離す。
/// 置き場の private なマウントは 1 つだけで、親の伝播と置き場の識別子は変わらない。peer へ写るのも置き場の bind だけ。
#[track_caller]
fn attach_twice_on(parent: &SharedParent) {
    let shared = SharedParent::propagation(&parent.mount);
    assert_eq!(shared.len(), 1);
    assert!(shared[0].starts_with("shared:"), "{shared:?}");
    let identity = parent.identity();
    let (root, pins) = (parent.root(), parent.pins());

    for (step, container) in ["c1", "c2"].into_iter().enumerate() {
        let running = spawn_attacher(&parent.host.socket(), &root);
        let mut s = parent.host.accept();
        if step == 0 {
            call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
        }
        call(&mut s, 2, attach_container("web", container)).expect("attach");
        close(s, running);
        assert_eq!(SharedParent::propagation(&pins), [""], "{container}");
        assert_eq!(SharedParent::propagation(&pins.join(container)), [""]);
        assert_eq!(SharedParent::propagation(&parent.mount), shared);
        assert_eq!(parent.copied(), ["state/@netns"], "{container}");
        assert_eq!(parent.identity(), identity);
    }

    let running = spawn(&parent.host.socket(), &root);
    let mut s = parent.host.accept();
    call(&mut s, 1, detach("web")).expect("detach c1");
    let c2 = NetworkRequest::Detach(NetworkMemberBody {
        network: name("web"),
        container: RuntimeId::new("c2").expect("id"),
    });
    call(&mut s, 2, c2).expect("detach c2");
    call(&mut s, 3, delete("web")).expect("delete");
    close(s, running);
    assert_eq!(links(VETH_PREFIX), Vec::<String>::new());
    // 置き場の bind は残る。手で外せば、下の同じディレクトリがそのまま見える。
    assert_eq!(SharedParent::propagation(&pins), [""]);
    run("umount", &[pins.to_str().expect("utf8")]);
    assert_eq!(parent.copied(), Vec::<String>::new());
    assert_eq!(parent.identity(), identity);
}

/// NET-1・SEC-1・#5832（実機前提）: 状態ルートが shared なマウントの上にあっても接続できる。private になるのは置き場だけで、
/// plugin が起動し直しても bind は積み重ならない。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #5832"]
fn net1_5832_attach_works_below_a_shared_mount() {
    attach_twice_on(&SharedParent::new());
}

/// NET-1・SEC-1・#5832（実機前提）: bind だけ済んで止まった置き場は、続きから private にする。隠れる pin がある・別の
/// ファイルシステムが載っている置き場は、何も変えずに今までと同じコードで断り、除けば続きから進む。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #5832"]
fn net1_5832_unfinished_bind_is_resumed_and_foreign_mounts_are_refused() {
    let parent = SharedParent::new();
    let (root, pins) = (parent.root(), parent.pins());
    let path = pins.to_str().expect("utf8");
    let running = spawn_attacher(&parent.host.socket(), &root);
    let mut s = parent.host.accept();
    call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
    let mut refused = |id, reason: &str| {
        let before = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        let message = format!(
            "netns directory must not be on a shared mount (make it private first); \
             the netns directory was not made private: {reason}"
        );
        assert_eq!(
            call(&mut s, id, attach("web")),
            failure(PluginErrorCode::FailedPrecondition, &message)
        );
        let after = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        assert_eq!(after, before);
        assert_eq!(links(VETH_PREFIX), Vec::<String>::new());
    };

    let pin = pins.join("left");
    std::fs::write(&pin, b"").expect("pin file");
    let pin = pin.to_str().expect("utf8");
    run("mount", &["--bind", "/proc/self/ns/net", pin]);
    refused(2, "mounts remain below the shared netns directory");
    run("umount", &[pin]);
    std::fs::remove_file(pin).expect("remove pin file");

    run("mount", &["-t", "tmpfs", "-o", "mode=0700", "tmpfs", path]);
    run("mount", &["--make-shared", path]);
    refused(3, "another mount covers the netns directory");
    run("umount", &[path]);

    call(&mut s, 4, delete("web")).expect("delete");
    close(s, running);

    run("mount", &["--bind", path, path]);
    assert_eq!(
        SharedParent::propagation(&pins),
        SharedParent::propagation(&parent.mount)
    );
    attach_twice_on(&parent);
}

/// `web` の排他ロックを取って `run` を呼ぶ。
fn with_guard<T>(root: &Path, run: impl FnOnce(&NetworkLockGuard<'_>) -> T) -> T {
    let store = NetworkStore::open(root).expect("store");
    let global = store.lock_global_exclusive().expect("global lock");
    let web = NetworkName::new("web").expect("name");
    run(&global.lock_network(&web).expect("lock"))
}

/// `member` を接続する前に書いた意図記録。
fn intent_of(member: &MemberRecord, pins: &Path) -> MemberIntent {
    intent_at(member, member.address(), pins)
}

/// [`intent_of`] のアドレスを `address` に替えたもの。
fn intent_at(member: &MemberRecord, address: IpPrefix, pins: &Path) -> MemberIntent {
    let dir = std::fs::metadata(pins).expect("netns dir");
    MemberIntent::new(
        member.id().clone(),
        member.endpoint().clone(),
        address,
        member.token(),
    )
    .and_then(|i| i.with_netns_dir(pins))
    .and_then(|i| i.with_netns_dir_id((dir.dev(), dir.ino())))
    .expect("intent")
}

/// 接続済みの c1 の記録を、払い出しの前の接続の失敗が残す形（請求書と、`intent` なら意図記録）へ置き換える。
/// 接続の所有トークン（host veth の別名）を返す。
fn fail_attach(root: &Path, intent: bool) -> String {
    leave_attach(root, Some(false), intent).token().to_owned()
}

/// 接続済みの c1 の確定記録を消し、請求書（`claim`。値は隔離つきか）と意図記録（`intent`）を残す。消した確定記録を返す。
fn leave_attach(root: &Path, claim: Option<bool>, intent: bool) -> MemberRecord {
    let pins = netns_dir(root);
    with_guard(root, |guard| {
        let mut members = guard.members().expect("members").into_iter();
        let c1 = members.find(|m| m.endpoint().as_str() == "c1");
        let member = c1.expect("c1 is attached");
        let (token, generation) = member.token().split_once("/ep/c1/g/").expect("token");
        let dir = std::fs::metadata(&pins).expect("netns dir");
        let owner = std::fs::read_to_string(pins.join(".owned/c1")).expect("owner record");
        let field = |key| owner.lines().find_map(|l| l.strip_prefix(key)).expect(key);
        if let Some(held) = claim {
            let claim = FailedAttachClaim::from_record(&format!(
                "fandhe-net-attach-claim v3\nnetwork=web\nendpoint=c1\ntoken={token}\n\
                 generation={generation}\nveth=1\nnetns=1\npin={}:{}\nquarantine={}\npin-dir={}:{}\n",
                field("file="),
                field("serial="),
                u8::from(held),
                dir.dev(),
                dir.ino()
            ))
            .expect("claim");
            guard.save_reclaim_attach(&claim).expect("save claim");
        }
        assert!(guard.remove_member(member.id()).expect("remove member"));
        if intent {
            guard
                .write_member_intent(&intent_of(&member, &pins))
                .expect("write intent");
        }
        member
    })
}

/// c1 の veth・pin・所有記録・請求書・意図記録が残っていない。
#[track_caller]
fn assert_c1_is_gone(root: &Path) {
    let pins = netns_dir(root);
    assert!(!pins.join("c1").exists() && !pins.join(".owned/c1").exists());
    with_guard(root, |guard| {
        assert_eq!(guard.reclaim_records().expect("reclaim").attach, []);
        assert_eq!(guard.member_intents().expect("intents"), []);
    });
}

/// NET-1・SEC-1・REPAIR-4・#5834（実機前提）: 接続の失敗の請求書が残っても、RPC だけで再接続とネットワークの削除ができる。
/// 切り離しは実物の veth・mount 済みの pin・所有記録・請求書を消し、意図記録も残っていれば続けて片付ける。名前を変えられた
/// veth も所有トークンで見つけて消し、どれが自分のものか決められなければ、成功と答えず請求書を残す。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #5834"]
fn net1_5834_failed_attach_is_reclaimed_over_rpc() {
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));

    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
    let mut id = 1;
    let mut rpc = |body| {
        id += 1;
        call(&mut s, id, body)
    };
    for (intent, renamed) in [(false, false), (true, false), (false, true)] {
        rpc(attach("web")).expect("attach");
        let token = fail_attach(&root, intent);
        let veth = links(VETH_PREFIX);
        assert_eq!(veth.len(), 1);
        assert_eq!(
            rpc(attach("web")),
            failure(
                PluginErrorCode::FailedPrecondition,
                "endpoint has a pending reclaim record"
            )
        );
        assert_eq!(
            rpc(delete("web")),
            failure(
                PluginErrorCode::FailedPrecondition,
                "network has pending reclaim records"
            )
        );
        if renamed {
            run("ip", &["link", "set", &veth[0], "down"]);
            run("ip", &["link", "set", &veth[0], "name", "moved0"]);
            run("ip", &["link", "add", "moved1", "type", "bridge"]);
            run("ip", &["link", "set", "moved1", "alias", &token]);
            assert_eq!(
                rpc(detach("web")),
                failure(
                    PluginErrorCode::FailedPrecondition,
                    "endpoint has a pending reclaim record: unfinished attach left resources: \
                     host veth ownership token is on several links; manual reclaim required \
                     (FAILED_PRECONDITION)"
                )
            );
            assert_eq!(links("moved").len(), 2);
            assert!(netns_dir(&root).join("c1").exists());
            with_guard(&root, |guard| {
                assert_eq!(guard.reclaim_records().expect("reclaim").attach.len(), 1);
            });
            run("ip", &["link", "set", "moved1", "alias", ""]);
        }

        rpc(detach("web")).expect("detach");
        assert_eq!(links(VETH_PREFIX), Vec::<String>::new());
        assert_eq!(links("moved0"), Vec::<String>::new());
        assert_c1_is_gone(&root);
        assert_eq!(
            rpc(detach("web")),
            failure(PluginErrorCode::NotFound, "member not found")
        );
    }
    let Ok(NetworkResponse::Attached(again)) = rpc(attach("web")) else {
        panic!("attach after the reclaim");
    };
    assert_eq!(again.address, cidr("10.89.1.2", 24));
    rpc(detach("web")).expect("detach the member");
    rpc(delete("web")).expect("delete");
    assert_eq!(bridges(), Vec::<String>::new());
    let ops = close(s, running);
    assert_eq!(count(&ops, "net.rpc.detach"), Some((4, 4)));
    assert_eq!(count(&ops, "network.attach.reclaim_recorded"), Some((3, 1)));
}

/// NET-1・SEC-1・REPAIR-4・#5834（実機前提）: 別のプロセスが作った pin の netns が、切り離すプロセスに残る古い pin の記録と
/// 同じ番号でも、正しい請求書があれば回収する。古い pin の切り離しも続けてできる。
///
/// 番号の使い回しはカーネル任せで待てないので、net の試験専用の入口で古い記録へ番号を書いて起こす。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #5834"]
fn net1_5834_claim_of_another_process_is_reclaimed_despite_a_stale_pin_record() {
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
    call(&mut s, 2, attach("web")).expect("attach c1");
    close(s, running);
    fail_attach(&root, false);

    // このプロセスが作った pin のマウントだけを外から外し、pin ファイルとメモリの記録を残す（netns と veth は消える）。
    let plugin = RecordedNetwork::new(root.clone(), Arc::new(OpRecorder::new()))
        .with_helper_start_for_test(start_unscoped);
    let web = || traits::NetworkName::new("web").expect("name");
    let id = |id| ContainerId::new(id).expect("id");
    let old = netns_dir(&root).join("old");
    let request = AttachRequest::new(web(), id("old"));
    plugin.attach_member(&request, &[]).expect("attach old");
    run("umount", &[old.to_str().expect("utf8")]);
    reuse_netns_id_of_for_test(&old, &netns_dir(&root).join("c1")).expect("reuse the netns id");

    let detach = |container| plugin.detach_member(&DetachRequest::new(web(), id(container)));
    detach("c1").expect("detach c1");
    assert_c1_is_gone(&root);
    detach("old").expect("detach old");
    assert_eq!(links(VETH_PREFIX), Vec::<String>::new());
    plugin
        .delete_network(&DeleteNetworkRequest::new(web()))
        .expect("delete");
}

/// NET-1・SEC-1・REPAIR-4・#5834（実機前提）: つないだままホストが再起動しても、RPC だけで切り離し・削除・作り直しができる。
///
/// 再起動は、記録の boot ID の書き換え・pin のマウントを外す・新しい network namespace で動かす、の 3 つで表す（本物の
/// 再起動はしない）。資源が残る・証明できない間は断って記録を変えず、途中の失敗は再実行で収束する。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #5834"]
fn net1_5834_member_of_a_previous_boot_is_detached_over_rpc() {
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
    call(&mut s, 2, attach("web")).expect("attach");
    close(s, running);
    let helper = helper_pid(&root);

    let (pins, records) = (netns_dir(&root), root.join("@networks/web"));
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").expect("boot id");
    let realized = std::fs::read_to_string(records.join("realized")).expect("realized");
    let old = realized.replace(boot.trim(), "00000000-0000-0000-0000-000000000000");
    assert_ne!(old, realized);
    std::fs::write(records.join("realized"), old).expect("realized");
    let owner = pins.join(".owned/c1");
    let files = || {
        let read = |path: PathBuf| std::fs::read(path).expect("read");
        let pin = std::fs::symlink_metadata(pins.join("c1")).expect("pin");
        let member = read(records.join("members/c1"));
        (
            pin.ino(),
            read(owner.clone()),
            member,
            read(records.join("realized")),
        )
    };
    let refused = |s: &mut UdsStream, id, message: &str| {
        let before = files();
        let refusal = failure(PluginErrorCode::FailedPrecondition, message);
        assert_eq!(call(s, id, detach("web")), refusal);
        assert_eq!(files(), before, "{message}");
    };

    // 記録の boot ID が違っていても、生きた接続には触れない。
    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    refused(
        &mut s,
        1,
        "resources of the recorded network exist in this boot",
    );
    assert_eq!((bridges().len(), links(VETH_PREFIX).len()), (1, 1));
    let ops = close(s, running);
    assert_eq!(
        count(&ops, "network.member.detach_after_reboot"),
        Some((0, 1))
    );

    // ここからは、bridge・テーブル・veth の無い network namespace で動かす。
    let running = spawn_with(attacher(&["unshare", "--net"]), &host.socket(), &root);
    let mut s = host.accept();
    refused(&mut s, 1, "netns pin is mounted in this boot");
    run("umount", &[pins.join("c1").to_str().expect("utf8")]);
    let good = std::fs::read_to_string(&owner).expect("owner record");
    std::fs::write(&owner, good.replace("serial=", "serial=9")).expect("owner record");
    refused(&mut s, 2, "netns pin has no valid ownership record");
    std::fs::write(&owner, good).expect("owner record");
    // 置き場ごと無いのは「切り離し済み」ではない。
    let aside = root.join("aside");
    std::fs::rename(&pins, &aside).expect("move the netns directory");
    let (code, message) = call(&mut s, 3, detach("web")).expect_err("no netns directory");
    assert_eq!(code, PluginErrorCode::FailedPrecondition, "{message}");
    std::fs::rename(&aside, &pins).expect("restore the netns directory");

    // 確定記録を消せなければ `INTERNAL`。直った後の再実行で済む。
    let members = records.join("members");
    let members = members.to_str().expect("utf8");
    run("mount", &["--bind", members, members]);
    run("mount", &["-o", "remount,bind,ro", members]);
    let (code, message) = call(&mut s, 4, detach("web")).expect_err("read-only members");
    assert_eq!(code, PluginErrorCode::Internal, "{message}");
    assert!(records.join("members/c1").exists());
    run("umount", &[members]);
    let mut id = 4;
    let mut rpc = |body| {
        id += 1;
        call(&mut s, id, body)
    };
    assert!(helper_runs(helper));
    rpc(detach("web")).expect("detach");
    assert_c1_is_gone(&root);
    assert_helper_is_gone(&root, helper);
    assert!(!records.join("members/c1").exists());
    assert_eq!(
        rpc(detach("web")),
        failure(PluginErrorCode::NotFound, "member not found")
    );

    rpc(delete("web")).expect("delete");
    assert!(!records.join("realized").exists());
    rpc(create("web", "10.89.1.0", 24)).expect("create again");
    let Ok(NetworkResponse::Attached(again)) = rpc(attach("web")) else {
        panic!("attach after the reboot");
    };
    assert_eq!(again.address, cidr("10.89.1.2", 24));
    rpc(detach("web")).expect("detach the new member");
    rpc(delete("web")).expect("delete the new network");
    let ops = close(s, running);
    assert_eq!(count(&ops, "net.rpc.detach"), Some((2, 5)));
    assert_eq!(
        count(&ops, "network.member.detach_after_reboot"),
        Some((1, 5))
    );
    assert_eq!(count(&ops, "network.member.detach_recorded"), Some((1, 0)));
}

/// `web` の記録にあるヘルパーの pid。切り離した起動なので、ヘルパーは plugin の子でもこのプロセスの子でもない。
#[track_caller]
fn helper_pid(root: &Path) -> u32 {
    let record = with_guard(root, |guard| guard.read_dns_helper());
    let record = record.expect("read").expect("dns helper record");
    record.identity().pid
}

/// `name` の A を `web` のヘルパーに問い合わせ、（応答コード, 応答の数）を返す。
fn resolve(name: &str) -> (u8, u8) {
    let client = std::net::UdpSocket::bind(("10.89.1.1", 0)).expect("client");
    client.set_read_timeout(Some(DEADLINE)).expect("timeout");
    let mut query = vec![0xAB, 0xCD, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    query.push(u8::try_from(name.len()).expect("label"));
    query.extend_from_slice(name.as_bytes());
    query.extend_from_slice(&[0, 0, 1, 0, 1]);
    client.send_to(&query, ("10.89.1.1", 53)).expect("send");
    let mut reply = [0; 512];
    let (len, _) = client.recv_from(&mut reply).expect("reply");
    assert!(len >= 12 && reply[..2] == query[..2], "{len}");
    (reply[3] & 0xf, reply[7])
}

/// ヘルパーが動いているか。init が回収する前のゾンビは終了済みとする。
fn helper_runs(pid: u32) -> bool {
    std::fs::read_to_string(format!("/proc/{pid}/stat")).is_ok_and(|stat| !stat.contains(") Z "))
}

/// ヘルパーが終わり、記録・意図記録・制御 socket も残っていない。
#[track_caller]
fn assert_helper_is_gone(root: &Path, pid: u32) {
    assert!(!helper_runs(pid));
    for file in ["dns-helper", "dns-helper.intent", "dns.ctl"] {
        let left = std::fs::symlink_metadata(root.join("@networks/web").join(file));
        assert!(left.is_err(), "{file}");
    }
}

/// NET-5・NET-7・REPAIR-4・D11・#5837（実機前提）: 最初の接続がヘルパーを起動し、別の plugin のプロセスの 2 つ目の接続と、
/// 最後でない切り離しは、同じプロセスに名前の変更を伝える。落ちたヘルパーは次の接続が作り直す。最後の切り離しと、メンバーの
/// 居ない間の接続の失敗で止まる。起動できなければ接続を断り、veth・記録・ヘルパーを残さない。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-5, #5837"]
fn net5_5837_dns_helper_stops_with_its_last_member_over_rpc() {
    const ANSWERED: (u8, u8) = (0, 1);
    enter_private_mounts();
    run("ip", &["link", "set", "lo", "up"]);
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
    call(&mut s, 2, attach("web")).expect("attach c1");
    assert_eq!(resolve("c1"), ANSWERED);
    assert_ne!(resolve("c2"), ANSWERED);
    let ops = close(s, running);
    assert_eq!(count(&ops, "dns.helper.start"), Some((1, 0)));
    let pid = helper_pid(&root);
    let started = read_identity(pid).expect("identity");

    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    let mut id = 0;
    let mut rpc = |body| {
        id += 1;
        call(&mut s, id, body)
    };
    rpc(attach_container("web", "c2")).expect("attach c2");
    assert_eq!(resolve("c2"), ANSWERED);
    rpc(detach("web")).expect("detach c1");
    assert_eq!((resolve("c2"), helper_pid(&root)), (ANSWERED, pid));
    assert_ne!(resolve("c1"), ANSWERED);
    assert_eq!(read_identity(pid).expect("same process"), started);

    // 落ちたヘルパーは、残ったメンバーの分も合わせて次の接続が作り直す。
    kill_helper(pid);
    rpc(attach("web")).expect("attach c1 again");
    let again = helper_pid(&root);
    assert_ne!(again, pid);
    assert_eq!((resolve("c1"), resolve("c2")), (ANSWERED, ANSWERED));
    // 落ちたままでも切り離しは進み、最後の切り離しが記録を消す。
    kill_helper(again);
    rpc(detach("web")).expect("detach c1 without a helper");
    rpc(attach("web")).expect("attach c1 once more");
    let last = helper_pid(&root);
    rpc(detach("web")).expect("detach c1");
    assert!(helper_runs(last));
    rpc(detach_container("web", "c2")).expect("detach c2");
    assert_helper_is_gone(&root, last);

    // ホストに無いアドレスへの公開は、ヘルパーを起動した後に失敗する。
    let refused = attach_publishing("web", "c1", vec![publish_tcp("198.51.100.7", 8081)]);
    assert_eq!(
        rpc(refused),
        failure(
            PluginErrorCode::FailedPrecondition,
            "publish address is not assigned to this host"
        )
    );
    let gone = |file: &str| !root.join("@networks/web").join(file).exists();
    assert!(gone("dns-helper") && gone("dns-helper.intent") && gone("dns.ctl"));

    let taken = std::net::UdpSocket::bind(("10.89.1.1", 53)).expect("port 53");
    let (code, message) = rpc(attach("web")).expect_err("port 53 is taken");
    assert_eq!(code, PluginErrorCode::FailedPrecondition, "{message}");
    assert!(
        message.starts_with("failed to start the dns helper: "),
        "{message}"
    );
    assert!(gone("dns-helper") && gone("dns-helper.intent") && gone("dns.ctl"));
    assert_eq!(links(VETH_PREFIX), Vec::<String>::new());
    assert_c1_is_gone(&root);
    drop(taken);
    rpc(attach("web")).expect("attach after the port is free");
    let last = helper_pid(&root);
    rpc(detach("web")).expect("detach");
    assert_helper_is_gone(&root, last);

    // 前の要求が止め損ねたヘルパーは、削除が止める。
    let left = Duration::from_secs(3);
    let listen = DnsListenAddr::new("10.89.1.1".parse().expect("addr"), 53).expect("listen");
    with_guard(&root, |g| {
        start_unscoped(g, listen, left, &NoopNetOpRecorder).expect("start")
    });
    let last = helper_pid(&root);
    rpc(delete("web")).expect("delete");
    assert_helper_is_gone(&root, last);
    assert_eq!(bridges(), Vec::<String>::new());
    let ops = close(s, running);
    // 起動の失敗は 53 番を取られた 1 回だけ。停止は、落ちた 2 つの片付け・切り離し 2 回・公開の失敗・削除。
    assert_eq!(count(&ops, "dns.helper.start"), Some((4, 1)));
    assert_eq!(count(&ops, "dns.helper.stop"), Some((6, 0)));
}

/// ヘルパーを SIGKILL で落とし、終わるまで待つ。
#[track_caller]
fn kill_helper(pid: u32) {
    run("kill", &["-KILL", &pid.to_string()]);
    let started = Instant::now();
    while helper_runs(pid) {
        assert!(started.elapsed() < DEADLINE, "dns helper is still running");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// 受け口を同じプロセスで呼ぶ。失敗は（分類, 本文）。
struct Rpc(RecordedNetwork);

type Outcome = Result<(), (traits::ErrorCode, String)>;

impl Rpc {
    /// `web` を定義した状態ルートの受け口。
    fn new(root: &Path) -> Self {
        define(root, &bridge_definition("web"));
        Self(
            RecordedNetwork::new(root.to_owned(), Arc::new(OpRecorder::new()))
                .with_helper_start_for_test(start_unscoped),
        )
    }

    fn web() -> traits::NetworkName {
        traits::NetworkName::new("web").expect("name")
    }

    fn c1() -> ContainerId {
        ContainerId::new("c1").expect("id")
    }

    fn plain<T>(result: Result<T, traits::TraitError>) -> Outcome {
        result
            .map(drop)
            .map_err(|e| (e.code(), e.message().to_owned()))
    }

    fn create(&self) -> Outcome {
        let subnet = traits::IpCidr::new("10.89.1.0".parse().expect("addr"), 24).expect("cidr");
        let request = traits::CreateNetworkRequest::new(Self::web(), subnet);
        Self::plain(self.0.create_network(&request))
    }

    fn attach(&self) -> Outcome {
        Self::plain(
            self.0
                .attach_member(&AttachRequest::new(Self::web(), Self::c1()), &[]),
        )
    }

    /// `container` をつなぎ、`192.0.2.10:host_port` をその 80 番へ公開する。
    fn publish(&self, network: &str, container: &str, host_port: u16) -> Outcome {
        let address = std::net::Ipv4Addr::new(192, 0, 2, 10);
        let port = PortPublish::new(PortProtocol::Tcp, address, host_port, 80).expect("publish");
        let request = AttachRequest::new(
            traits::NetworkName::new(network).expect("name"),
            ContainerId::new(container).expect("id"),
        );
        Self::plain(self.0.attach_member(&request, &[port]))
    }

    fn detach(&self) -> Outcome {
        Self::plain(
            self.0
                .detach_member(&DetachRequest::new(Self::web(), Self::c1())),
        )
    }

    fn delete(&self) -> Outcome {
        Self::plain(
            self.0
                .delete_network(&DeleteNetworkRequest::new(Self::web())),
        )
    }
}

/// NET-1・SEC-1・REPAIR-4・#6107（実機前提）: 接続の途中で置き場が動き、その接続が失敗したら、外せていない pin を
/// 片付いたと答えず、再接続・削除・切り離しを断る。アドレスの払い出しの前の失敗も後の失敗（隔離つき。#5838）も、置き場を
/// 元へ戻した後の切り離しで片付く。置き場が動かない失敗は、今までどおり元の分類で返り、何も残さない。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #6107"]
fn net1_6107_failed_attach_in_a_moved_directory_is_not_reported_as_cleaned() {
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    let rpc = Rpc::new(&root);
    let (pins, moved) = (netns_dir(&root), root.with_extension("moved"));
    assert_eq!(rpc.create(), Ok(()));
    assert_eq!(rpc.attach(), Ok(()));
    let peer = links(VETH_PREFIX)[0].replacen(VETH_PREFIX, "fcvp", 1);
    assert_eq!(rpc.detach(), Ok(()));

    // netns の中に先に置いて失敗させるもの: 同じ名前の link（アドレスの払い出しの前）と、既定の経路（払い出しの後）。
    let same_name = format!("ip link add {peer} type veth peer name zz1");
    let default_route = "ip link add zz0 type veth peer name zz1; ip addr add 10.99.0.1/24 dev zz0; \
                         ip link set zz0 up; ip route add default via 10.99.0.2";
    // 取り残しの件数は pin と、払い出しの後ならアドレス。
    for (obstacle, left) in [(same_name.as_str(), 1), (default_route, 2)] {
        let fail_attach = |move_directory: bool| {
            let (pins, moved) = (pins.clone(), moved.clone());
            let obstacle = obstacle.to_owned();
            run_after_next_pin_for_test(move || {
                let netns = format!("--net={}", pins.join("c1").display());
                run("nsenter", &[&netns, "sh", "-ec", &obstacle]);
                if move_directory {
                    std::fs::rename(&pins, &moved).expect("move the directory");
                    std::fs::DirBuilder::new()
                        .mode(0o700)
                        .create(&pins)
                        .expect("new directory");
                }
            });
            rpc.attach().expect_err("attach")
        };
        let (code, message) = fail_attach(false);
        assert_eq!(code, traits::ErrorCode::AlreadyExists, "{message}");
        assert!(!message.contains("left behind"), "{message}");
        assert_c1_is_gone(&root);
        assert_eq!(rpc.attach(), Ok(()));
        assert_eq!(rpc.detach(), Ok(()));

        assert_eq!(
            fail_attach(true),
            (
                traits::ErrorCode::Internal,
                format!("{message} (ALREADY_EXISTS); {left} resource(s) left behind")
            )
        );
        let refused =
            |message: &str| Err((traits::ErrorCode::FailedPrecondition, message.to_owned()));
        assert_eq!(
            rpc.attach(),
            refused("endpoint has a pending reclaim record")
        );
        assert_eq!(rpc.delete(), refused("network has pending reclaim records"));
        let reason = match left {
            1 => "netns directory not proven (FAILED_PRECONDITION)",
            _ => "netns pin ownership not proven (FAILED_PRECONDITION)",
        };
        let manual = format!(
            "endpoint has a pending reclaim record: unfinished attach left resources: {reason}; \
             manual reclaim required (FAILED_PRECONDITION)"
        );
        assert_eq!(rpc.detach(), refused(&manual));
        // 外せていない pin はマウントされたまま残り、請求書は、その pin と動く前の置き場を指す。
        let own = std::fs::metadata("/proc/self/ns/net").expect("own netns");
        let pin = std::fs::metadata(moved.join("c1")).expect("pin");
        assert_eq!(pin.dev(), own.dev(), "the pin is still mounted");
        let directory = std::fs::metadata(&moved).expect("directory");
        let claim = with_guard(&root, |guard| {
            guard.reclaim_records().expect("reclaim").attach[0].to_record()
        });
        let pin_dir = format!("\npin-dir={}:{}\n", directory.dev(), directory.ino());
        assert!(claim.contains(&pin_dir), "{claim}");
        let owned = std::fs::read_to_string(moved.join(".owned/c1")).expect("ownership record");
        let field = |key| owned.lines().find_map(|l| l.strip_prefix(key)).expect(key);
        let pin = format!("\npin={}:{}\n", field("file="), field("serial="));
        assert!(claim.contains(&pin), "{claim}");

        std::fs::remove_dir(&pins).expect("nothing was created in the new directory");
        std::fs::rename(&moved, &pins).expect("move the directory back");
        assert_eq!(rpc.detach(), Ok(()));
        assert_c1_is_gone(&root);
        assert_eq!(links(VETH_PREFIX), Vec::<String>::new());
        assert_eq!(rpc.attach(), Ok(()));
        assert_eq!(rpc.detach(), Ok(()));
    }
}

/// 自プロセスの net namespace の nftables の全ルール。
fn ruleset() -> String {
    let out = reap::output_within(Command::new("nft").args(["list", "ruleset"]), DEADLINE);
    let out = out.expect("nft");
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).expect("utf8")
}

fn dnat_rules() -> usize {
    ruleset().matches("dnat to").count()
}

/// `dir` の下の全ファイルと中身（読めない pin は `None`）。
fn files(dir: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut found = BTreeMap::new();
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("entry");
        if entry.file_type().expect("file type").is_dir() {
            found.extend(files(&entry.path()));
        } else {
            found.insert(entry.path(), std::fs::read(entry.path()).ok());
        }
    }
    found
}

/// NET-3・SEC-1・REPAIR-4・#5838（実機前提）: RPC の公開つきの接続は DNAT と確定記録を作り、別プロセスの切り離しで消える。
/// ホストのアドレスでない・fandhe のネットワークの中・公開済み・ホストのアプリが待ち受け中・重複・公開できないアドレス・組み直しの不完全・復号できない
/// 要求は、veth・ルール・状態ルートのファイルを何も変えずに断る。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-3, #5838"]
fn net3_5838_attach_publishes_ports_over_rpc() {
    enter_private_mounts();
    run("ip", &["link", "set", "lo", "up"]);
    run("ip", &["address", "add", "192.0.2.10/32", "dev", "lo"]);
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    let state = || (links(VETH_PREFIX), ruleset(), files(&root));
    let publish = |container: &str, ports: &[(&str, u16)]| {
        let ports = ports.iter().map(|(addr, port)| publish_tcp(addr, *port));
        attach_publishing("web", container, ports.collect())
    };

    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
    call(&mut s, 2, publish("c1", &[("192.0.2.10", 8080)])).expect("attach");
    assert_eq!(dnat_rules(), 2, "prerouting and output");
    assert!(ruleset().contains("dnat to 10.89.1.2:80"), "{}", ruleset());
    let recorded = || {
        with_guard(&root, |guard| {
            let members = guard.members().expect("members").into_iter();
            members
                .map(|m| (m.id().as_str().to_owned(), m.publishes().len()))
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(recorded(), [("c1".to_owned(), 1)]);

    let _app = std::net::TcpListener::bind("192.0.2.10:8082").expect("host app");
    let before = state();
    let refused: [(&[(&str, u16)], _, _); 6] = [
        (
            &[("198.51.100.7", 8081)],
            PluginErrorCode::FailedPrecondition,
            "publish address is not assigned to this host",
        ),
        (
            &[("192.0.2.10", 8081), ("10.89.1.1", 8081)],
            PluginErrorCode::FailedPrecondition,
            "publish address belongs to a container network",
        ),
        (
            &[("192.0.2.10", 8081), ("192.0.2.10", 8080)],
            PluginErrorCode::AlreadyExists,
            "port listener is already published by a fandhe_net table in the kernel",
        ),
        (
            &[("192.0.2.10", 8081), ("192.0.2.10", 8082)],
            PluginErrorCode::AlreadyExists,
            "port is already in use on the host",
        ),
        (
            &[("192.0.2.10", 8081), ("192.0.2.10", 8081)],
            PluginErrorCode::InvalidArgument,
            "duplicate port publish listener",
        ),
        (
            &[("0.0.0.0", 8081)],
            PluginErrorCode::InvalidArgument,
            "publish address is not allowed",
        ),
    ];
    for (id, (ports, code, message)) in (3..).zip(refused) {
        assert_eq!(
            call(&mut s, id, publish("c2", ports)),
            failure(code, message),
            "{ports:?}"
        );
        assert_eq!(state(), before, "{ports:?}");
    }
    let ops = close(s, running);
    assert_eq!(count(&ops, "net.rpc.attach"), Some((1, 6)));

    for (case, bytes, _) in support::rejected_frames() {
        let running = spawn(&host.socket(), &root);
        let mut s = host.accept();
        s.write_all(&bytes).expect("write");
        assert_disconnected(&mut s, case);
        assert_eq!(wait(running).0, Some(4), "{case}");
        assert_eq!(state(), before, "{case}");
    }

    // ほかのネットワークの記録が 1 つ読めないだけで公開は断る。公開の無い接続は記録を組み直さないので通る。
    let subnet = prefix("10.89.2.0", 24);
    define(&root, &NetworkDefinition::bridge("db", subnet).expect("db"));
    let broken = root.join("@networks/db/realized");
    std::fs::write(&broken, "broken").expect("break the record");
    let before = state();
    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    assert_eq!(
        call(&mut s, 1, publish("c2", &[("192.0.2.10", 8081)])),
        failure(
            PluginErrorCode::FailedPrecondition,
            "published ports cannot be verified against the network records"
        )
    );
    assert_eq!(state(), before);
    call(&mut s, 2, attach_container("web", "c2")).expect("unpublished");
    drop(s);
    let (exit, stderr) = wait(running);
    assert_eq!(exit, Some(0), "{stderr}");
    let rebuilds: Vec<_> = stderr
        .lines()
        .filter(|l| l.contains("op=net.attach.port_rebuild"))
        .collect();
    assert_eq!(rebuilds.len(), 1, "only the published attach: {stderr}");
    assert!(
        rebuilds[0].contains("outcome=error code=FAILED_PRECONDITION"),
        "{stderr}"
    );
    std::fs::remove_file(&broken).expect("remove the broken record");

    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, detach("web")).expect("detach");
    assert_eq!((dnat_rules(), links(VETH_PREFIX).len()), (0, 1));
    let most: Vec<_> = (8001..=8064).map(|p| ("192.0.2.10", p)).collect();
    call(&mut s, 2, publish("c1", &most)).expect("64 ports");
    assert_eq!(dnat_rules(), 128);
    assert_eq!(recorded(), [("c1".to_owned(), 64), ("c2".to_owned(), 0)]);
    call(&mut s, 3, detach("web")).expect("detach");
    assert_eq!((dnat_rules(), links(VETH_PREFIX).len()), (0, 1));
    close(s, running);
}

/// `fib` 式の無いカーネルの代わり。`LD_PRELOAD` で読ませ、plugin が送る netlink の式の名前 `fib`（`NFTA_EXPR_NAME`）を
/// カーネルに無い名前に書き換える。
const NO_FIB: &str = r#"
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

ssize_t sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *to, socklen_t to_len)
{
    static const struct { unsigned short len, type; char name[4]; } fib = { 8, 1, "fib" };
    char *copy = malloc(len + 1);
    if (!copy)
        abort();
    memcpy(copy, buf, len);
    for (size_t at = 0; at + sizeof fib <= len; at += 4)
        if (!memcmp(copy + at, &fib, sizeof fib))
            copy[at + 4] = 'x';
    ssize_t sent = syscall(SYS_sendto, fd, copy, len, flags, to, to_len);
    free(copy);
    return sent;
}
"#;

/// NET-1・NET-3・SEC-1・ERR-1・#6173（実機前提）: `fib` の無いカーネルでは、公開つきの接続は `FailedPrecondition` で断られ、
/// veth・ルール・状態ルートのファイル・予約・アドレスを残さない。公開の無い接続は通る。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, NET-3, #6173"]
fn net3_6173_publishing_is_refused_without_fib_over_rpc() {
    enter_private_mounts();
    run("ip", &["link", "set", "lo", "up"]);
    run("ip", &["address", "add", "192.0.2.10/32", "dev", "lo"]);
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    let source = host.socket().with_file_name("no_fib.c");
    let library = source.with_extension("so");
    std::fs::write(&source, NO_FIB).expect("write the source");
    let [source, library] = [&source, &library].map(|p| p.to_str().expect("utf8"));
    run("cc", &["-shared", "-fPIC", "-o", library, source]);
    let publish = || attach_publishing("web", "c1", vec![publish_tcp("192.0.2.10", 8080)]);

    let preload = format!("LD_PRELOAD={library}");
    let running = spawn_with(attacher(&["env", &preload]), &host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
    let state = || (links(VETH_PREFIX), ruleset(), files(&root));
    let before = state();
    // 2 回目も同じ理由で断られる（1 回目が予約を残すと `AlreadyExists` になる）。
    for id in 2..4 {
        let (code, message) = call(&mut s, id, publish()).expect_err("no fib");
        assert_eq!(code, PluginErrorCode::FailedPrecondition, "{message}");
        // `ENOENT`（2）。カーネルは規則 2 本を含むバッチを丸ごと断る。
        let rejected = "nf_tables batch rejected: 2 message failure(s), first at body[0] ";
        assert!(
            message.starts_with(rejected) && message.ends_with("errno 2)"),
            "{message}"
        );
        assert_eq!(state(), before);
    }
    let Ok(NetworkResponse::Attached(c1)) = call(&mut s, 4, attach("web")) else {
        panic!("an attach without published ports must succeed");
    };
    assert_eq!(c1.address, cidr("10.89.1.2", 24));
    assert!(!ruleset().contains("fib"), "{}", ruleset());
    call(&mut s, 5, detach("web")).expect("detach");
    close(s, running);

    // `fib` があれば、同じ要求は通る。
    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, publish()).expect("attach");
    assert_eq!(ruleset().matches("fib daddr type local dnat to").count(), 2);
    close(s, running);
}

/// NET-3・SEC-1・#3191・#5838（実機前提）: 状態ルートの違う 2 つの plugin が同じ受け口の公開つきの接続を同時に受けると、
/// 毎回ちょうど片方が成功する。断られた側は `AlreadyExists` を返し、veth・ルール・状態ルートのファイルを残さない。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-3, #3191, #5838"]
fn net3_3191_concurrent_attach_over_rpc_has_one_winner() {
    enter_private_mounts();
    run("ip", &["link", "set", "lo", "up"]);
    run("ip", &["address", "add", "192.0.2.10/32", "dev", "lo"]);
    let host = Host::bind();
    let mut sides = [("web", "c1", "10.89.1.0"), ("db", "c2", "10.89.2.0")].map(
        |(network, container, subnet)| {
            let root = host.state_root().with_file_name(network);
            let bridge = NetworkDefinition::bridge(network, prefix(subnet, 24)).expect(network);
            define(&root, &bridge);
            let running = spawn_attacher(&host.socket(), &root);
            let mut s = host.accept();
            call(&mut s, 1, create(network, subnet, 24)).expect("create");
            let before = files(&root);
            (s, running, root, before, network, container)
        },
    );
    let mut wins = [0; 2];
    for round in 1..=50 {
        let start = Barrier::new(2);
        let got = std::thread::scope(|scope| {
            let attaches = sides.each_mut().map(|(s, .., network, container)| {
                let start = &start;
                let publish = vec![publish_tcp("192.0.2.10", 8080)];
                let request = attach_publishing(network, container, publish);
                scope.spawn(move || {
                    start.wait();
                    call(s, 2 * round, request)
                })
            });
            attaches.map(|attach| attach.join().expect("attach"))
        });
        let winner = usize::from(got[0].is_err());
        assert!(got[winner].is_ok(), "{got:?}");
        let (code, message) = got[1 - winner].as_ref().expect_err("one winner");
        assert_eq!(*code, PluginErrorCode::AlreadyExists, "{message}");
        assert_eq!((links(VETH_PREFIX).len(), dnat_rules()), (1, 2));
        let (_, _, root, before, ..) = &sides[1 - winner];
        assert_eq!(files(root), *before, "the refused side");

        let (s, .., network, container) = &mut sides[winner];
        let body = NetworkMemberBody {
            network: name(network),
            container: RuntimeId::new(*container).expect("id"),
        };
        call(s, 2 * round + 1, NetworkRequest::Detach(body)).expect("detach");
        assert_eq!((links(VETH_PREFIX).len(), dnat_rules()), (0, 0));
        wins[winner] += 1;
    }
    println!("net3_3191: wins={wins:?}");
    for (s, running, ..) in sides {
        close(s, running);
    }
}

/// NET-1・NET-3・REPAIR-4・#5838（実機前提）: 確定記録を書けずに失敗した公開つきの接続は、DNAT・veth・pin・意図記録を残し、
/// 成功と答えない。別プロセスの切り離しが全部を片付け、同じ受け口でつなぎ直せる。ほかのコンテナの公開は変わらない。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #5838"]
fn net1_5838_failed_publishing_attach_is_reclaimed_over_rpc() {
    enter_private_mounts();
    run("ip", &["link", "set", "lo", "up"]);
    run("ip", &["address", "add", "192.0.2.10/32", "dev", "lo"]);
    let host = Host::bind();
    let root = host.state_root();
    define(&root, &bridge_definition("web"));
    let publish = |container: &str, port| {
        attach_publishing("web", container, vec![publish_tcp("192.0.2.10", port)])
    };

    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    call(&mut s, 1, create("web", "10.89.1.0", 24)).expect("create");
    call(&mut s, 2, publish("c2", 8082)).expect("attach c2");
    let others = (links(VETH_PREFIX), ruleset());
    let members = root.join("@networks/web/members");
    let members = members.to_str().expect("utf8");
    run("mount", &["--bind", members, members]);
    run("mount", &["-o", "remount,bind,ro", members]);
    let (code, message) = call(&mut s, 3, publish("c1", 8081)).expect_err("read-only members");
    assert_eq!(code, PluginErrorCode::Internal, "{message}");
    run("umount", &[members]);
    close(s, running);
    assert_eq!((links(VETH_PREFIX).len(), dnat_rules()), (2, 4));
    assert!(netns_dir(&root).join("c1").exists());
    with_guard(&root, |guard| {
        assert_eq!(guard.members().expect("members").len(), 1);
        assert_eq!(guard.member_intents().expect("intents").len(), 1);
    });

    let running = spawn_attacher(&host.socket(), &root);
    let mut s = host.accept();
    let (code, message) = call(&mut s, 1, publish("c1", 8081)).expect_err("unfinished");
    assert_eq!(code, PluginErrorCode::AlreadyExists, "{message}");
    call(&mut s, 2, detach("web")).expect("detach");
    assert_c1_is_gone(&root);
    assert_eq!((links(VETH_PREFIX), ruleset()), others);
    call(&mut s, 3, publish("c1", 8081)).expect("attach again");
    assert_eq!((links(VETH_PREFIX).len(), dnat_rules()), (2, 4));
    call(&mut s, 4, detach("web")).expect("detach");
    assert_c1_is_gone(&root);
    assert_eq!((links(VETH_PREFIX), ruleset()), others);
    drop(s);
    let (exit, stderr) = wait(running);
    assert_eq!(exit, Some(0), "{stderr}");
    // 失敗の残りの間だけ、受け口を特定できない保持が 1 件あると記録する。
    let rebuilds = stderr.matches("level=warn op=net.attach.port_rebuild outcome=success");
    assert_eq!(rebuilds.count(), 1, "{stderr}");
    assert!(stderr.contains(" unknown_port_holders=1 "), "{stderr}");
}

/// NET-1・NET-3・REPAIR-4・#5838（実機前提）: 公開つきの接続は DNAT を入れて確定記録に残し、切り離しが両方を消す。
/// 記録済みの受け口は、DNAT がもう無い前の boot の記録でも `AlreadyExists` で断り、途中まで作った netns・veth・意図記録を
/// 残さない。断られたコンテナは、別の受け口ならそのままつなげる。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-3, #5838"]
fn net3_5838_recorded_ports_stay_reserved_across_a_reboot() {
    enter_private_mounts();
    run("ip", &["link", "set", "lo", "up"]);
    run("ip", &["address", "add", "192.0.2.10/32", "dev", "lo"]);
    let host = Host::bind();
    let root = host.state_root();
    let rpc = Rpc::new(&root);
    let subnet = prefix("10.89.2.0", 24);
    define(&root, &NetworkDefinition::bridge("db", subnet).expect("db"));
    assert_eq!(rpc.create(), Ok(()));
    assert_eq!(rpc.publish("web", "c1", 8080), Ok(()));
    assert_eq!(dnat_rules(), 2, "prerouting and output");
    let (realized, member) = with_guard(&root, |guard| {
        let member = guard.members().expect("members").remove(0);
        (guard.realized().expect("realized").expect("web"), member)
    });
    assert_eq!(member.publishes().len(), 1);
    let taken = |outcome: Outcome| {
        let (code, message) = outcome.expect_err("the listener is recorded");
        assert_eq!(code, traits::ErrorCode::AlreadyExists, "{message}");
    };
    taken(rpc.publish("web", "c2", 8080));
    assert_eq!((links(VETH_PREFIX).len(), dnat_rules()), (1, 2));
    with_guard(&root, |guard| {
        assert_eq!(
            guard.members().expect("members"),
            std::slice::from_ref(&member)
        );
        assert_eq!(guard.member_intents().expect("intents"), []);
    });
    assert_eq!(rpc.detach(), Ok(()));
    assert_eq!(dnat_rules(), 0);
    assert_eq!(rpc.delete(), Ok(()));

    // `web` は記録だけを前の boot のものとして残し、`db` を今の boot で作る。
    with_guard(&root, |guard| {
        commit_realized(guard, &realized, &previous_boot());
        guard.commit_member(&member).expect("commit member");
    });
    let subnet = traits::IpCidr::new("10.89.2.0".parse().expect("addr"), 24).expect("cidr");
    let db = traits::NetworkName::new("db").expect("name");
    let request = traits::CreateNetworkRequest::new(db, subnet);
    assert_eq!(Rpc::plain(rpc.0.create_network(&request)), Ok(()));
    taken(rpc.publish("db", "c2", 8080));
    assert_eq!((links(VETH_PREFIX).len(), dnat_rules()), (0, 0));
    assert!(!netns_dir(&root).join("c2").exists());
    let records = |kind: &str| {
        std::fs::read_dir(root.join("@networks/db").join(kind)).map_or(0, |entries| entries.count())
    };
    assert_eq!(
        ["members", "members-intent", "pending-reclaim/attach"].map(records),
        [0; 3]
    );
    assert_eq!(rpc.publish("db", "c2", 8081), Ok(()));
    assert_eq!((records("members"), dnat_rules()), (1, 2));
}

/// NET-1・NET-3・SEC-1・REPAIR-4・#5838（実機前提）: 接続の途中で落ちて残った DNAT・veth・pin と、アドレスを抱えたままの
/// 請求書・意図記録は、切り離しだけで片付き、同じ受け口へつなぎ直せる。ほかのコンテナの DNAT と veth は変わらない。
/// 意図記録が無い・アドレスをほかのコンテナも使っているときは、何も消さずに断る。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #5838"]
fn net1_5838_held_attach_is_reclaimed_over_rpc() {
    enter_private_mounts();
    run("ip", &["link", "set", "lo", "up"]);
    run("ip", &["address", "add", "192.0.2.10/32", "dev", "lo"]);
    let host = Host::bind();
    let root = host.state_root();
    let rpc = Rpc::new(&root);
    let table = NetworkResourceNames::derive(&NetworkName::new("web").expect("name"));
    let table = table.expect("names").table().clone();
    let rules = || {
        let nft = NetlinkNetfilterSocket::open().expect("nft socket");
        let dump = RuleDump::new(NftFamily::Ipv4, table.clone());
        nft.dump_rules(&dump, DEADLINE).expect("rules")
    };
    let refused = |message: &str| Err((traits::ErrorCode::FailedPrecondition, message.to_owned()));
    let not_proven = |reason: &str| {
        refused(&format!(
            "endpoint has a pending reclaim record: unfinished attach left resources: {reason}; \
             manual reclaim required (FAILED_PRECONDITION)"
        ))
    };
    assert_eq!(rpc.create(), Ok(()));
    assert_eq!(rpc.publish("web", "c2", 8082), Ok(()));
    let others = (rules(), links(VETH_PREFIX));
    let c2 = with_guard(&root, |guard| guard.members().expect("members").remove(0));

    let attach = |published: bool| {
        let attached = if published {
            rpc.publish("web", "c1", 8081)
        } else {
            rpc.attach()
        };
        assert_eq!(attached, Ok(()));
        let added = if published { 2 } else { 0 };
        assert_eq!(rules().len(), others.0.len() + added);
    };
    let reclaimed = || {
        assert_c1_is_gone(&root);
        assert_eq!((rules(), links(VETH_PREFIX)), others);
    };
    // （請求書〔隔離つき〕が残る, DNAT が残る）。意図記録はどれも残る。
    for (claimed, published) in [(true, false), (true, true), (false, true)] {
        attach(published);
        leave_attach(&root, claimed.then_some(true), true);
        let (code, _) = rpc.attach().expect_err("the attach is unfinished");
        let expected = match claimed {
            true => traits::ErrorCode::FailedPrecondition,
            false => traits::ErrorCode::AlreadyExists,
        };
        assert_eq!(code, expected);
        assert_eq!(rpc.detach(), Ok(()), "{claimed} {published}");
        reclaimed();
        let (code, _) = rpc.detach().expect_err("nothing is attached");
        assert_eq!(code, traits::ErrorCode::NotFound);
    }

    // 意図記録が無い、またはアドレスが c2 と重なる間は何も消さない。正しい意図記録があれば片付く。
    attach(true);
    let member = leave_attach(&root, Some(true), false);
    let before = (rules(), links(VETH_PREFIX));
    assert_eq!(rpc.detach(), not_proven("address or port rules are held"));
    let intent = intent_of(&member, &netns_dir(&root));
    let shared = intent_at(&member, c2.address(), &netns_dir(&root));
    with_guard(&root, |guard| guard.write_member_intent(&shared)).expect("write intent");
    let reason = "address is used by another member";
    assert_eq!(rpc.detach(), not_proven(reason));
    assert_eq!((rules(), links(VETH_PREFIX)), before);
    assert!(netns_dir(&root).join("c1").exists());

    // 請求書だけを消せなかった切り離しは成功と答えず、頼み直すと続きから片付く。
    with_guard(&root, |guard| {
        assert!(guard.remove_member_intent(shared.id()).expect("remove"));
        guard.write_member_intent(&intent).expect("write intent");
    });
    let fault = SyncFault::on_this_thread();
    fail_syncs_of_for_test(&["web/pending-reclaim/attach"]);
    let outcome = rpc.detach();
    let message = &outcome.as_ref().expect_err("unsynced").1;
    assert!(message.ends_with("; retry the detach"), "{message}");
    assert_unsynced(outcome);
    assert_eq!((rules(), links(VETH_PREFIX)), others);
    drop(fault);
    assert_eq!(rpc.detach(), Ok(()));
    reclaimed();

    attach(true);
    assert_eq!(rpc.detach(), Ok(()));
    let c2 = DetachRequest::new(Rpc::web(), ContainerId::new("c2").expect("id"));
    assert_eq!(Rpc::plain(rpc.0.detach_member(&c2)), Ok(()));
    assert_eq!(rpc.delete(), Ok(()));
}

/// 消した記録の置き場を同期できないので断った。
#[track_caller]
fn assert_unsynced(outcome: Outcome) {
    let (code, message) = outcome.expect_err("must wait for the sync");
    assert_eq!(code, traits::ErrorCode::Internal, "{message}");
    assert!(message.contains("injected sync failure"), "{message}");
}

/// NET-1・REPAIR-4・#6068（実機前提）: 消した記録の置き場を同期できない間、切り離しは `NotFound` と答えず、接続と
/// ネットワークの削除は資源に触れる前に断る。同期できるようになれば、頼み直しだけで収束する。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #6068"]
fn net1_6068_rpc_waits_for_removals_to_be_synced() {
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    let rpc = Rpc::new(&root);
    // 接続済みの c1 を切り離し、置き場 `dir` の記録を消した同期だけを失敗させる。
    type Remove = fn(&Rpc, &Path, &'static [&'static str]);
    let cases: [(&'static [&'static str], Remove); 3] = [
        (&["web/members"], |rpc, _, dir| {
            fail_syncs_of_for_test(dir);
            assert_unsynced(rpc.detach());
        }),
        (&["web/members-intent"], |rpc, root, dir| {
            let member = with_guard(root, |guard| guard.members().expect("members").remove(0));
            let intent = intent_of(&member, &netns_dir(root));
            assert_eq!(rpc.detach(), Ok(()));
            with_guard(root, |guard| {
                guard.write_member_intent(&intent).expect("write intent");
                fail_syncs_of_for_test(dir);
                assert!(guard.remove_member_intent(intent.id()).is_err());
            });
        }),
        (&["web/pending-reclaim/attach"], |rpc, root, dir| {
            fail_attach(root, false);
            fail_syncs_of_for_test(dir);
            assert_unsynced(rpc.detach());
        }),
    ];
    for (dir, remove) in cases {
        assert_eq!(rpc.create(), Ok(()), "{dir:?}");
        assert_eq!(rpc.attach(), Ok(()), "{dir:?}");
        let fault = SyncFault::on_this_thread();
        remove(&rpc, &root, dir);
        for _ in 0..2 {
            assert_unsynced(rpc.detach());
            assert_unsynced(rpc.attach());
            assert_unsynced(rpc.delete());
            assert_eq!(links(VETH_PREFIX), Vec::<String>::new(), "{dir:?}");
            assert_eq!(bridges().len(), 1, "{dir:?}");
        }
        drop(fault);
        let (code, _) = rpc.detach().expect_err("nothing is attached");
        assert_eq!(code, traits::ErrorCode::NotFound, "{dir:?}");
        assert_eq!(rpc.delete(), Ok(()), "{dir:?}");
        assert_eq!(bridges(), Vec::<String>::new(), "{dir:?}");
    }
}

/// NET-1・REPAIR-4・#6068（実機前提）: 切り離しが残りを片付けて済んだときも、先に消えていた記録の削除を同期できるまで成功と
/// 答えない。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #6068"]
fn net1_6068_rpc_detach_does_not_succeed_before_removals_are_synced() {
    const REBOOTED: &str = "FC_TEST_REBOOTED_STATE_ROOT";
    if let Some(root) = std::env::var_os(REBOOTED) {
        let rpc = Rpc(RecordedNetwork::new(
            root.into(),
            Arc::new(OpRecorder::new()),
        ));
        fail_syncs_of_for_test(&["web/members-intent"]);
        assert_unsynced(rpc.detach());
        assert_unsynced(rpc.detach());
        fail_syncs_of_for_test(&[]);
        let (code, _) = rpc.detach().expect_err("nothing is attached");
        assert_eq!(code, traits::ErrorCode::NotFound);
        assert_eq!(rpc.delete(), Ok(()));
        return;
    }
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    let rpc = Rpc::new(&root);
    assert_eq!(rpc.create(), Ok(()));
    // 残っていた意図記録: 確定記録を消した同期に失敗して止まり、頼み直しが意図記録の側を片付ける。
    // 消えていた意図記録: 接続のときに消した同期に失敗し、切り離しはふつうに済む。
    for (dir, intent_left) in [
        (&["web/members"] as &'static [&'static str], true),
        (&["web/members-intent"], false),
    ] {
        assert_eq!(rpc.attach(), Ok(()), "{dir:?}");
        let _fault = SyncFault::on_this_thread();
        with_guard(&root, |guard| {
            let member = guard.members().expect("members").remove(0);
            let intent = intent_of(&member, &netns_dir(&root));
            guard.write_member_intent(&intent).expect("write intent");
            fail_syncs_of_for_test(dir);
            let removed = match intent_left {
                true => guard.remove_member(member.id()),
                false => guard.remove_member_intent(intent.id()),
            };
            assert!(removed.is_err(), "{dir:?}");
        });
        for _ in 0..2 {
            assert_unsynced(rpc.detach());
            assert_eq!(links(VETH_PREFIX), Vec::<String>::new(), "{dir:?}");
            assert_c1_is_gone(&root);
        }
        fail_syncs_of_for_test(&[]);
        let (code, _) = rpc.detach().expect_err("nothing is attached");
        assert_eq!(code, traits::ErrorCode::NotFound, "{dir:?}");
    }
    assert_eq!(rpc.delete(), Ok(()));

    // 再起動の前の確定記録: boot ID を書き換えて pin を外し、新しい network namespace でこの試験をもう一度起動して切り離す。
    assert_eq!(rpc.create(), Ok(()));
    assert_eq!(rpc.attach(), Ok(()));
    let path = root.join("@networks/web/realized");
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id").expect("boot id");
    let realized = std::fs::read_to_string(&path).expect("realized");
    let old = realized.replace(boot.trim(), "00000000-0000-0000-0000-000000000000");
    assert_ne!(old, realized);
    std::fs::write(&path, old).expect("realized");
    run(
        "umount",
        &[netns_dir(&root).join("c1").to_str().expect("utf8")],
    );
    let test = "net1_6068_rpc_detach_does_not_succeed_before_removals_are_synced";
    let mut again = Command::new("unshare");
    again
        .arg("--net")
        .arg(std::env::current_exe().expect("test binary"))
        .args(["--ignored", "--exact", test])
        .env(REBOOTED, &root);
    let output = reap::output_within(&mut again, DEADLINE).expect("unshare");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{stdout}"
    );
}

/// NET-1・REPAIR-4・#6068（実機前提）: 途中で落ちた作成の請求書を消した同期に失敗したら、同期が通るまで作成は成功と、削除は
/// `NotFound` と答えない。接続と切り離しは今までどおり断る。通れば、
/// 作成は成功、削除は `NotFound` で収束する。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #6068"]
fn net1_6068_rpc_create_waits_for_its_claim_removal_to_be_synced() {
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    let rpc = Rpc::new(&root);
    let token = "fandhe-net:web:1:0:0";
    let not_realized: Outcome = Err((
        traits::ErrorCode::FailedPrecondition,
        "network is not realized".to_owned(),
    ));
    let absent: Outcome = Err((
        traits::ErrorCode::NotFound,
        "network does not exist".to_owned(),
    ));
    for (op, settled) in [
        (Rpc::create as fn(&Rpc) -> Outcome, Ok(())),
        (Rpc::delete, absent),
    ] {
        let _fault = SyncFault::on_this_thread();
        with_guard(&root, |guard| {
            let intent = RealizedIntent::new(
                RealizedOp::Create,
                guard.network().clone(),
                token,
                prefix("10.89.1.0", 24),
                prefix("10.89.1.1", 24),
                HostGeneration::current().expect("generation"),
            )
            .expect("intent");
            guard.write_realized_intent(&intent).expect("write intent");
            let claim = FailedCreateClaim::from_record(&format!(
                "fandhe-net-claim v1\nnetwork=web\ntoken={token}\nbridge=1\ntable=1\n"
            ))
            .expect("claim");
            guard.save_reclaim_create(&claim).expect("save claim");
            fail_syncs_of_for_test(&["web/pending-reclaim"]);
            assert!(guard.remove_reclaim_create_if(&claim).is_err());
        });
        for _ in 0..2 {
            assert_unsynced(op(&rpc));
            assert_eq!(rpc.attach(), not_realized);
            assert_eq!(rpc.detach(), not_realized);
            assert_eq!(bridges(), Vec::<String>::new());
        }
        fail_syncs_of_for_test(&[]);
        assert_eq!(op(&rpc), settled);
        if settled.is_err() {
            assert_eq!(rpc.create(), Ok(()));
        }
        assert_eq!(rpc.delete(), Ok(()));
    }
}

/// 再起動の前に残った印（NET-1・#6093）。
#[derive(Debug, Clone, Copy, PartialEq)]
enum Left {
    /// 作りかけ。同じトークンの作成の請求書もある。
    Create,
    /// 消しかけ。作成済みの記録は消えた後。
    Delete,
    /// 消しかけ。作成済みの記録が残っている。
    DeleteWithRealized,
}
const ALL_LEFT: [Left; 3] = [Left::Create, Left::Delete, Left::DeleteWithRealized];
/// 操作の順は、作成・接続・切り離し・削除。
const OPS: [fn(&Rpc) -> Outcome; 4] = [Rpc::create, Rpc::attach, Rpc::detach, Rpc::delete];

/// 再起動の代わりに、記録の世代を boot ID の違うものにする（本物の再起動はしない）。
fn previous_boot() -> HostGeneration {
    let netns = HostGeneration::current().expect("generation").netns();
    HostGeneration::new("00000000-0000-0000-0000-000000000000", netns).expect("generation")
}

/// 一度作ってから消したネットワークの、作成済みの記録。
fn deleted_network(rpc: &Rpc, root: &Path) -> RealizedRecord {
    assert_eq!(rpc.create(), Ok(()));
    let record = with_guard(root, |guard| guard.realized().expect("realized"));
    assert_eq!(rpc.delete(), Ok(()));
    record.expect("realized")
}

/// `generation` で `record` を作るか消す途中で落ちた記録を残す。
fn leave(root: &Path, record: &RealizedRecord, left: Left, generation: &HostGeneration) {
    with_guard(root, |guard| {
        if left == Left::DeleteWithRealized {
            commit_realized(guard, record, generation);
        }
        let op = match left {
            Left::Create => RealizedOp::Create,
            _ => RealizedOp::Delete,
        };
        let intent = RealizedIntent::new(
            op,
            record.name().clone(),
            record.token(),
            record.subnet(),
            record.gateway(),
            generation.clone(),
        );
        guard
            .write_realized_intent(&intent.expect("intent"))
            .expect("write intent");
        if left == Left::Create {
            let claim = format!(
                "fandhe-net-claim v1\nnetwork=web\ntoken={}\nbridge=1\ntable=1\n",
                record.token()
            );
            guard
                .save_reclaim_create(&FailedCreateClaim::from_record(&claim).expect("claim"))
                .expect("save claim");
        }
    });
}

fn commit_realized(
    guard: &NetworkLockGuard<'_>,
    record: &RealizedRecord,
    generation: &HostGeneration,
) {
    let created = record.to_created(Default::default());
    let record = RealizedRecord::from_created(
        &created,
        record.subnet(),
        record.table_handle(),
        generation.clone(),
    );
    guard
        .commit_realized(&record.expect("record"))
        .expect("commit realized");
}

/// `web` の記録の中身。
fn web_records(root: &Path) -> Vec<Option<Vec<u8>>> {
    ["realized", "realized.intent", "pending-reclaim/create"]
        .map(|file| std::fs::read(root.join("@networks/web").join(file)).ok())
        .to_vec()
}

/// どの操作も `FAILED_PRECONDITION` で断り、記録も請求書も変えない。
#[track_caller]
fn assert_all_refused(rpc: &Rpc, root: &Path, case: &str) {
    let before = web_records(root);
    for (i, op) in OPS.iter().enumerate() {
        let code = op(rpc).map_err(|(code, _)| code);
        // 作成済みの記録があれば、作成は「もうある」と答える。
        let expected = if i == 0 && before[0].is_some() {
            traits::ErrorCode::AlreadyExists
        } else {
            traits::ErrorCode::FailedPrecondition
        };
        assert_eq!(code, Err(expected), "{case}: op {i}");
        assert_eq!(web_records(root), before, "{case}: op {i}");
    }
}

/// NET-1・REPAIR-4・#6093（実機前提）: 再起動の前の作りかけ・消しかけの印は、bridge もテーブルも無ければ、作成・削除と、
/// 作成済みの記録が残っているときの接続が片付けて進む。応答は再起動していないときと同じ。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #6093"]
fn net1_6093_rpc_clears_the_unfinished_operation_of_a_previous_boot() {
    use traits::ErrorCode::{FailedPrecondition, NotFound};
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    let rpc = Rpc::new(&root);
    let record = deleted_network(&rpc, &root);
    // 作成・接続・切り離し・削除の応答。
    let refused = Err(FailedPrecondition);
    let table = [
        (Left::Create, [Ok(()), refused, refused, Err(NotFound)]),
        (Left::Delete, [Ok(()), refused, refused, Ok(())]),
        (
            Left::DeleteWithRealized,
            [Ok(()), Err(NotFound), refused, Ok(())],
        ),
    ];
    for generation in [previous_boot(), HostGeneration::current().expect("now")] {
        for (left, expected) in table {
            for (i, (op, expected)) in OPS.iter().zip(expected).enumerate() {
                let case = format!("{left:?} op {i} {generation:?}");
                leave(&root, &record, left, &generation);
                let before = web_records(&root);
                assert_eq!(op(&rpc).map_err(|(code, _)| code), expected, "{case}");
                if expected == refused {
                    assert_eq!(web_records(&root), before, "{case}");
                } else if i != 0 {
                    assert_eq!(web_records(&root), [None, None, None], "{case}");
                }
                // どの応答の後も、頼み直しだけで使える状態に戻る。
                if i != 0 {
                    assert_eq!(rpc.create(), Ok(()), "{case}");
                }
                assert_eq!(bridges().len(), 1, "{case}");
                assert_eq!(rpc.delete(), Ok(()), "{case}");
                assert_eq!(bridges(), Vec::<String>::new(), "{case}");
            }
        }
    }

    // 再起動の後の削除が、同名の bridge のせいで 1 回失敗して印を残しても、bridge が無くなれば頼み直しで済む。
    with_guard(&root, |guard| {
        commit_realized(guard, &record, &previous_boot())
    });
    let created = record.to_created(Default::default());
    let bridge = created.bridge.as_str();
    run("ip", &["link", "add", bridge, "type", "bridge"]);
    let (code, message) = rpc.delete().expect_err("foreign bridge");
    assert_eq!(code, traits::ErrorCode::Internal, "{message}");
    assert!(web_records(&root)[1].is_some(), "{message}");
    assert_all_refused(&rpc, &root, "after the failed delete");
    run("ip", &["link", "delete", bridge]);
    assert_eq!(rpc.delete(), Ok(()));
    assert_eq!(web_records(&root), [None, None, None]);
}

/// NET-1・SEC-1・#6093（実機前提）: 実物がある・調べられない・再起動の前だと言い切れないときは、何も消さずに断る。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #6093"]
fn net1_6093_rpc_keeps_the_unfinished_operation_unless_absence_is_proven() {
    const UNPRIVILEGED: &str = "FC_TEST_UNPRIVILEGED_STATE_ROOT";
    if let Some(root) = std::env::var_os(UNPRIVILEGED) {
        let root = PathBuf::from(root);
        let recorder = Arc::new(OpRecorder::new());
        let rpc = Rpc(RecordedNetwork::new(root.clone(), recorder));
        assert_all_refused(&rpc, &root, "unprivileged");
        return;
    }
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    let rpc = Rpc::new(&root);
    let record = deleted_network(&rpc, &root);
    let created = record.to_created(Default::default());
    let (bridge, table) = (created.bridge.as_str(), created.table.as_str());
    let now = HostGeneration::current().expect("generation");
    let netns = NetnsIdentity::new(now.netns().dev(), now.netns().ino() + 1);
    let other_netns = HostGeneration::new(now.boot_id(), netns).expect("generation");
    let link = |name: &str, alias: Option<&str>| {
        run("ip", &["link", "add", name, "type", "bridge"]);
        if let Some(alias) = alias {
            run("ip", &["link", "set", name, "alias", alias]);
        }
    };
    for left in ALL_LEFT {
        let clean = || {
            with_guard(&root, |guard| {
                guard.remove_realized().expect("remove realized");
                guard.remove_realized_intent().expect("remove intent");
            });
        };
        leave(&root, &record, left, &previous_boot());
        for (name, alias) in [
            (bridge, None),
            (bridge, Some(record.token())),
            ("renamed0", Some(record.token())),
        ] {
            link(name, alias);
            assert_all_refused(&rpc, &root, &format!("{left:?} {name} {alias:?}"));
            run("ip", &["link", "delete", name]);
        }
        run("nft", &["add", "table", "ip", table]);
        assert_all_refused(&rpc, &root, &format!("{left:?} table"));
        run("nft", &["list", "table", "ip", table]);
        run("nft", &["delete", "table", "ip", table]);

        // 新しい user namespace からは、この network namespace のテーブルを照会できない（EPERM）。
        let test = "net1_6093_rpc_keeps_the_unfinished_operation_unless_absence_is_proven";
        let mut again = Command::new("unshare");
        again
            .args(["--user", "--map-root-user"])
            .arg(std::env::current_exe().expect("test binary"))
            .args(["--ignored", "--exact", test])
            .env(UNPRIVILEGED, &root);
        let output = reap::output_within(&mut again, DEADLINE).expect("unshare");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{stdout}"
        );
        clean();

        leave(&root, &record, left, &other_netns);
        assert_all_refused(&rpc, &root, &format!("{left:?} another netns"));
        clean();
    }
}

/// NET-1・REPAIR-4・#6093（実機前提）: 再起動の前の印を片付ける途中の同期に失敗したら `INTERNAL` で、直ってから頼み直すと片付く。
#[test]
#[ignore = "requires root in fresh network and mount namespaces (unshare --net --mount): NET-1, #6093"]
fn net1_6093_rpc_clearing_a_previous_boot_waits_for_the_sync() {
    enter_private_mounts();
    let host = Host::bind();
    let root = host.state_root();
    let rpc = Rpc::new(&root);
    let record = deleted_network(&rpc, &root);
    let cases: [(Left, &'static [&'static str], &[usize]); 4] = [
        (Left::Create, &["web/pending-reclaim"], &[0, 3]),
        (Left::Create, &["@networks/web"], &[0, 3]),
        (Left::Delete, &["@networks/web"], &[0, 3]),
        (Left::DeleteWithRealized, &["@networks/web"], &[0, 1, 3]),
    ];
    for (left, dir, ops) in cases {
        for &i in ops {
            let case = format!("{left:?} {dir:?} op {i}");
            leave(&root, &record, left, &previous_boot());
            let fault = SyncFault::on_this_thread();
            fail_syncs_of_for_test(dir);
            assert_unsynced(OPS[i](&rpc));
            // 作成と削除は、記録がもう見えなくなっていても、同期が通るまで断り続ける。
            assert_unsynced(rpc.create());
            assert_unsynced(rpc.delete());
            assert_eq!(bridges(), Vec::<String>::new(), "{case}");
            drop(fault);
            assert_eq!(rpc.create(), Ok(()), "{case}");
            assert_eq!(rpc.delete(), Ok(()), "{case}");
            assert_eq!(web_records(&root), [None, None, None], "{case}");
        }
    }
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

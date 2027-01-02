//! 本物の plugin-net と本番の特権ランチャーで、start → 接続と公開 → 終了 → 切り離し → 削除を通す実機前提試験
//! （NET-1・NET-3・CORE-1・SEC-1・REPAIR-4・REPAIR-12・#3074）。
//!
//! - 前提: root・使い捨ての network / mount namespace と、外部コマンドの `setcap`・`setpriv`・`nft`・`mount`・`systemd-run`
//!   （公開の試験は `ip`・`unshare`・`nsenter` も）。plugin-net の bin は [`PLUGIN_ENV`]、user manager（`cpu`・`memory`・
//!   `pids` の委譲つき）が動いている利用者の uid は [`USER_ENV`] で渡す。欠ければ `PRECONDITION FAILED` で失敗する
//! - `/etc/subuid`・`/etc/subgid` の割り当ての有無で、期待する写像と supervisor の bounding set が変わる。利用者を変えて両方を
//!   流す（#6172）
//! - ホストに残さないもの: 導入先・状態ルートは、自分の mount namespace の `/usr/libexec` に載せた tmpfs に作る
//! - 実行方法: `docs/verification/real-machine-tests.md`「本物の plugin-net の start から削除まで」
#![cfg(target_os = "linux")]

#[path = "../../plugin/tests/support/json_lines_contract.rs"]
mod json_lines;
#[path = "../../plugin-net/tests/support/leftover_helpers.rs"]
mod leftover_helpers;
#[path = "../../core/tests/support/reap.rs"]
mod reap;
#[path = "support/rootfs.rs"]
mod rootfs;

use std::io::{BufRead as _, BufReader, Read as _};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, chown};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use fandhe_container_core::cgroups::DelegatedCgroup;
use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{create, delete};
use fandhe_container_core::plugin_trust::verify_plugin_dir;
use fandhe_container_core::systemd_run::{
    SystemdRunRejection, resolve_systemd_run, systemd_run_candidates,
};
use fandhe_container_core::traits::{ContainerId, CreateRequest, DeleteRequest, GetStateRequest};
use fandhe_container_net::netlink_route::IpPrefix;
use fandhe_container_net::network_store::{NetworkDefinition, NetworkStore};
use fandhe_container_supervisor::container_options::document::ContainerOptionsDocument;
use fandhe_container_supervisor::container_options::store::{bind_generation, prepare_create};
use fandhe_container_supervisor::init::{OrphanTermination, OrphanTrigger, terminate_orphan};
use fandhe_container_supervisor::start_contract::StartReport;
use fandhe_container_supervisor::state::open_default_store;
use json_lines::Violation;

/// plugin-net の bin の絶対パス（別の crate の bin なので `CARGO_BIN_EXE_*` では引けない）。
const PLUGIN_ENV: &str = "FANDHE_CONTAINER_TEST_PLUGIN_NET";
/// 子の役（[`child_role`]）を選ぶ環境変数。
const ROLE_ENV: &str = "FANDHE_CONTAINER_TEST_NET_REAL_ROLE";
const PLUGIN: &str = "fandhe-container-plugin-net";
const INSTALL: &str = "/usr/libexec/fandhe-container";
/// supervisor を動かす非特権の利用者の uid を渡す環境変数。DNS ヘルパーの scope を作るので、user manager が動いていること。
const USER_ENV: &str = "FANDHE_CONTAINER_TEST_NET_USER";
/// 割り当てのある利用者で流す回に `1` を付ける。付け方と実際の割り当てが食い違えば失敗する（片方だけを 2 回流さないため）。
const ID_HELPER_ENV: &str = "FANDHE_CONTAINER_TEST_ID_HELPER";
/// ランチャーに付ける capability（`scripts/install-privileged-launcher.sh` と同じ 9 件）。
const LAUNCHER_CAPS: &str = "cap_sys_admin,cap_mknod,cap_setpcap,cap_net_admin,cap_audit_write,cap_dac_override,cap_kill,cap_net_bind_service,cap_setgid+ep";
const WITHIN: Duration = Duration::from_secs(60);
/// cgroup の全プロセスを SIGKILL してから止まるまでの上限。
const STOP_WITHIN: Duration = Duration::from_secs(10);
const PORT: u16 = 8080;
/// 公開先のアドレス（文書用の範囲。自分の network namespace の `lo` に付ける）。
const HOST_ADDR: &str = "192.0.2.10";
const EXIT_CODE: i32 = 7;
/// [`Host::create`] の `publish` に 1 つだけ渡すと、ネットワークなし（`none`）のコンテナにする。
const NO_NETWORK: &str = "no-network";

/// `ready` が値を返すまで待つ。[`WITHIN`] を過ぎたら `what` を出して失敗する。
fn wait_until<T>(what: &str, mut ready: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WITHIN;
    loop {
        if let Some(v) = ready() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// `path` を調べた結果。無ければ `None`。ほかの失敗は「無い」と読まずに試験を落とす。
fn if_present<T>(path: &Path, result: std::io::Result<T>) -> Option<T> {
    match result {
        Ok(v) => Some(v),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

fn run(program: &str, args: &[&str]) -> String {
    let out = reap::output_within(Command::new(program).args(args), WITHIN).expect(program);
    assert!(out.status.success(), "{program} {args:?}: {out:?}");
    String::from_utf8(out.stdout).expect("utf8")
}

/// この試験バイナリを子の役で起動するための引数（`child_role` だけを動かす）。
const ROLE_ARGS: [&str; 3] = ["--exact", "child_role", "--nocapture"];

/// 子の役。親の試験が環境変数で選んだときだけ動く。
#[test]
fn child_role() {
    let Some(role) = std::env::var_os(ROLE_ENV) else {
        return;
    };
    let role = role.into_string().expect("utf8");
    match role.split(' ').collect::<Vec<_>>()[..] {
        ["container"] => container(true),
        ["container", NO_NETWORK] => container(false),
        ["create", state, bundle, network, id, ref publish @ ..] => {
            create_container(Path::new(state), Path::new(bundle), network, id, publish);
        }
        ["connect", to] => {
            let to = to.parse().expect("address");
            let got = TcpStream::connect_timeout(&to, Duration::from_secs(5));
            println!("\nCONNECT {:?}", got.map(drop).map_err(|e| e.kind()));
        }
        ["define", state, name, addr] => {
            // 状態ルートは状態ストアが先に初期化する（CLI の `network create` と同じ順）。
            open_default_store(Some(state.into())).expect("store");
            let subnet = IpPrefix::new(addr.parse().expect("addr"), 24).expect("subnet");
            NetworkStore::open(Path::new(state))
                .expect("network store")
                .create(&NetworkDefinition::bridge(name, subnet).expect("definition"))
                .expect("define");
        }
        // supervisor が居ないコンテナへの CLI の `stop` と `delete`。
        ["stop-orphan-and-delete", state, id] => {
            let store = open_default_store(Some(state.into())).expect("store");
            let cgroup = DelegatedCgroup::detect().expect("delegated cgroup");
            let id = ContainerId::new(id).expect("id");
            let stopped = terminate_orphan(
                store.as_ref(),
                Path::new(state),
                &id,
                Instant::now() + WITHIN,
                OrphanTrigger::ExplicitStop,
            );
            assert!(
                matches!(stopped, Ok(OrphanTermination::Terminated { .. })),
                "{stopped:?}"
            );
            delete(
                store.as_ref(),
                &OpRecorder::new(),
                &cgroup,
                &DeleteRequest::new(id),
            )
            .expect("delete");
        }
        ["status", state, id] => {
            let store = open_default_store(Some(state.into())).expect("store");
            let id = ContainerId::new(id).expect("id");
            let record = store.get(&GetStateRequest::new(id)).expect("record");
            println!(
                "\nSTATUS {:?} {:?}",
                record.status().state(),
                record.status().exit_code()
            );
        }
        ref other => panic!("unknown role {other:?}"),
    }
}

/// コンテナの中の役: 自分のアドレスを `/ready` に書いて [`PORT`] で待ち受け、`/stop` ができたら [`EXIT_CODE`] で終わる。
fn container(networked: bool) {
    let _listener = TcpListener::bind(("0.0.0.0", PORT)).expect("listen");
    let route = UdpSocket::bind("0.0.0.0:0").expect("udp");
    let routed = route.connect("10.89.1.1:9");
    assert_eq!(
        routed.is_ok(),
        networked,
        "route to the gateway: {routed:?}"
    );
    let addr = route.local_addr().expect("local addr").ip().to_string();
    std::fs::write("/ready.tmp", addr).expect("write");
    std::fs::rename("/ready.tmp", "/ready").expect("rename");
    wait_until("the stop file", || {
        let stop = Path::new("/stop");
        if_present(stop, std::fs::metadata(stop)).map(drop)
    });
    // 再起動した次のコンテナが、前の合図と宛先を読まないようにする。
    for name in ["/ready", "/stop"] {
        std::fs::remove_file(name).expect("remove");
    }
    std::process::exit(EXIT_CODE);
}

/// CLI の `create --network <network> -p …`（#5839 まで断られる）と同じ順で、文書と記録を作る。
fn create_container(state: &Path, bundle: &Path, network: &str, id: &str, publish: &[&str]) {
    let store = open_default_store(Some(state.to_owned())).expect("store");
    let id = ContainerId::new(id).expect("id");
    let (network, publish) = match publish {
        [NO_NETWORK] => ("none", &[][..]),
        publish => (network, publish),
    };
    let doc = ContainerOptionsDocument::new(vec![], vec![], None, None, vec![])
        .and_then(|d| d.with_network(Some(network.to_owned()), vec![], vec![]))
        .and_then(|d| d.with_publish(publish.iter().map(|p| (*p).to_owned()).collect()))
        .expect("document");
    let req = CreateRequest::new(id.clone(), bundle.to_owned()).expect("request");
    let (req, doc) = bind_generation(&req, &doc).expect("generation");
    let _prepared = prepare_create(state, &id, &doc, || true, WITHIN).expect("options");
    create(store.as_ref(), &OpRecorder::new(), &req).expect("create");
}

/// 導入済みの一式と、1 つの状態ルート。
struct Host {
    work: PathBuf,
    state: PathBuf,
    cgroup: PathBuf,
    user: u32,
    /// 利用者の範囲の割り当ての先頭（subuid・subgid）。無ければ `None`。
    subordinate: Option<[u32; 2]>,
}

/// `user` の最初の割り当ての先頭。片方のファイルにしか無いのは前提の誤り。
fn subordinate_ids(user: u32) -> Option<[u32; 2]> {
    let name = run("id", &["-un", &user.to_string()]);
    let start = |path: &str| {
        let text = if_present(Path::new(path), std::fs::read_to_string(path))?;
        text.lines().find_map(|line| {
            let mut fields = line.split(':');
            let owner = fields.next()?;
            (owner == name.trim() || owner == user.to_string())
                .then(|| fields.next()?.parse().ok())?
        })
    };
    match ["/etc/subuid", "/etc/subgid"].map(start) {
        [Some(uid), Some(gid)] => Some([uid, gid]),
        [None, None] => None,
        other => panic!("the user must be in both subuid and subgid, or in neither: {other:?}"),
    }
}

impl Host {
    /// 前提を確かめ、tmpfs の上に本番と同じ配置で導入する。
    fn install() -> Self {
        let precondition = |ok: bool, what: &str| {
            assert!(
                ok,
                "net_plugin_real: PRECONDITION FAILED (test environment, not a regression): {what}"
            );
        };
        let uid = std::fs::metadata("/proc/self").expect("proc").uid();
        precondition(uid == 0, "requires root");
        for kind in ["net", "mnt"] {
            let ns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/{kind}")).expect("ns");
            precondition(
                ns("self") != ns("1"),
                "run in fresh network and mount namespaces",
            );
        }
        let plugin = std::env::var_os(PLUGIN_ENV).map(PathBuf::from);
        precondition(
            plugin.as_ref().is_some_and(|p| p.is_file()),
            "set FANDHE_CONTAINER_TEST_PLUGIN_NET to the plugin-net binary",
        );
        let user = std::env::var(USER_ENV)
            .ok()
            .and_then(|uid| uid.parse().ok());
        let user = user.filter(|uid| *uid != 0).unwrap_or(0);
        precondition(
            user != 0 && Path::new(&format!("/run/user/{user}/systemd/private")).exists(),
            "set FANDHE_CONTAINER_TEST_NET_USER to a uid with a running systemd user manager",
        );
        let subordinate = subordinate_ids(user);
        precondition(
            subordinate.is_some() == std::env::var(ID_HELPER_ENV).is_ok_and(|v| v == "1"),
            "set FANDHE_CONTAINER_TEST_ID_HELPER=1 if and only if the user has subordinate ids",
        );
        // 本番の start と同じく user manager の下に置く。外からは、残った DNS ヘルパーを回収できない。
        let manager = PathBuf::from(format!(
            "/sys/fs/cgroup/user.slice/user-{user}.slice/user@{user}.service"
        ));
        let controllers = std::fs::read_to_string(manager.join("cgroup.subtree_control"));
        let controllers = controllers.expect("cgroup v2");
        precondition(
            ["cpu", "memory", "pids"]
                .iter()
                .all(|c| controllers.split_whitespace().any(|have| have == *c)),
            "cpu, memory and pids must be enabled in the user manager's cgroup.subtree_control",
        );
        run("mount", &["--make-rprivate", "/"]);
        run(
            "mount",
            &["-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/usr/libexec"],
        );
        let (bin, plugins) = (
            Path::new(INSTALL).join("bin"),
            Path::new(INSTALL).join("plugins"),
        );
        let work = Path::new(INSTALL).join("work");
        let state = work.join("state");
        for dir in [&bin, &plugins, &state] {
            std::fs::create_dir_all(dir).expect("mkdir");
        }
        // umask によらず、信頼性の検査が求める「所有者だけが書ける」形にする。
        for dir in [Path::new(INSTALL), &bin, &plugins, &work] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        for (from, to) in [
            (
                Path::new(env!("CARGO_BIN_EXE_fandhe-container-launcher")),
                bin.join("fandhe-container-launcher"),
            ),
            (
                Path::new(env!("CARGO_BIN_EXE_fandhe-container-supervisor")),
                bin.join("fandhe-container-supervisor"),
            ),
            (&plugin.expect("checked"), plugins.join(PLUGIN)),
        ] {
            std::fs::copy(from, &to).expect("copy a binary");
            std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        }
        let launcher = bin.join("fandhe-container-launcher");
        run("setcap", &[LAUNCHER_CAPS, launcher.to_str().expect("utf8")]);
        let digest = verify_plugin_dir(&plugins)
            .and_then(|d| d.verify_file(PLUGIN.as_ref()))
            .and_then(|f| f.sha256())
            .expect("sha256");
        let allowlist = plugins.join("allowed-sha256sums");
        std::fs::write(&allowlist, format!("{digest}  {PLUGIN}\n")).expect("allowlist");
        std::fs::set_permissions(&allowlist, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        for dir in [&work, &state] {
            chown(dir, Some(user), Some(user)).expect("chown");
        }
        let cgroup = manager.join(format!("fandhe-net-real-{}", std::process::id()));
        std::fs::create_dir(&cgroup).expect("cgroup");
        // ここから先で失敗しても `Drop` が cgroup を消す。
        let host = Self {
            work,
            state,
            cgroup,
            user,
            subordinate,
        };
        std::fs::write(
            host.cgroup.join("cgroup.subtree_control"),
            "+cpu +memory +pids",
        )
        .expect("delegate controllers");
        precondition(
            host.inventory().is_empty(),
            "run each test in its own network and mount namespaces",
        );
        host.role(
            "setup",
            &format!("define {} web 10.89.1.0", host.state.display()),
        );
        host
    }

    /// `argv` を、利用者 `user` として、委譲した自分の cgroup `name` の中で起動するコマンド。
    fn as_user(&self, name: &str) -> Command {
        let dir = self.cgroup.join(name);
        if if_present(&dir, std::fs::metadata(&dir)).is_none() {
            std::fs::create_dir(&dir).expect("cgroup");
            for f in ["", "cgroup.procs", "cgroup.subtree_control"] {
                chown(dir.join(f), Some(self.user), Some(self.user)).expect("chown cgroup");
            }
        }
        let mut cmd = Command::new("sh");
        cmd.args([
            "-c",
            r#"echo $$ > "$0/cgroup.procs" && u=$1 && shift && exec setpriv --reuid "$u" --regid "$u" --clear-groups -- "$@""#,
        ])
        .arg(&dir)
        .arg(self.user.to_string())
        .stdin(Stdio::null());
        cmd
    }

    /// この試験バイナリを利用者として `role` で動かし、stdout を返す。
    fn role(&self, name: &str, role: &str) -> String {
        let mut cmd = self.as_user(name);
        cmd.arg(std::env::current_exe().expect("current_exe"))
            .args(ROLE_ARGS)
            .env(ROLE_ENV, role);
        let out = reap::output_within(&mut cmd, WITHIN).expect("role");
        assert!(out.status.success(), "{role}: {out:?}");
        String::from_utf8(out.stdout).expect("utf8")
    }

    /// ネットワーク `web` のコンテナを作る。`publish` は `-p` の書き方のまま。
    fn create(&self, id: &str, publish: &[&str]) {
        self.create_in("web", id, publish);
    }

    /// bundle とコンテナの記録を作る。
    fn create_in(&self, network: &str, id: &str, publish: &[&str]) {
        let bundle = self.work.join(id);
        std::fs::create_dir(&bundle).expect("bundle");
        let ld = rootfs::make_rootfs(&bundle.join("rootfs"), rootfs::ProcDir::Create);
        let role = match publish {
            [NO_NETWORK] => format!("container {NO_NETWORK}"),
            _ => "container".to_owned(),
        };
        let args = ROLE_ARGS.map(|a| format!("\"{a}\"")).join(",");
        let config = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs","readonly":false}},"hostname":"{id}",
"process":{{"user":{{"uid":0,"gid":0}},"args":["/probe",{args}],
"env":["PATH=/","{ROLE_ENV}={role}","LD_LIBRARY_PATH={ld}"],"cwd":"/"}},
"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"uts"}},{{"type":"ipc"}},{{"type":"user"}},{{"type":"network"}}]}}}}"#
        );
        std::fs::write(bundle.join("config.json"), config).expect("config.json");
        let owner = format!("{0}:{0}", self.user);
        run("chown", &["-R", &owner, bundle.to_str().expect("utf8")]);
        let paths = format!("{} {}", self.state.display(), bundle.display());
        let role = [&["create", &paths, network, id], publish]
            .concat()
            .join(" ");
        self.role("setup", &role);
    }

    /// start し、成功の報告を待つ。
    fn start(&self, id: &str) -> Running {
        self.start_with(id, &[])
    }

    /// `options` を足して start し、成功の報告を待つ。
    fn start_with(&self, id: &str, options: &[&str]) -> Running {
        let (running, line) = self.launch(id, options);
        match StartReport::decode(&line) {
            Ok(StartReport::Started { .. }) => {}
            other => panic!("{id}: {other:?}\n{}", running.stderr()),
        }
        running
    }

    /// 失敗する start。報告の行を返す。
    fn start_fails(&self, id: &str) -> String {
        let (mut running, line) = self.launch(id, &[]);
        let status = reap::wait_within(&mut running.child, WITHIN)
            .unwrap_or_else(|e| panic!("{id}: {e}\n{}", running.stderr()));
        assert!(!status.success(), "{status}: {}", running.stderr());
        String::from_utf8(line).expect("utf8")
    }

    /// 失敗した start の知らせが 1 行だけで、回収より先に `-p` を見るように伝えること（NET-3・REPAIR-4・#6169）。
    fn assert_told_to_check_publish_first(&self, id: &str, code: &str) {
        let log = self.log(id);
        let told: Vec<_> = log
            .lines()
            .filter(|l| l.contains("network_attachment_left"))
            .collect();
        let want = format!(
            r#"stderr {{"component":"supervisor","event":"network_attachment_left","code":"{code}","detail":"the network attachment, or records of an unfinished network creation, may remain; if a start with -p failed, first check that each host address exists on this host and each host port is free; then start the container again, or another one on the same network if this one has stopped, or see docs/setup/network-reclaim-recovery.md"}}"#
        );
        assert_eq!(told, [want], "{log}");
    }

    /// 本番と同じ引数でランチャーから start し、報告の 1 行を待つ。
    fn launch(&self, id: &str, options: &[&str]) -> (Running, Vec<u8>) {
        let log = self.work.join(format!("{id}.stderr"));
        let mut child = self
            .as_user(id)
            .arg(Path::new(INSTALL).join("bin/fandhe-container-launcher"))
            .arg("start")
            .arg("--root")
            .arg(&self.state)
            .args(options)
            .arg(id)
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(&log).expect("log"))
            .spawn()
            .expect("launcher");
        let stdout = child.stdout.take().expect("piped");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = Vec::new();
            let read = BufReader::new(stdout.take(4096)).read_until(b'\n', &mut line);
            // 送れないのは、受け手が期限切れで先に失敗したときだけ。
            let _ = tx.send(read.map(|_| line));
        });
        let running = Running {
            id: id.to_owned(),
            child,
            log,
            rootfs: self.work.join(id).join("rootfs"),
            user: self.user,
            subordinate: self.subordinate,
        };
        let line = rx
            .recv_timeout(WITHIN)
            .unwrap_or_else(|e| panic!("{id}: no start report: {e}\n{}", running.stderr()))
            .expect("read the start report");
        (running, line)
    }

    /// `id` の supervisor の記録。
    fn log(&self, id: &str) -> String {
        let path = self.state.join(format!("@supervisor-logs/{id}.log"));
        std::fs::read_to_string(path).expect("supervisor log")
    }

    /// socket の置き場の掃除を失敗させる。走査位置の記録の名前がディレクトリだと、排他を確かめられず始められない。
    fn block_socket_sweep(&self) {
        let cursor = self
            .state
            .join("@plugin-net/fandhe-container/fcsweep-cursor");
        if if_present(&cursor, std::fs::symlink_metadata(&cursor)).is_some() {
            std::fs::remove_file(&cursor).expect("cursor");
        }
        std::fs::create_dir(&cursor).expect("cursor");
        chown(&cursor, Some(self.user), Some(self.user)).expect("chown cursor");
    }

    /// 終了の記録（状態と終了コード）。
    fn status(&self, id: &str) -> String {
        let out = self.role("setup", &format!("status {} {id}", self.state.display()));
        out.lines()
            .find_map(|l| l.strip_prefix("STATUS "))
            .expect("status line")
            .to_owned()
    }

    /// ネットワークを作った記録の inode と中身。作り直せば変わる。
    fn realized(&self) -> (u64, Vec<u8>) {
        let path = self.state.join("@networks/web/realized");
        let ino = std::fs::metadata(&path).expect("realized").ino();
        (ino, std::fs::read(&path).expect("realized"))
    }

    /// カーネル資源・pin・記録・印・動いている DNS ヘルパー。消えるべきものが残っていれば名前で分かる。
    ///
    /// 調べられなかったものを「残っていない」と読まない（無いときだけ飛ばし、ほかの失敗は試験を落とす）。
    fn inventory(&self) -> Vec<String> {
        let mut found = Vec::new();
        let dev = std::fs::read_to_string("/proc/self/net/dev").expect("net/dev");
        let links: Vec<&str> = dev
            .lines()
            .filter_map(|l| Some(l.split_once(':')?.0.trim()))
            .collect();
        assert!(links.contains(&"lo"), "no loopback in net/dev: {dev}");
        for (prefix, kind) in [("fcbr", "bridge"), ("fcvh", "veth")] {
            let left = links.iter().filter(|name| name.starts_with(prefix));
            found.extend(left.map(|_| kind.to_owned()));
        }
        for table in run("nft", &["list", "tables"]).lines() {
            found.push(
                table
                    .split_whitespace()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").expect("mountinfo");
        assert!(
            mounts.contains(" /usr/libexec "),
            "the installation is not in mountinfo: {mounts}"
        );
        for line in mounts.lines().filter(|l| l.contains(" - nsfs ")) {
            let at = line.split(' ').nth(4).expect("mount point");
            found.push(format!("pin {}", at.rsplit('/').next().expect("name")));
        }
        std::fs::metadata(&self.state).expect("state root");
        let network = self.state.join("@networks/web");
        for (dir, kind) in [
            (self.state.join("@plugin-net/attached"), "mark"),
            (self.state.join("@netns"), "netns"),
            (self.state.join("@netns/.owned"), "owned"),
            (network.join("members"), "member"),
            (network.join("members-intent"), "intent"),
            (network.join("pending-reclaim"), "claim"),
        ] {
            for entry in if_present(&dir, std::fs::read_dir(&dir))
                .into_iter()
                .flatten()
            {
                let name = entry.expect("entry").file_name();
                // 所有の記録の置き場。中身は上の `owned` で数える。
                if kind == "netns" && name == ".owned" {
                    continue;
                }
                found.push(format!("{kind} {}", name.to_str().expect("utf8")));
            }
        }
        for name in [
            "realized",
            "realized.intent",
            "dns-helper",
            "dns-helper.intent",
            "dns.ctl",
        ] {
            let path = network.join(name);
            if if_present(&path, std::fs::symlink_metadata(&path)).is_some() {
                found.push(name.to_owned());
            }
        }
        let helpers = leftover_helpers::leftover_helpers(Path::new(INSTALL));
        found.extend(helpers.iter().map(|_| "dns process".to_owned()));
        found.sort();
        found
    }

    /// 委譲した cgroup に居る子（supervisor とコンテナ）を止め、cgroup を消す。できなかったことを全部返す。
    fn stop_and_remove(&self) -> Result<(), String> {
        let mut failed = Vec::new();
        let kill = self.cgroup.join("cgroup.kill");
        if let Err(e) = std::fs::write(&kill, "1") {
            failed.push(format!("{}: {e}", kill.display()));
        }
        let deadline = Instant::now() + STOP_WITHIN;
        loop {
            let events = std::fs::read_to_string(self.cgroup.join("cgroup.events"));
            if matches!(&events, Ok(e) if e.lines().any(|l| l == "populated 0")) {
                break;
            }
            if Instant::now() >= deadline {
                failed.push(format!(
                    "not stopped within {STOP_WITHIN:?} ({events:?}): {:?}",
                    processes(&self.cgroup)
                ));
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // 別の scope に居るので、上の cgroup.kill は届かない。
        leftover_helpers::kill_leftover_helpers(Path::new(INSTALL));
        remove_cgroups(&self.cgroup, &mut failed);
        if failed.is_empty() {
            Ok(())
        } else {
            Err(failed.join("\n"))
        }
    }
}

impl Drop for Host {
    /// 失敗したときも子と cgroup を残さない。後始末の失敗は試験を落とし、巻き戻し中は abort を避けて stderr に出す。
    fn drop(&mut self) {
        if let Err(e) = self.stop_and_remove() {
            let e = format!("left behind in {}:\n{e}", self.cgroup.display());
            if std::thread::panicking() {
                eprintln!("{e}");
            } else {
                panic!("{e}");
            }
        }
    }
}

fn child_cgroups(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            found.push(entry.path());
        }
    }
    Ok(found)
}

/// `dir` 以下の cgroup を消し、消せなかった場所と理由を `failed` に足す。
fn remove_cgroups(dir: &Path, failed: &mut Vec<String>) {
    match child_cgroups(dir) {
        Ok(children) => children.iter().for_each(|c| remove_cgroups(c, failed)),
        Err(e) => failed.push(format!("list {}: {e}", dir.display())),
    }
    if let Err(e) = std::fs::remove_dir(dir) {
        failed.push(format!("remove {}: {e}", dir.display()));
    }
}

/// `dir` 以下の cgroup に残るプロセス（失敗の報告用。巻き戻し中にも呼ぶので panic せず、読めなければ理由を載せる）。
fn processes(dir: &Path) -> Vec<String> {
    let at = dir.display();
    let mut found = match std::fs::read_to_string(dir.join("cgroup.procs")) {
        Ok(pids) => pids
            .lines()
            .map(|pid| {
                let comm = std::fs::read_to_string(format!("/proc/{pid}/comm"));
                format!("{at}: {pid} {comm:?}")
            })
            .collect(),
        Err(e) => vec![format!("{at}: {e}")],
    };
    match child_cgroups(dir) {
        Ok(children) => found.extend(children.iter().flat_map(|c| processes(c))),
        Err(e) => found.push(format!("{at}: {e}")),
    }
    found
}

/// `pid` の capability の 5 集合（inheritable・permitted・effective・bounding・ambient）。頭の 0 は省く。
fn caps(pid: &str) -> [String; 5] {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("status");
    ["CapInh:", "CapPrm:", "CapEff:", "CapBnd:", "CapAmb:"].map(|name| {
        let line = status.lines().find_map(|l| l.strip_prefix(name));
        line.expect(name).trim().trim_start_matches('0').to_owned()
    })
}

/// start に成功した supervisor。
struct Running {
    id: String,
    child: Child,
    log: PathBuf,
    rootfs: PathBuf,
    user: u32,
    subordinate: Option<[u32; 2]>,
}

impl Running {
    fn stderr(&self) -> String {
        std::fs::read_to_string(&self.log)
            .unwrap_or_else(|e| format!("{}: {e}", self.log.display()))
    }

    /// コンテナの待ち受けへ、ホスト側の bridge から届くこと。
    fn assert_reachable(&self) {
        let addr = wait_until("the container address", || {
            let ready = self.rootfs.join("ready");
            if_present(&ready, std::fs::read_to_string(&ready))
        });
        let to = SocketAddr::new(addr.parse().expect("address"), PORT);
        TcpStream::connect_timeout(&to, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("{} at {to}: {e}", self.id));
    }

    /// supervisor と、その子（監査の書き手・コンテナの init・あれば DNS ヘルパー）の権限（SEC-1・#5837・#6172）。コンテナの
    /// init の pid を返す。
    ///
    /// - supervisor の inheritable と ambient には、plugin-net にだけ渡す `CAP_NET_BIND_SERVICE`（0x400）が入らない
    /// - 範囲の割り当てがあるときだけ、bounding set に `CAP_SETGID`・`CAP_SETUID`（0xc0）が残る。コンテナとヘルパーは変わらない
    /// - 監査の書き手は exec しない fork なので supervisor と同じ。ヘルパーは child subreaper の supervisor へ
    ///   付け替わった孤児で、bind の後に権限を全部捨てている
    fn assert_capabilities(&self, network: bool) -> String {
        let bounding = match self.subordinate {
            Some(_) => "282015e2",
            None => "28201522",
        };
        let own = ["28201122", "28201522", "28201522", bounding, "28201122"];
        let container = ["", "a80425fb", "a80425fb", "a80425fb", ""];
        let helper = ["", "", "", "201400", ""];
        let supervisor = self.child.id().to_string();
        assert_eq!(caps(&supervisor), own);
        let children = self.children();
        // 一覧の並び順には頼らない。子の数と権限の集合は、そのまま照合する。
        let mut held: Vec<_> = children.iter().map(|pid| caps(pid)).collect();
        held.sort();
        let want = [helper, container, own];
        assert_eq!(held, want[usize::from(!network)..]);
        let init = children.into_iter().find(|pid| caps(pid) == container);
        init.expect("checked above")
    }

    fn children(&self) -> Vec<String> {
        let supervisor = self.child.id();
        let children = format!("/proc/{supervisor}/task/{supervisor}/children");
        let children = std::fs::read_to_string(children).expect("children");
        children.split_whitespace().map(str::to_owned).collect()
    }

    /// コンテナの init の写像。割り当てがあれば範囲写像、無ければ利用者 1 人だけ（SEC-5・#6172）。
    fn assert_id_maps(&self, init: &str) {
        for (i, file) in ["uid_map", "gid_map"].into_iter().enumerate() {
            let map = std::fs::read_to_string(format!("/proc/{init}/{file}")).expect("map");
            let map: Vec<Vec<u32>> = map
                .lines()
                .map(|l| {
                    l.split_whitespace()
                        .map(|n| n.parse().expect("id"))
                        .collect()
                })
                .collect();
            let mut want = vec![vec![0, self.user, 1]];
            if let Some(start) = self.subordinate {
                let count = map.get(1).and_then(|row| row.get(2)).copied().unwrap_or(0);
                assert!(count > 1, "{file}: {map:?}");
                want.push(vec![1, start[i], count]);
            }
            assert_eq!(map, want, "{file}");
        }
    }

    fn stop(&self) {
        std::fs::write(self.rootfs.join("stop"), "").expect("stop file");
    }

    /// コンテナを終わらせ、supervisor が成功で終わり、切り離しと削除の依頼が 1 回ずつ成功したことを照合する。
    ///
    /// `created` は、この start の作成の依頼が作った側か（作ってあれば `ALREADY_EXISTS` で、失敗 1 件に数える）。
    fn finish(mut self, created: bool) {
        self.stop();
        let status = reap::wait_within(&mut self.child, WITHIN)
            .unwrap_or_else(|e| panic!("{}: {e}\n{}", self.id, self.stderr()));
        assert_eq!(status.code(), Some(0), "{}: {}", self.id, self.stderr());
        let log = format!("{INSTALL}/work/state/@supervisor-logs/{}.log", self.id);
        let log = std::fs::read_to_string(log).expect("supervisor log");
        let create = if created { (1, 0) } else { (0, 1) };
        for (op, (success, failure)) in [
            ("net_plugin_create_network", create),
            ("net_plugin_attach", (1, 0)),
            ("supervisor.network_detach", (1, 0)),
            ("supervisor.network_delete", (1, 0)),
        ] {
            let want = format!(r#"{{"op":"{op}","success":{success},"failure":{failure},"#);
            assert_eq!(log.matches(&want).count(), 1, "{want}: {log}");
        }
    }
}

impl Drop for Running {
    /// 途中で失敗した試験の supervisor を、期限つきで回収する（終わっていれば何もしない）。
    fn drop(&mut self) {
        reap::reap_on_drop(&mut self.child);
    }
}

/// ホストの外の相手。自分だけの network namespace から、ホスト（試験の namespace）へ経路を持つ。
///
/// namespace を持つ `cat` は、試験が握る標準入力のパイプが閉じるまで生きる。試験が強制終了しても残らない（REPAIR-12）。
struct Peer(Child);

impl Peer {
    /// [`HOST_ADDR`] をホストに付け、相手とつなぐ。名前空間はプロセスが持つので、ファイルは残らない。
    fn join() -> Self {
        run("ip", &["link", "set", "lo", "up"]);
        run("ip", &["address", "add", HOST_ADDR, "dev", "lo"]);
        // 製品は変えない設定。新しい namespace の初期値は環境で違う。
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").expect("ip_forward");
        let mut holder = Command::new("unshare");
        holder.args(["--net", "--", "cat"]);
        let peer = Self(holder.stdin(Stdio::piped()).spawn().expect("unshare"));
        let pid = peer.0.id().to_string();
        let ns = |pid: &str| std::fs::read_link(format!("/proc/{pid}/ns/net")).expect("ns");
        wait_until("the peer namespace", || {
            (ns(&pid) != ns("self")).then_some(())
        });
        let add = "link add peer0 type veth peer name eth0 netns";
        run("ip", &[add.split(' ').collect(), vec![&pid[..]]].concat());
        run("ip", &["address", "add", "198.51.100.1/24", "dev", "peer0"]);
        run("ip", &["link", "set", "peer0", "up"]);
        for args in [
            "address add 198.51.100.2/24 dev eth0",
            "link set eth0 up",
            "route add default via 198.51.100.1",
        ] {
            let inside = ["--target", &pid, "--net", "--", "ip"];
            run(
                "nsenter",
                &[&inside, &args.split(' ').collect::<Vec<_>>()[..]].concat(),
            );
        }
        peer
    }

    /// ホストの `port` へ TCP でつないだ結果。
    fn connect(&self, port: u16) -> String {
        let mut cmd = Command::new("nsenter");
        cmd.args(["--target", &self.0.id().to_string(), "--net", "--"])
            .arg(std::env::current_exe().expect("current_exe"))
            .args(ROLE_ARGS)
            .env(ROLE_ENV, format!("connect {HOST_ADDR}:{port}"));
        let out = reap::output_within(&mut cmd, WITHIN).expect("connect");
        assert!(out.status.success(), "{out:?}");
        let out = String::from_utf8(out.stdout).expect("utf8");
        let line = out.lines().find_map(|l| l.strip_prefix("CONNECT "));
        line.expect("connect line").to_owned()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        reap::reap_on_drop(&mut self.0);
    }
}

/// カーネルにある DNAT のルールの全部。入っている chain の名前を頭に付ける。
fn port_rules() -> Vec<String> {
    let (mut chain, mut rules) = ("", Vec::new());
    for line in run("nft", &["list", "ruleset"]).lines().map(str::trim) {
        if let Some(name) = line.strip_prefix("chain ") {
            chain = name.trim_end_matches(" {");
        } else if line.contains("dnat") {
            rules.push(format!("{chain}: {line}"));
        }
    }
    rules
}

const REACHED: &str = "Ok(())";
const REFUSED: &str = "Err(ConnectionRefused)";

/// `ids` がつながっているときの [`Host::inventory`]。
fn attached(ids: &[&str]) -> Vec<String> {
    let mut want = [
        "bridge",
        "dns process",
        "dns-helper",
        "dns.ctl",
        "realized",
        "table ip",
    ]
    .map(str::to_owned)
    .to_vec();
    for id in ids {
        want.push("veth".to_owned());
        want.extend(["mark", "member", "netns", "owned", "pin"].map(|kind| format!("{kind} {id}")));
    }
    want.sort();
    want
}

/// 接続が 1 つも無いときの [`Host::inventory`]。
const NOTHING: [&str; 0] = [];

#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: NET-1, #3074"]
fn net1_sec1_3074_real_start_to_delete_leaves_nothing() {
    let host = Host::install();
    host.create("c1", &[]);
    assert_eq!(host.inventory(), NOTHING);
    let c1 = host.start("c1");
    c1.assert_reachable();
    let init = c1.assert_capabilities(true);
    c1.assert_id_maps(&init);
    assert_eq!(host.inventory(), attached(&["c1"]));
    c1.finish(true);
    assert_eq!(host.status("c1"), "Stopped Some(7)");
    assert_eq!(host.inventory(), NOTHING);
}

/// SEC-1・SEC-5・SUP-3: 範囲の割り当ての有無によらず、ネットワークなしのコンテナが起動し、再起動した 2 回目も同じ写像と
/// 権限になる。
#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: SEC-5, #6172"]
fn sec1_sec5_6172_real_restart_without_a_network_keeps_the_id_maps() {
    let host = Host::install();
    host.create("c1", &[NO_NETWORK]);
    let mut c1 = host.start_with("c1", &["--restart", "on-failure:1"]);
    let ready = c1.rootfs.join("ready");
    let wait_ready = || {
        wait_until("the container", || {
            if_present(&ready, std::fs::metadata(&ready))
        })
    };
    wait_ready();
    let first = c1.assert_capabilities(false);
    c1.assert_id_maps(&first);
    c1.stop();
    wait_until("the first container to go", || {
        (!c1.children().contains(&first)).then_some(())
    });
    wait_ready();
    let second = c1.assert_capabilities(false);
    c1.assert_id_maps(&second);
    c1.stop();
    let status = reap::wait_within(&mut c1.child, WITHIN).expect("the supervisor exits");
    assert_eq!(status.code(), Some(0), "{}", c1.stderr());
    assert_eq!(host.status("c1"), "Stopped Some(7)");
    assert_eq!(host.inventory(), NOTHING);
}

#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: NET-1, #3074"]
fn net1_core1_3074_real_network_goes_with_the_last_of_two() {
    let host = Host::install();
    host.create("c1", &[]);
    host.create("c2", &[]);
    let c1 = host.start("c1");
    let realized = host.realized();
    let c2 = host.start("c2");
    assert_eq!(host.realized(), realized, "the network is not recreated");
    assert_eq!(host.inventory(), attached(&["c1", "c2"]));
    c1.assert_reachable();
    c2.assert_reachable();

    c1.finish(true);
    assert_eq!(host.inventory(), attached(&["c2"]));
    assert_eq!(host.realized(), realized);
    c2.assert_reachable();

    c2.finish(false);
    assert_eq!(host.inventory(), NOTHING);
    assert_eq!(host.status("c1"), "Stopped Some(7)");
    assert_eq!(host.status("c2"), "Stopped Some(7)");
}

#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: NET-1, #3074"]
fn net1_repair5_3074_real_next_start_reclaims_a_killed_supervisor() {
    let host = Host::install();
    host.create("c1", &[]);
    host.create("c2", &[]);
    let mut c1 = host.start("c1");
    c1.assert_reachable();
    // start の成功の報告は監視の記録より先に出る。記録の前に落とすと孤児と判定されない（SUP-8）。
    wait_until("the supervisor to be recorded", || {
        let record = std::fs::read_to_string(host.state.join("c1/state.json")).expect("record");
        record.contains("\"supervisorPid\"").then_some(())
    });
    c1.child.kill().expect("kill the supervisor");
    let killed = reap::wait_within(&mut c1.child, reap::reap_within())
        .unwrap_or_else(|e| panic!("{e}; left: {:?}", processes(&host.cgroup)));
    assert_eq!(killed.signal(), Some(9), "{killed}");
    let stop = format!("stop-orphan-and-delete {} c1", host.state.display());
    host.role("setup", &stop);
    assert_eq!(host.inventory(), attached(&["c1"]), "nobody detached c1");

    host.block_socket_sweep();
    let c2 = host.start("c2");
    c2.assert_reachable();
    assert_eq!(host.inventory(), attached(&["c2"]), "c2 reclaimed c1");
    c2.finish(false);
    // 掃除の失敗は接続を止めず、後に続く行と別の行の JSON で 1 回だけ記録に出る。
    let log = std::fs::read_to_string(host.state.join("@supervisor-logs/c2.log")).expect("log");
    let lines: Vec<&str> = log
        .lines()
        .map(|line| {
            let body = line.strip_prefix("stderr ").expect(line);
            // `event` の無い行・先頭に無い行は、1 つの JSON のオブジェクトとして読めた後にだけこの 2 つになる。
            let read = json_lines::check_body(body, json_lines::JOURNALD_LINE_MAX_DEFAULT);
            assert!(
                matches!(
                    read,
                    Ok(_) | Err(Violation::MissingEvent(0) | Violation::BadKeyOrder(0))
                ),
                "{read:?}: {line}"
            );
            body
        })
        .collect();
    let sweep = r#"{"event":"plugin_sweep_one_shot","op":"plugin.sweep_one_shot","success":false,"error_code":"FAILED_PRECONDITION","incomplete":false}"#;
    let at: Vec<usize> = (0..lines.len()).filter(|&i| lines[i] == sweep).collect();
    assert_eq!(at.len(), 1, "{log}");
    let next = r#"{"component":"supervisor","event":"start_metrics","#;
    assert!(lines[at[0] + 1].starts_with(next), "{log}");
    assert_eq!(host.inventory(), NOTHING);
}

/// SEC-1・SEC-5: 利用者の名前を引く `getent` の子へは、範囲の割り当てによらず、bounding set に残した 2 つも渡らない。
///
/// `/etc/passwd` に行の無い利用者にし、`getent` を、自分の権限を記録して失敗する台本に差し替える。start は接続の前に断られる。
#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: SEC-1, #6172"]
fn sec1_sec5_6172_real_name_lookup_gets_no_id_map_capabilities() {
    let host = Host::install();
    host.create("c1", &[NO_NETWORK]);
    let (wrap, seen) = (host.work.join("getent"), host.work.join("caps"));
    let body = format!(
        "#!/bin/sh\n/bin/grep '^Cap' /proc/self/status >'{}'\nexit 1\n",
        seen.display()
    );
    std::fs::write(&wrap, body).expect("script");
    std::fs::set_permissions(&wrap, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    let passwd = std::fs::read_to_string("/etc/passwd").expect("passwd");
    let user = host.user.to_string();
    let others: Vec<_> = passwd
        .lines()
        .filter(|l| l.split(':').nth(2) != Some(&user))
        .collect();
    let hidden = Path::new(INSTALL).join("passwd");
    std::fs::write(&hidden, others.join("\n") + "\n").expect("passwd");
    for (from, to) in [(&wrap, "/usr/bin/getent"), (&hidden, "/etc/passwd")] {
        run("mount", &["--bind", from.to_str().expect("utf8"), to]);
    }

    assert_eq!(
        host.start_fails("c1"),
        "FCSUP1 ERR FAILED_PRECONDITION 5 the user database lookup failed\n"
    );
    let seen = std::fs::read_to_string(&seen).expect("getent ran");
    let held: Vec<_> = seen
        .lines()
        .filter(|l| !l.starts_with("CapInh:"))
        .filter_map(|l| l.split_whitespace().last())
        .collect();
    let zero = "0000000000000000";
    assert_eq!(held, [zero, zero, "0000000028201522", zero], "{seen}");
    assert_eq!(host.inventory(), NOTHING);
}

/// NET-5・NET-7・REPAIR-5: 起動元が pid を知る前に落ちた DNS ヘルパーは、接続のやり直しを止めず、意図記録も scope も残さない。
/// 終了済みのプロセスだけが supervisor の子として残り、supervisor の終了で消える（設計は network-wiring.md の D14 (iv)）。
#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: NET-5, #5837"]
fn net5_repair5_5837_real_unidentified_helper_goes_with_its_supervisor() {
    let host = Host::install();
    let work = host.work.display();
    let script = |name: &str, body: String| {
        let path = host.work.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}")).expect("script");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        path
    };
    std::fs::copy("/usr/bin/systemd-run", host.work.join("systemd-run")).expect("systemd-run");
    // 1 回目だけ、本物の段 1 の出力を起動元へ渡さずに段 2 を落とす。2 回目からは本物をそのまま動かす。
    script(
        "stage1",
        format!(
            "shift 6\n\"$@\" >'{work}/lines'\npid=$(sed -n 's/^SPAWN //p' '{work}/lines')\n\
             kill -KILL \"$pid\" && echo \"$pid $(cat /proc/self/cgroup)\" >'{work}/killed'\n"
        ),
    );
    let wrap = script(
        "wrap",
        format!(
            "mkdir '{work}/once' 2>/dev/null || exec '{work}/systemd-run' \"$@\"\n\
             exec '{work}/systemd-run' \"$1\" \"$2\" \"$3\" \"$4\" \"$5\" -- '{work}/stage1' \"$@\"\n"
        ),
    );
    let wrap = wrap.to_str().expect("utf8");
    run("mount", &["--bind", wrap, "/usr/bin/systemd-run"]);

    host.create("c1", &[]);
    let mut c1 = host.start("c1");
    c1.assert_reachable();
    let killed = std::fs::read_to_string(host.work.join("killed")).expect("the first helper");
    let (pid, scope) = killed.trim_end().split_once(" 0::/").expect("cgroup v2");
    assert!(
        scope.contains("/fandhe-container-net-helpers.slice/"),
        "{scope}"
    );
    let scope = Path::new("/sys/fs/cgroup").join(scope);
    // やり直しで起動したヘルパーが同じ slice に居る。パスの組み立ての誤りを「消えた」と読まない。
    assert!(scope.parent().expect("slice").is_dir(), "{scope:?}");
    wait_until("the scope of the killed helper to go", || {
        if_present(&scope, std::fs::symlink_metadata(&scope))
            .is_none()
            .then_some(())
    });
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("not reaped yet");
    let (_, state) = stat.rsplit_once(") ").expect("stat");
    let want = format!("Z {} ", c1.child.id());
    assert!(state.starts_with(&want), "{want}: {stat}");
    assert_eq!(host.inventory(), attached(&["c1"]));

    c1.stop();
    let status = reap::wait_within(&mut c1.child, WITHIN).expect("the supervisor exits");
    assert_eq!(status.code(), Some(0), "{}", c1.stderr());
    let left = Path::new("/proc").join(pid);
    wait_until("the killed helper to be reaped", || {
        (!left.exists()).then_some(())
    });
    assert_eq!(host.inventory(), NOTHING);
}

/// SEC-1・PLUG-11: root 所有の `systemd-run` でも、利用者が入れ替えられるディレクトリにあれば、接続を断って何も残さない。
/// 置き場の所有者を root に戻すだけで、同じコンテナを start できる。
///
/// plugin-net は利用者の uid で動くので、自分の uid を渡していれば通ってしまう（`bin_linux` は起動の口を差し替えるので、この判定を通らない）。
#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: SEC-1, #5837"]
fn sec1_plug11_5837_real_systemd_run_in_a_user_owned_directory_is_refused() {
    let host = Host::install();
    let candidates = systemd_run_candidates();
    let candidates: Vec<&Path> = candidates.iter().map(AsRef::as_ref).collect();
    let resolve = |euid| resolve_systemd_run(&candidates, euid, Path::new("/"));
    let systemd_run = resolve(0).expect("a trusted systemd-run");
    let dir = systemd_run.parent().expect("directory");
    // 中身は root 所有のまま、ディレクトリだけを利用者の所有にする。自分の mount namespace の外は変わらない。
    let (upper, scratch) = (host.work.join("upper"), host.work.join("scratch"));
    for layer in [&upper, &scratch] {
        std::fs::create_dir(layer).expect("layer");
    }
    std::fs::set_permissions(&upper, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    chown(&upper, Some(host.user), Some(host.user)).expect("chown");
    let (dir, upper, scratch) = (dir.display(), upper.display(), scratch.display());
    let layers = format!("lowerdir={dir},upperdir={upper},workdir={scratch}");
    let dir = dir.to_string();
    run("mount", &["-t", "overlay", "-o", &layers, "overlay", &dir]);
    let refused = SystemdRunRejection::UntrustedOwner { ancestor: true };
    assert_eq!(resolve(0), Err(refused));
    assert_eq!(resolve(host.user).as_ref(), Ok(&systemd_run));

    host.create("c1", &[]);
    // 割り当てのある利用者では、同じ置き場の `newuidmap` が、接続を始める前に断られる。
    let (refused, left) = match host.subordinate {
        None => (
            "FAILED_PRECONDITION 5 network plugin rejected the request",
            &["mark c1"][..],
        ),
        Some(_) => (
            "PERMISSION_DENIED 6 failed to resolve the subordinate id mapping for the launcher",
            &[][..],
        ),
    };
    assert_eq!(host.start_fails("c1"), format!("FCSUP1 ERR {refused}\n"));
    // 残るのは終了済みの印だけで、次の start が片付ける。
    assert_eq!(host.inventory(), left);

    chown(&dir, Some(0), Some(0)).expect("chown");
    let c1 = host.start("c1");
    c1.assert_reachable();
    assert_eq!(host.inventory(), attached(&["c1"]));
    c1.finish(true);
    assert_eq!(host.inventory(), NOTHING);
}

/// NET-1・NET-3・SEC-1: 公開した受け口だけにホストの外から届き、使用中の受け口を頼んだ別のコンテナの start は、先の公開を
/// 変えずに断られる。終了で全部が消え、断られたコンテナは同じ受け口で start し直せる。
#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: NET-3, #5838"]
fn net1_net3_5838_real_published_ports_live_with_the_container() {
    let host = Host::install();
    let peer = Peer::join();
    host.create("c1", &["192.0.2.10:18080:8080", "192.0.2.10:53:5353/udp"]);
    host.create("c2", &["192.0.2.10:18081:8080", "192.0.2.10:18080:8080"]);
    host.create("c3", &["192.0.2.99:18082:8080"]);
    let c1 = host.start("c1");
    c1.assert_reachable();
    let rules = [
        "ip daddr 192.0.2.10 tcp dport 18080 fib daddr type local dnat to 10.89.1.2:8080",
        "ip daddr 192.0.2.10 udp dport 53 fib daddr type local dnat to 10.89.1.2:5353",
    ];
    let want = ["prerouting", "output"].map(|chain| rules.map(|r| format!("{chain}: {r}")));
    assert_eq!(port_rules(), want.concat());
    assert_eq!(peer.connect(18080), REACHED);
    assert_eq!(peer.connect(PORT), REFUSED, "the container port itself");
    let to = format!("{HOST_ADDR}:18080").parse().expect("address");
    TcpStream::connect_timeout(&to, Duration::from_secs(5)).expect("from the host itself");

    // start ごとに別の plugin-net が動くので、c1 を公開したプロセスはもう居ない。
    let before = (host.inventory(), host.realized(), port_rules());
    assert_eq!(before.0, attached(&["c1"]));
    assert_eq!(
        host.start_fails("c2"),
        "FCSUP1 ERR ALREADY_EXISTS 4 network plugin rejected the request\n"
    );
    assert_eq!((host.inventory(), host.realized(), port_rules()), before);
    assert_eq!(peer.connect(18080), REACHED);
    assert_eq!(peer.connect(18081), REFUSED, "nothing of c2 is published");
    host.assert_told_to_check_publish_first("c2", "ALREADY_EXISTS");

    // ホストに無いアドレス。残るのは終了済みの印だけで、次の c2 の start が片付ける。
    assert_eq!(
        host.start_fails("c3"),
        "FCSUP1 ERR FAILED_PRECONDITION 5 network plugin rejected the request\n"
    );
    let mut with_mark = before.0;
    with_mark.push("mark c3".to_owned());
    with_mark.sort();
    assert_eq!(host.inventory(), with_mark);
    assert_eq!((host.realized(), port_rules()), (before.1, before.2));
    host.assert_told_to_check_publish_first("c3", "FAILED_PRECONDITION");

    c1.finish(true);
    assert_eq!(host.inventory(), ["mark c3"]);
    assert_eq!(port_rules(), NOTHING);
    assert_eq!(peer.connect(18080), REFUSED);

    // ホストのアプリが待ち受けているポート。最初の接続として起動した DNS ヘルパーも残らない。
    let app = TcpListener::bind((HOST_ADDR, 18081)).expect("app");
    assert_eq!(
        host.start_fails("c2"),
        "FCSUP1 ERR ALREADY_EXISTS 4 network plugin rejected the request\n"
    );
    assert_eq!(host.inventory(), NOTHING);
    assert_eq!(port_rules(), NOTHING);
    drop(app);

    let c2 = host.start("c2");
    c2.assert_reachable();
    assert_eq!([18080, 18081].map(|p| peer.connect(p)), [REACHED; 2]);
    c2.finish(true);
    assert_eq!(host.inventory(), NOTHING);
    assert_eq!(port_rules(), NOTHING);
}

/// NET-1・NET-3・REPAIR-4: 公開の後でコンテナを起動できなかった start は、公開も接続もネットワークも残さず、直した後の
/// start が同じ受け口を使える。
#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: NET-3, #5838"]
fn net1_net3_5838_real_failed_launch_takes_the_published_ports_back() {
    let host = Host::install();
    let peer = Peer::join();
    host.create("c1", &["192.0.2.10:18080:8080"]);
    let rootfs = host.work.join("c1/rootfs");
    std::fs::rename(rootfs.join("probe"), rootfs.join("moved")).expect("hide the program");
    assert_eq!(
        host.start_fails("c1"),
        "FCSUP1 ERR NOT_FOUND 3 container launch failed in the exec stage\n"
    );
    // 公開つきの接続が済んだ後の失敗であること。
    let log = host.log("c1");
    for op in ["net_plugin_attach", "net_plugin_detach"] {
        let want = format!(r#"{{"op":"{op}","success":1,"failure":0,"#);
        assert_eq!(log.matches(&want).count(), 1, "{want}: {log}");
    }
    assert_eq!(host.inventory(), NOTHING);
    assert_eq!(port_rules(), NOTHING);
    assert_eq!(peer.connect(18080), REFUSED);

    std::fs::rename(rootfs.join("moved"), rootfs.join("probe")).expect("restore");
    let c1 = host.start("c1");
    c1.assert_reachable();
    assert_eq!(peer.connect(18080), REACHED);
    c1.finish(true);
    assert_eq!(host.inventory(), NOTHING);
    assert_eq!(port_rules(), NOTHING);
}

/// NET-1・NET-3・SEC-1・#6174: 動作中の公開先のアドレスを含むネットワークの start は、公開を変えず、何も残さずに断られる。
/// 公開しているコンテナを止めれば、同じコンテナを start できる。
#[test]
#[ignore = "requires root in fresh network and mount namespaces and the plugin-net binary: NET-1, #6174"]
fn net1_net3_6174_real_network_over_a_published_address_is_refused() {
    let host = Host::install();
    let peer = Peer::join();
    host.role(
        "setup",
        &format!("define {} over 192.0.2.0", host.state.display()),
    );
    host.create("c1", &["192.0.2.10:18080:8080"]);
    host.create_in("over", "c2", &[]);
    let c1 = host.start("c1");
    let over = || {
        let dir = std::fs::read_dir(host.state.join("@networks/over")).expect("definition");
        let mut names: Vec<_> = dir.map(|e| e.expect("entry").file_name()).collect();
        names.sort();
        names
    };
    let before = (host.inventory(), host.realized(), port_rules(), over());
    assert_eq!(before.0, attached(&["c1"]));
    assert_eq!(
        host.start_fails("c2"),
        "FCSUP1 ERR FAILED_PRECONDITION 5 network plugin refused to create the network; its subnet may contain an address that a running container publishes: stop that container and start again, or see docs/setup/network-reclaim-recovery.md\n"
    );
    let after = (host.inventory(), host.realized(), port_rules(), over());
    assert_eq!(after, before);
    assert_eq!(peer.connect(18080), REACHED);

    c1.finish(true);
    assert_eq!(host.inventory(), NOTHING);
    // ホストと相手の間のアドレスと重なるので、つながることではなく、動いて終わることを確かめる。
    host.start("c2").finish(true);
    assert_eq!(host.inventory(), NOTHING);
}

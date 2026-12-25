//! plugin-cri の本番バイナリ越しに、実コンテナへの CRI Exec を通す実機前提試験（CRI-6・SEC-1・REPAIR-5・REPAIR-12・TASK-63.2）。
//!
//! 呼び出し文脈: 本番バイナリ（`main.rs` が `with_streaming` と本番の `ExecStreamLauncher` を注入した構成）に対し、
//! UDS＋gRPC で `Exec` を呼んで URL を得て、client-go 相当の SPDY クライアント（`crates/cri/tests/support/spdy_client.rs`）で
//! 接続する。plugin は `SupervisorExecLauncher` → supervisor の `stream-exec` helper → core の exec 段の順で実コンテナ
//! （busybox の `sleep 300`）へ入る。既定の集合の `streaming.rs`（偽 launcher）・`streaming_grpc.rs`（未知 ID の `NOT_FOUND`）は
//! 実コンテナを使わないため、次を本物で具体値に固定する。
//!
//! - 基本（echo・`exit 3`・exec のプロセスの capability / seccomp が init を超えない）と段 4（要求元の異常終了。SUP-6）: `scenario` の doc
//! - 段 T（tty の往復と resize）・段 P（pod の netns の隔離）・段 F（POD の PortForward）・段 U（hostname と uts）・段 G（pid `TARGET`）・
//!   段 S（pod の pid ns の共有と保護）・段 L（ログの開き直し）・段 X（ExecSync）・段 R（標準入出力の開き直し）: 各段の関数の doc。仕様 ID は CRI-2・CORE-3・NET-3・SEC-1・SEC-5・SUP-1
//! - 段 P・F・S・U・G・L・X・R の成功行（`pod-net ok:`・`port-forward ok:`・`pod-pid ok:`・`pod-uts ok:`・`pid-target ok:`・`log-reopen ok:`・`exec-sync ok:`・`stdio-reopen ok:`）は CI が
//!   試験ソースから導出して照合する。いずれも pull は増やさない。
//!
//! 失敗後の残骸の回収: 本体を 2 回走らせる（1 回目は StartContainer の直後に注入した失敗、回収、2 回目は同じ metadata で通す）。
//! 注入では plugin-cri を SIGKILL してから panic させ、外側の回収が死活を判定して起動し直して回収する（共有部品 `reclaim_restarting`。
//! 部品は `support/cri_real_reclaim.rs`。トークンのラベルと台帳の ID だけを期限つきで Stop / Remove する）。
//!
//! ハーネス（TempDir・ChildGuard・接続待ち・pull の失敗行）は `container_grpc.rs` の段 C と同じものを最小化して複製した
//! （試験 crate 間でモジュールを共有できないため）。`container_grpc.rs` は変更しない（波及の最小化。REPAIR-1）。
//!
//! 残余（REPAIR-3）: 相対の `argv[0]` は #2439 まで拒否されるため、argv は絶対パスの固定リテラルだけを使う。実機の crictl での確認は人間担当（#3730 の子）。
//!
//! Linux 限定の理由: 本番の既定の状態ルート・supervisor・Landlock・cgroup v2 は Linux でだけ成り立つ（`container_grpc.rs` と同じ）。

#![cfg(target_os = "linux")]

#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;
// 前提欠如を `<試験名>: PRECONDITION FAILED (test environment, not a ... regression)` の 1 行目で失敗させる共有部品。
#[path = "../../core/tests/support/precondition.rs"]
mod precondition;
// client-go 相当の SPDY クライアント（cri の試験と共有。cri へ逆依存できないため `#[path]`）。
#[path = "../../cri/tests/support/spdy_client.rs"]
mod spdy_client;
// serde_json を plugin-cri の依存に足さないための最小 JSON 読み取り。
#[path = "support/mini_json.rs"]
mod mini_json;
#[path = "support/cri_real_reclaim.rs"]
mod reclaim;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use fandhe_container_cri::runtime::v1 as cri;
use fandhe_container_cri::runtime::v1::image_service_client::ImageServiceClient;
use fandhe_container_cri::runtime::v1::runtime_service_client::RuntimeServiceClient;
use fandhe_container_cri::streaming::spdy::goaway_status;
use fandhe_container_plugin::grpc::{GrpcClientConfig, call_with_deadline, connect_uds_channel};
use fandhe_container_plugin::{JsonLinesPeerAuthObserver, PluginErrorCode};
use spdy_client::{Spdy, split_url};
use tonic::transport::Channel;

const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-plugin-cri");
const IMAGE: &str = "docker.io/library/busybox:1.36";
const TEST: &str = "production_binary_exec_real";
const STARTUP_DEADLINE: Duration = Duration::from_secs(10);
const RPC_DEADLINE: Duration = Duration::from_secs(5);
const REAP_GRACE: Duration = Duration::from_secs(5);
/// pull の期限（ImageService の pull 期限 540 秒に収まる範囲）。
const PULL_DEADLINE: Duration = Duration::from_secs(300);
/// 試験全体の上限。CI の補助の期限（540 秒）より先に効かせる（REPAIR-5）。
const WATCHDOG: Duration = Duration::from_secs(480);
/// 1 回の exec の SPDY 往復の上限。helper の起動・setns・exec を経るため既定の 5 秒より長くする（helper の起動予算 25 秒より長い）。
const SPDY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const EXEC_VERSIONS: [&str; 4] = [
    "v4.channel.k8s.io",
    "v3.channel.k8s.io",
    "v2.channel.k8s.io",
    "channel.k8s.io",
];
/// OCI 既定の capability 集合（14 個）のビット列。`sec1_3762_oci_default_mask_literal_matches_core` が core の定義と突き合わせる。
const OCI_DEFAULT_MASK: u64 = 0x0000_0000_a804_25fb;

/// 0700 の一時ディレクトリ（Drop で削除）。
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        Self(exclusive_dir::create(&format!("fcce-{tag}")).expect("create temp dir"))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 子プロセスのガード。Drop で kill し、期限つきで回収する（REPAIR-5）。2 つ目は plugin の stderr を受けるファイルの
/// 置き場所（#5223 の診断。pipe と読み手のスレッドを持たないため、子孫が書き込み端を持っても待ちが生じない）。
struct ChildGuard(Child, TempDir);

impl ChildGuard {
    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.0.try_wait().ok().flatten()
    }

    /// 失敗の報告用の 1 行目（終了状態）、exec の起動失敗の行（#5223）、stderr の末尾（最大 `STDERR_TAIL_MAX` バイト）。
    /// 起動失敗の行は末尾に収まらないことがあるので、`LAUNCH_SCAN_MAX` バイトから別に抜き出す。
    fn diagnostics(&mut self) -> String {
        let status = self.exited();
        let path = self.1.0.join(STDERR_FILE);
        let launch: Vec<String> = read_tail(&path, LAUNCH_SCAN_MAX)
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .lines()
                    .filter(|l| l.contains("\"event\":\"cri_exec_launch_failed\""))
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let tail = match read_tail(&path, STDERR_TAIL_MAX) {
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => format!("<unreadable: {e}>"),
        };
        format!("plugin exit status={status:?} launch failures={launch:?} stderr tail:\n{tail}")
    }
}

const STDERR_FILE: &str = "plugin.stderr";
const STDERR_TAIL_MAX: u64 = 16 * 1024;
const LAUNCH_SCAN_MAX: u64 = 1024 * 1024;

/// ファイルの末尾 `max` バイト（短ければ全体）を返す。読む間に伸びても `max` を超えて確保しない。
fn read_tail(path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(max)))?;
    let mut out = Vec::new();
    f.take(max).read_to_end(&mut out)?;
    Ok(out)
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let start = Instant::now();
        while start.elapsed() < REAP_GRACE {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// 環境を引き継いで本番バイナリを spawn する（`XDG_RUNTIME_DIR` 等を systemd --user の private ソケットへ届けるため
/// `env_clear` しない）。
fn spawn_server_inherit_env(bin: &Path, sock: &Path) -> ChildGuard {
    let dir = TempDir::new("plugin-stderr");
    let stderr = std::fs::File::create(dir.0.join(STDERR_FILE)).expect("create stderr file");
    let child = Command::new(bin)
        .arg("--socket")
        .arg(sock)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr))
        .spawn()
        .expect("spawn plugin binary");
    ChildGuard(child, dir)
}

/// plugin と supervisor だけを 0700 の専用ディレクトリへ複製して返す（SUP-14）。隣に特権ランチャーがあると
/// rootful 経路に入るため、置かないことも assert する。stream-exec の helper は plugin と同じディレクトリの supervisor を起動する。
fn production_bin_dir(tag: &str) -> (TempDir, PathBuf) {
    let bin_dir = TempDir::new(tag);
    let plugin_src = Path::new(BIN);
    let sup_name = "fandhe-container-supervisor";
    let sup_src = plugin_src
        .parent()
        .expect("plugin binary parent")
        .join(sup_name);
    assert!(
        sup_src.is_file(),
        "supervisor binary is not built next to the plugin binary; run cargo build -p fandhe-container-supervisor --bin fandhe-container-supervisor"
    );
    let plugin_bin = bin_dir.0.join("fandhe-container-plugin-cri");
    std::fs::copy(plugin_src, &plugin_bin).expect("copy plugin binary");
    std::fs::copy(&sup_src, bin_dir.0.join(sup_name)).expect("copy supervisor binary");
    assert!(
        !bin_dir.0.join("fandhe-container-launcher").exists(),
        "a privileged launcher must not sit next to the plugin binary"
    );
    (bin_dir, plugin_bin)
}

/// socket の出現と接続の成功を期限内で待つ。子が先に終了したら診断つきで失敗する。
async fn connect_when_ready_with(
    sock: &Path,
    guard: &mut ChildGuard,
    config: GrpcClientConfig,
) -> Channel {
    let start = Instant::now();
    loop {
        if guard.exited().is_some() {
            panic!("plugin binary exited early: {}", guard.diagnostics());
        }
        if sock.exists() {
            match connect_uds_channel(sock, &config, Box::new(JsonLinesPeerAuthObserver::new()))
                .await
            {
                Ok(ch) => return ch,
                Err(e)
                    if matches!(
                        e.code(),
                        PluginErrorCode::NotFound | PluginErrorCode::Unavailable
                    ) => {}
                Err(e) => panic!("connect failed: {:?}", e.code()),
            }
        }
        assert!(start.elapsed() < STARTUP_DEADLINE, "startup deadline");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn image_spec(image: &str) -> cri::ImageSpec {
    cri::ImageSpec {
        image: image.into(),
        ..Default::default()
    }
}

/// `PullImage`。生の `tonic::Status` を返してレジストリの HTTP 状態（トレーラーメタデータ）を読めるようにする。
async fn pull_image_raw(
    c: &mut ImageServiceClient<Channel>,
    image: &str,
    deadline: Duration,
) -> Result<String, tonic::Status> {
    let call = c.pull_image(cri::PullImageRequest {
        image: Some(image_spec(image)),
        auth: None,
        sandbox_config: None,
    });
    match tokio::time::timeout(deadline, call).await {
        Ok(r) => r.map(|r| r.into_inner().image_ref),
        Err(_) => Err(tonic::Status::deadline_exceeded("pull deadline exceeded")),
    }
}

/// pull の失敗を HTTP 状態の区分つきの固定の 1 行にする（429 は rate limit と識別。生の message・参照・URL は出さない）。
fn pull_failure_line(status: &tonic::Status) -> String {
    use fandhe_container_cri::error::registry_http_status_from_metadata;
    use fandhe_container_cri::instrument::{RegistryHttpClass, code_name};
    let test = "production_binary_exec_real";
    let class = registry_http_status_from_metadata(status.metadata())
        .and_then(RegistryHttpClass::from_http_status);
    match class {
        Some(RegistryHttpClass::RateLimited) => format!(
            "{test}: registry rate limit (HTTP 429); docker hub anonymous pull rate limit is likely exhausted"
        ),
        Some(c) => format!(
            "{test}: pull failed with code {} registry_http={}",
            code_name(status.code()),
            c.as_str()
        ),
        None => format!(
            "{test}: pull failed with code {} registry_http=none",
            code_name(status.code())
        ),
    }
}

// ---- /proc/<pid>/status の解析 ----

/// `/proc/<pid>/status` の本文から `Key:\tvalue` を map にする。
fn parse_status(text: &str) -> HashMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_owned(), v.trim().to_owned()))
        .collect()
}

/// 16 進の capability 集合の欄を読む。欠けた欄・解析できない値は失敗にする。
fn hex_field(m: &HashMap<String, String>, key: &str) -> u64 {
    let raw = m
        .get(key)
        .unwrap_or_else(|| panic!("status has no {key} field: {m:?}"));
    u64::from_str_radix(raw, 16).unwrap_or_else(|e| panic!("{key} is not hex ({e}): {raw}"))
}

// ---- Exec の往復 ----

/// 1 回の exec の結果。
struct ExecOutcome {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: mini_json::Json,
    goaway: u32,
}

/// `Exec` RPC で URL を得て、SPDY で接続して stdout・stderr・error を FIN まで読む（stdin・tty なし）。
async fn exec_once(c: &mut RuntimeServiceClient<Channel>, id: &str, cmd: &[&str]) -> ExecOutcome {
    let url = call_with_deadline(
        c.exec(cri::ExecRequest {
            container_id: id.into(),
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            tty: false,
            stdin: false,
            stdout: true,
            stderr: true,
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("exec rpc")
    .into_inner()
    .url;
    assert!(url.starts_with("http://127.0.0.1:"), "url: {url}");
    let (authority, path) = split_url(&url);
    let addr: SocketAddr = authority.parse().expect("authority");
    let join = tokio::task::spawn_blocking(move || {
        let mut s = Spdy::connect(addr, &path, &EXEC_VERSIONS, "v4.channel.k8s.io");
        s.tcp
            .set_read_timeout(Some(SPDY_READ_TIMEOUT))
            .expect("read timeout");
        // client-go の順（error → stdout → stderr）で張る。
        let error = s.create_stream(&[("streamtype", "error")]);
        let stdout = s.create_stream(&[("streamtype", "stdout")]);
        let stderr = s.create_stream(&[("streamtype", "stderr")]);
        let out = s.read_until_fin(stdout);
        let err = s.read_until_fin(stderr);
        let raw = s.read_until_fin(error);
        let goaway = s.wait_goaway();
        (out, err, raw, goaway)
    });
    let (stdout, stderr, raw, goaway) = tokio::time::timeout(Duration::from_secs(90), join)
        .await
        .unwrap_or_else(|_| panic!("exec deadline: cmd={cmd:?}"))
        .unwrap_or_else(|e| panic!("exec join: cmd={cmd:?}: {e:?}"));
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = mini_json::parse(&text).unwrap_or_else(|| panic!("status is not JSON: {text}"));
    ExecOutcome {
        stdout,
        stderr,
        status,
        goaway,
    }
}

// ---- 段 T: tty の往復と resize ----

/// 段 T の成功行（CI が `--require` で照合する）。
const TTY_OK: &str =
    "production_binary_exec_real: tty ok: round trip and resize (30x100, 40x120) matched stty size";

/// 出力待ちの全体期限（REPAIR-5）。
const OUTPUT_DEADLINE: Duration = Duration::from_secs(60);

/// resize ストリームへ送る JSON（kubelet の `TerminalSize`。キーは `Width`・`Height`）。`cri_attach_real.rs` の複製。
fn resize_json(width: u16, height: u16) -> Vec<u8> {
    format!("{{\"Width\":{width},\"Height\":{height}}}").into_bytes()
}

/// `haystack` の中に `needle` が含まれるか。`cri_attach_real.rs` の複製。
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

/// ストリーム `id` の `from` バイト目以降に `needle` が現れるまで読み、現在の長さを返す。期限を超えたら失敗にする
/// （REPAIR-5。失敗文は長さとストリーム ID だけで、出力本文は出さない）。`cri_attach_real.rs` の複製。
fn read_until_contains(s: &mut Spdy, id: u32, from: usize, needle: &[u8]) -> usize {
    let start = Instant::now();
    loop {
        let buf = s.data.get(&id).map(Vec::as_slice).unwrap_or_default();
        if contains(buf.get(from..).unwrap_or_default(), needle) {
            return buf.len();
        }
        assert!(
            start.elapsed() < OUTPUT_DEADLINE,
            "expected output did not arrive on stream {id} (received {} bytes)",
            buf.len()
        );
        s.pump_one();
    }
}

/// 段 T（CRI-6・SEC-1・REPAIR-12）: tty の Exec（`kubectl exec -it` に当たる）で、シェルへの入力の往復と resize の
/// 反映（`stty size` の出力が送った寸法と一致）を本番の経路で具体値に固定する。tty では stderr を張らない。
/// 入力 `echo ab$((1+2))cd` の実行結果 `ab3cd` が stdout に往復すること、resize（100x30 → 120x40）の後の `stty size` の出力が
/// 送った寸法（`30 100`・`40 120`）と一致すること、`exit` で error ストリームが `Success`・GOAWAY が OK で終わることを照合する。
async fn tty_stage(c: &mut RuntimeServiceClient<Channel>, id: &str) {
    let url = call_with_deadline(
        c.exec(cri::ExecRequest {
            container_id: id.into(),
            cmd: vec!["/bin/sh".to_string()],
            tty: true,
            stdin: true,
            stdout: true,
            stderr: false,
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("tty exec rpc")
    .into_inner()
    .url;
    assert!(url.starts_with("http://127.0.0.1:"), "url: {url}");
    let (authority, path) = split_url(&url);
    let addr: SocketAddr = authority.parse().expect("authority");
    let join = tokio::task::spawn_blocking(move || {
        let mut s = Spdy::connect(addr, &path, &EXEC_VERSIONS, "v4.channel.k8s.io");
        s.tcp
            .set_read_timeout(Some(SPDY_READ_TIMEOUT))
            .expect("read timeout");
        let error = s.create_stream(&[("streamtype", "error")]);
        let stdin = s.create_stream(&[("streamtype", "stdin")]);
        let stdout = s.create_stream(&[("streamtype", "stdout")]);
        let resize = s.create_stream(&[("streamtype", "resize")]);
        // 往復: pty の行規律が入力をエコーするため、シェルの実行結果 `ab3cd` だけで判定する。
        s.send_data(stdin, b"echo ab$((1+2))cd\n", false);
        let mut pos = read_until_contains(&mut s, stdout, 0, b"ab3cd");
        // 初期サイズは 0 行 0 列なので、`stty size` の前に必ず resize を送る。
        for (w, h) in [(100u16, 30u16), (120, 40)] {
            s.send_data(resize, &resize_json(w, h), false);
            s.send_data(stdin, b"stty size\n", false);
            let want = format!("{h} {w}");
            pos = read_until_contains(&mut s, stdout, pos, want.as_bytes());
        }
        s.send_data(stdin, b"exit\n", false);
        let raw = s.read_until_fin(error);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status =
            mini_json::parse(&text).unwrap_or_else(|| panic!("status is not JSON: {text}"));
        assert_eq!(status_str(&status, "status"), "Success", "{status:?}");
        assert_eq!(s.wait_goaway(), goaway_status::OK);
    });
    tokio::time::timeout(Duration::from_secs(120), join)
        .await
        .expect("tty stage deadline")
        .expect("tty stage join");
}

// ---- /proc の走査（段 4。外部入力なので失敗は「不一致」へ倒す） ----

/// `/proc/<pid>/stat` の (状態, 開始時刻)。comm に `)` が入りうるため最後の `)` 以降を読む。
fn proc_state_and_start(pid: u32) -> Option<(char, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?.chars().next()?;
    // rest の先頭は 3 番目のフィールド（state）。開始時刻は 22 番目なので state の後 19 個目。
    let start = fields.nth(18)?.parse::<u64>().ok()?;
    Some((state, start))
}

/// 記録した (pid, 開始時刻) のプロセスが消えている（stat が無い・ゾンビ・死亡・開始時刻が違う＝pid の再利用）か。
fn is_gone(pid: u32, starttime: u64) -> bool {
    match proc_state_and_start(pid) {
        None => true,
        Some((state, start)) => state == 'Z' || state == 'X' || start != starttime,
    }
}

/// `/proc/<pid>/cmdline` の引数列（NUL 区切り）。
fn cmdline_args(pid: u32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    Some(
        raw.split(|b| *b == 0)
            .filter(|a| !a.is_empty())
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect(),
    )
}

/// cmdline が `argv` に完全一致し、ゾンビ・死亡でない生きたプロセスの (pid, 開始時刻)。
fn live_pids_with_argv(argv: &[&str]) -> Vec<(u32, u64)> {
    let mut found = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return found;
    };
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if cmdline_args(pid).is_some_and(|a| a == argv)
            && let Some((state, start)) = proc_state_and_start(pid)
            && state != 'Z'
            && state != 'X'
        {
            found.push((pid, start));
        }
    }
    found
}

/// `parent` の子のうち、第 1 引数が `stream-exec` のもの（helper）の (pid, 開始時刻, `--timeout-ms`)。
fn stream_exec_helpers_of(parent: u32) -> Vec<(u32, u64, u64)> {
    let mut found = Vec::new();
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{parent}/task")) else {
        return found;
    };
    for t in tasks.flatten() {
        let Ok(children) = std::fs::read_to_string(t.path().join("children")) else {
            continue;
        };
        for pid in children
            .split_whitespace()
            .filter_map(|v| v.parse::<u32>().ok())
        {
            let Some(args) = cmdline_args(pid) else {
                continue;
            };
            if args.get(1).map(String::as_str) != Some("stream-exec") {
                continue;
            }
            let timeout_ms = args
                .iter()
                .position(|a| a == "--timeout-ms")
                .and_then(|i| args.get(i + 1))
                .and_then(|v| v.parse::<u64>().ok());
            if let (Some((_, start)), Some(timeout_ms)) = (proc_state_and_start(pid), timeout_ms) {
                found.push((pid, start, timeout_ms));
            }
        }
    }
    found
}

/// 終わらない exec を開き、`marker` の出力（コマンドの起動の合図）を読んだ接続をそのまま返す（段 4）。
///
/// 接続は呼び出し側が plugin-cri を殺すまで閉じない。先に閉じると `ExecSession` の drop が通常の経路で helper を止めてしまい、
/// 要求元の消滅の検知を照合したことにならないため。
async fn exec_open_until_marker(
    c: &mut RuntimeServiceClient<Channel>,
    id: &str,
    cmd: &[&str],
    marker: &'static [u8],
) -> Spdy {
    let url = call_with_deadline(
        c.exec(cri::ExecRequest {
            container_id: id.into(),
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            tty: false,
            stdin: false,
            stdout: true,
            stderr: true,
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("exec rpc")
    .into_inner()
    .url;
    assert!(url.starts_with("http://127.0.0.1:"), "url: {url}");
    let (authority, path) = split_url(&url);
    let addr: SocketAddr = authority.parse().expect("authority");
    let join = tokio::task::spawn_blocking(move || {
        let mut s = Spdy::connect(addr, &path, &EXEC_VERSIONS, "v4.channel.k8s.io");
        s.tcp
            .set_read_timeout(Some(SPDY_READ_TIMEOUT))
            .expect("read timeout");
        let _error = s.create_stream(&[("streamtype", "error")]);
        let stdout = s.create_stream(&[("streamtype", "stdout")]);
        let _stderr = s.create_stream(&[("streamtype", "stderr")]);
        let got = s.read_at_least(stdout, marker.len());
        assert_eq!(got, marker, "the long exec must report that it started");
        s
    });
    tokio::time::timeout(Duration::from_secs(90), join)
        .await
        .expect("exec open deadline")
        .expect("join")
}

/// plugin を SIGKILL して期限つきで回収する（試験自身の子。REPAIR-5）。
fn kill_and_reap(guard: &mut ChildGuard) {
    let _ = guard.0.kill();
    let start = Instant::now();
    while start.elapsed() < REAP_GRACE {
        if matches!(guard.0.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("plugin binary was not reaped within {REAP_GRACE:?} after SIGKILL");
}

fn status_str<'a>(j: &'a mini_json::Json, key: &str) -> &'a str {
    j.get(key)
        .and_then(mini_json::Json::as_str)
        .unwrap_or_else(|| panic!("status has no string {key}: {j:?}"))
}

async fn status_of_pid(
    c: &mut RuntimeServiceClient<Channel>,
    id: &str,
    pid: &str,
) -> HashMap<String, String> {
    let path = format!("/proc/{pid}/status");
    let o = exec_once(c, id, &["/bin/cat", &path]).await;
    assert_eq!(o.stderr, b"", "cat {path} wrote to stderr");
    assert_eq!(status_str(&o.status, "status"), "Success", "{:?}", o.status);
    assert_eq!(o.goaway, goaway_status::OK);
    parse_status(&String::from_utf8(o.stdout).expect("status is utf-8"))
}

/// 起動中の plugin-cri とその接続。段 4 で plugin-cri を殺して再起動するため、本体と外側（回収・終了確認）で共有する。
struct Srv {
    guard: ChildGuard,
    ch: Channel,
}

type SharedSrv = std::sync::Arc<std::sync::Mutex<Srv>>;

/// 共有の `Srv` を取る（保持したまま await しない。poison は試験の失敗なので素通しで取り出す）。
fn lock_srv(srv: &SharedSrv) -> std::sync::MutexGuard<'_, Srv> {
    srv.lock().unwrap_or_else(|e| e.into_inner())
}

/// 外側の回収が呼ぶ起動し直し。旧 plugin-cri を kill・回収して `.cri/@instance.lock` を解放してから、
/// `sock` で起動し直して接続し、共有の `srv` を差し替えて新しい client を返す。`srv` の lock は await をまたがない。
async fn restart_plugin(srv: &SharedSrv, bin: &Path, sock: &Path) -> RuntimeServiceClient<Channel> {
    kill_and_reap(&mut lock_srv(srv).guard);
    let mut guard = spawn_server_inherit_env(bin, sock);
    let config = GrpcClientConfig::new()
        .with_request_timeout(Duration::from_secs(600))
        .expect("request timeout");
    let ch = connect_when_ready_with(sock, &mut guard, config).await;
    *lock_srv(srv) = Srv {
        guard,
        ch: ch.clone(),
    };
    RuntimeServiceClient::new(ch)
}

// ---- 段 P: POD ネットワークの pod 内 2 コンテナが保持役の netns で 127.0.0.1 を往復する ----

/// 段 P の待ち受けポート。新しい netns の中なので他と衝突しない。
const POD_NET_PORT: u16 = 18181;
/// 段 P で往復させるバイト列（固定リテラル）。
const POD_NET_PAYLOAD: &str = "fandhe-pod-net-4405\n";
/// 段 P の成功行 2 行（`check-success-lines.sh` が試験ソースから導出して照合する。プレースホルダは使わない）。
const POD_NET_OK_ROUND_TRIP: &str = "production_binary_exec_real: pod-net ok: same-pod containers echoed the payload over 127.0.0.1 in the holder netns";
const POD_NET_OK_ISOLATED: &str = "production_binary_exec_real: pod-net ok: a container in another pod could not reach 127.0.0.1:18181";

/// 待ち受け側の command。エコーを返す待ち受けをループで保つ（否定対照の時点でも生きているため）。
fn pod_net_server_script() -> String {
    format!("while :; do /bin/nc -l -p {POD_NET_PORT} -e /bin/cat; done")
}

/// 接続側の command。固定のペイロードを送って応答を stdout へ出す。
fn pod_net_client_script() -> String {
    format!(
        "printf '{}' | /bin/nc -w 2 127.0.0.1 {POD_NET_PORT}",
        POD_NET_PAYLOAD.replace('\n', "\\n")
    )
}

/// network・ipc を `POD` にした sandbox を作り、台帳へ載せる。`hostname` は保持役が pod の uts に付ける。
async fn run_pod_net_sandbox(
    c: &mut RuntimeServiceClient<Channel>,
    name: &str,
    uid_prefix: &str,
    hostname: &str,
    token: &str,
    ledger: &reclaim::Ledger,
) -> String {
    let mut run = cri::RunPodSandboxRequest {
        config: Some(cri::PodSandboxConfig {
            metadata: Some(cri::PodSandboxMetadata {
                name: name.into(),
                uid: reclaim::sandbox_uid(uid_prefix, token),
                namespace: "default".into(),
                attempt: 0,
            }),
            hostname: hostname.into(),
            labels: reclaim::config_labels(TEST, token),
            ..Default::default()
        }),
        ..Default::default()
    };
    run.config
        .as_mut()
        .expect("config")
        .linux
        .get_or_insert_with(Default::default)
        .security_context
        .get_or_insert_with(Default::default)
        .namespace_options = Some(cri::NamespaceOption {
        network: cri::NamespaceMode::Pod as i32,
        ipc: cri::NamespaceMode::Pod as i32,
        ..Default::default()
    });
    let sb = call_with_deadline(c.run_pod_sandbox(run), RPC_DEADLINE)
        .await
        .expect("run pod-net sandbox")
        .into_inner()
        .pod_sandbox_id;
    reclaim::record_sandbox(ledger, &sb);
    sb
}

/// コンテナを作って起動し、Running を確かめる。台帳へ載せる。
async fn create_started(
    c: &mut RuntimeServiceClient<Channel>,
    sb: &str,
    name: &str,
    command: &[&str],
    token: &str,
    ledger: &reclaim::Ledger,
) -> String {
    create_started_with_mounts(c, sb, name, command, Vec::new(), token, ledger).await
}

/// [`create_started`] に namespace_options を足したもの（段 G の pid `CONTAINER` / `TARGET`）。
async fn create_started_ns(
    c: &mut RuntimeServiceClient<Channel>,
    sb: &str,
    name: &str,
    command: &[&str],
    ns: cri::NamespaceOption,
    token: &str,
    ledger: &reclaim::Ledger,
) -> String {
    let sc = cri::LinuxContainerSecurityContext {
        namespace_options: Some(ns),
        ..Default::default()
    };
    create_started_full(
        c,
        sb,
        name,
        command,
        Vec::new(),
        Some(sc),
        "",
        token,
        ledger,
    )
    .await
}

/// [`create_started`] に CRI の `mounts` を足したもの（段 M の `/dev/shm` の bind）。
async fn create_started_with_mounts(
    c: &mut RuntimeServiceClient<Channel>,
    sb: &str,
    name: &str,
    command: &[&str],
    mounts: Vec<cri::Mount>,
    token: &str,
    ledger: &reclaim::Ledger,
) -> String {
    create_started_full(c, sb, name, command, mounts, None, "", token, ledger).await
}

// 引数は CRI の作成要求の欄（mounts・security_context）と回収の台帳をそのまま並べたもので、段ごとの薄い包み
// （`create_started_*`）から 1 か所で組み立てるため構造体にまとめない（試験専用の補助）。
#[allow(clippy::too_many_arguments)]
async fn create_started_full(
    c: &mut RuntimeServiceClient<Channel>,
    sb: &str,
    name: &str,
    command: &[&str],
    mounts: Vec<cri::Mount>,
    sc: Option<cri::LinuxContainerSecurityContext>,
    log_path: &str,
    token: &str,
    ledger: &reclaim::Ledger,
) -> String {
    let long = Duration::from_secs(120);
    let id = call_with_deadline(
        c.create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sb.into(),
            config: Some(cri::ContainerConfig {
                metadata: Some(cri::ContainerMetadata {
                    name: name.into(),
                    attempt: 0,
                }),
                image: Some(image_spec(IMAGE)),
                command: command.iter().map(|s| s.to_string()).collect(),
                labels: reclaim::config_labels(TEST, token),
                mounts,
                log_path: log_path.into(),
                linux: sc.map(|sc| cri::LinuxContainerConfig {
                    security_context: Some(sc),
                    ..Default::default()
                }),
                ..Default::default()
            }),
            sandbox_config: None,
        }),
        long,
    )
    .await
    .unwrap_or_else(|e| panic!("create container {name}: {e:?}"))
    .into_inner()
    .container_id;
    reclaim::record_container(ledger, &id);
    call_with_deadline(
        c.start_container(cri::StartContainerRequest {
            container_id: id.clone(),
        }),
        long,
    )
    .await
    .unwrap_or_else(|e| panic!("start container {name}: {e:?}"));
    let st = call_with_deadline(
        c.container_status(cri::ContainerStatusRequest {
            container_id: id.clone(),
            verbose: false,
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("pod-net status")
    .into_inner()
    .status
    .expect("status body");
    assert_eq!(st.state, cri::ContainerState::ContainerRunning as i32);
    id
}

/// コンテナの netns の識別子（`net:[<inode>]`）。
async fn exec_netns(c: &mut RuntimeServiceClient<Channel>, id: &str) -> String {
    let o = exec_once(c, id, &["/bin/readlink", "/proc/self/ns/net"]).await;
    assert_eq!(status_str(&o.status, "status"), "Success", "{:?}", o.status);
    let s = String::from_utf8(o.stdout).expect("netns link is utf-8");
    let s = s.trim().to_string();
    assert!(s.starts_with("net:["), "unexpected netns link: {s}");
    s
}

/// 接続側を 1 回実行する。
async fn pod_net_client_once(c: &mut RuntimeServiceClient<Channel>, id: &str) -> ExecOutcome {
    exec_once(c, id, &["/bin/sh", "-c", &pod_net_client_script()]).await
}

/// 待ち受けの起動は非同期なので、応答がペイロードと一致するまで期限つきで繰り返す（REPAIR-5・REPAIR-12）。
async fn round_trip_until_match(c: &mut RuntimeServiceClient<Channel>, id: &str) {
    let start = Instant::now();
    loop {
        let o = pod_net_client_once(c, id).await;
        if o.stdout == POD_NET_PAYLOAD.as_bytes() {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "no echo within 20s: stdout={:?} stderr={:?} status={:?}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr),
            o.status
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// 保持役の本体か（argv に `pod-holder` を含み、`NSpid` が 1 段＝ホストの pid ns にだけ居る）。pid を共有する pod では
/// 保持役が fork した pod-init も同じ argv を持つが、pod の pid ns の PID 1 なので `NSpid` が 2 段になり除かれる。
fn is_pod_holder(pid: u32) -> bool {
    cmdline_args(pid).is_some_and(|a| a.iter().any(|x| x == "pod-holder"))
        && std::fs::read_to_string(format!("/proc/{pid}/status")).is_ok_and(|st| {
            st.lines()
                .find_map(|l| l.strip_prefix("NSpid:"))
                .is_some_and(|v| v.split_whitespace().count() == 1)
        })
}

/// argv に `pod-holder` を含む保持役のうち、netns が `want`（`net:[<inode>]`）のものの pid。
fn holder_pids_with_netns(want: &str) -> Vec<u32> {
    holder_pids_with_ns("net", want)
}

/// argv に `pod-holder` を含む保持役のうち、`/proc/<pid>/ns/<kind>` が `want` のものの pid。
fn holder_pids_with_ns(kind: &str, want: &str) -> Vec<u32> {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if is_pod_holder(pid)
            && std::fs::read_link(format!("/proc/{pid}/ns/{kind}"))
                .is_ok_and(|l| l.to_string_lossy() == want)
        {
            pids.push(pid);
        }
    }
    pids
}

/// [`holder_pids_with_netns`] の件数。
fn holders_with_netns(want: &str) -> usize {
    holder_pids_with_netns(want).len()
}

// ---- 段 M: pod の /dev/shm の共有 ----

/// 段 M で pod の `/dev/shm` に書くファイルと内容（固定リテラル）。
const POD_SHM_FILE_A: &str = "/dev/shm/fandhe-pod-shm-4823-a";
const POD_SHM_FILE_B: &str = "/dev/shm/fandhe-pod-shm-4823-b";
const POD_SHM_PAYLOAD_A: &str = "fandhe-pod-shm-4823-a";
const POD_SHM_PAYLOAD_B: &str = "fandhe-pod-shm-4823-b";
/// 段 M の成功行 3 行（`check-success-lines.sh` が試験ソースから導出して照合する。プレースホルダは使わない）。
const POD_SHM_OK_SHARED: &str = "production_binary_exec_real: pod-shm ok: a file written to /dev/shm by one container was read by its sibling";
const POD_SHM_OK_TMPFS: &str = "production_binary_exec_real: pod-shm ok: the pod /dev/shm is the holder tmpfs, not the node's or another pod's";
const POD_SHM_OK_MOUNT: &str = "production_binary_exec_real: pod-shm ok: a container with a /dev/shm mount did not get the pod /dev/shm";
/// termination-log の成功行と、書き込むメッセージ。
const TERMINATION_LOG_OK: &str = "production_binary_exec_real: termination-log ok: exec wrote the message through the /dev/termination-log mount";
const TERMINATION_LOG_MESSAGE: &str = "fandhe-termination-log-4823";

/// 書き込みの command（固定の内容をリダイレクトで書く）。
fn pod_shm_write_script(path: &str, payload: &str) -> String {
    format!("printf %s '{payload}' > {path}")
}

/// `/dev/shm` の `<st_dev>:<st_ino>`（busybox の `stat -c %d:%i`）。
async fn shm_identity(c: &mut RuntimeServiceClient<Channel>, id: &str) -> String {
    exec_sh(c, id, "stat -c %d:%i /dev/shm").await
}

/// `path` があれば `present`、無ければ `absent`。
async fn shm_presence(c: &mut RuntimeServiceClient<Channel>, id: &str, path: &str) -> String {
    exec_sh(
        c,
        id,
        &format!("if [ -e {path} ]; then echo present; else echo absent; fi"),
    )
    .await
}

/// 段 M（CRI-2・CORE-3・SEC-1・SEC-5）。段 P の pod P（`srv`・`cli_p`）と pod Q（`cli_q`）を使い回し、
/// P にだけ `/dev/shm` の bind を持つ 3 個目のコンテナを足す。pod の後始末の前に呼ぶ。
async fn pod_shm_stage(
    c: &mut RuntimeServiceClient<Channel>,
    sb_p: &str,
    ids: (&str, &str, &str),
    ns_p: &str,
    token: &str,
    ledger: &reclaim::Ledger,
) -> (String, TempDir) {
    use std::os::unix::fs::MetadataExt as _;
    let (srv, cli_p, cli_q) = ids;

    // 1. 兄弟どうしで書いた内容が読める（双方向）。
    exec_sh(
        c,
        srv,
        &pod_shm_write_script(POD_SHM_FILE_A, POD_SHM_PAYLOAD_A),
    )
    .await;
    assert_eq!(
        exec_sh(c, cli_p, &format!("cat {POD_SHM_FILE_A}")).await,
        POD_SHM_PAYLOAD_A
    );
    exec_sh(
        c,
        cli_p,
        &pod_shm_write_script(POD_SHM_FILE_B, POD_SHM_PAYLOAD_B),
    )
    .await;
    assert_eq!(
        exec_sh(c, srv, &format!("cat {POD_SHM_FILE_B}")).await,
        POD_SHM_PAYLOAD_B
    );
    {
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "{POD_SHM_OK_SHARED}");
    }

    // 2. 素性: P の 2 個は同じで保持役の `/dev/shm` と一致し、Q・ノードとは違う。Q からは 1 のファイルが見えない
    //    （否定は P での読み取りを前後に置いて括る）。
    let (id_srv, id_cli) = (shm_identity(c, srv).await, shm_identity(c, cli_p).await);
    assert_eq!(
        id_srv, id_cli,
        "same-pod containers must share the /dev/shm tmpfs"
    );
    let holders = holder_pids_with_netns(ns_p);
    assert_eq!(
        holders.len(),
        1,
        "exactly one pod-holder for {ns_p}: {holders:?}"
    );
    let md = std::fs::metadata(format!("/proc/{}/root/dev/shm", holders[0]))
        .expect("stat the holder /dev/shm");
    assert_eq!(
        id_srv,
        format!("{}:{}", md.dev(), md.ino()),
        "the container /dev/shm must be the holder tmpfs"
    );
    let node = std::fs::metadata("/dev/shm").expect("stat the node /dev/shm");
    assert_ne!(
        id_srv,
        format!("{}:{}", node.dev(), node.ino()),
        "the pod /dev/shm must not be the node's"
    );
    assert_ne!(
        id_srv,
        shm_identity(c, cli_q).await,
        "another pod must not share the /dev/shm"
    );
    assert_eq!(shm_presence(c, cli_p, POD_SHM_FILE_A).await, "present");
    assert_eq!(shm_presence(c, cli_q, POD_SHM_FILE_A).await, "absent");
    assert_eq!(shm_presence(c, cli_p, POD_SHM_FILE_A).await, "present");
    // 属性: tmpfs・nosuid,nodev,noexec・size=65536k・mode 1777。
    let info = exec_sh(c, cli_p, "cat /proc/self/mountinfo").await;
    let line = info
        .lines()
        .rfind(|l| l.split_whitespace().nth(4) == Some("/dev/shm"))
        .expect("the container has a /dev/shm mount");
    let (head, tail) = line.split_once(" - ").expect("mountinfo separator");
    let opts: Vec<&str> = head
        .split_whitespace()
        .nth(5)
        .unwrap_or("")
        .split(',')
        .collect();
    for want in ["rw", "nosuid", "nodev", "noexec"] {
        assert!(opts.contains(&want), "missing {want}: {line}");
    }
    let mut fs = tail.split_whitespace();
    assert_eq!(fs.next(), Some("tmpfs"), "{line}");
    assert!(
        fs.nth(1)
            .unwrap_or("")
            .split(',')
            .any(|o| o == "size=65536k"),
        "{line}"
    );
    assert_eq!(exec_sh(c, cli_p, "stat -c %a /dev/shm").await, "1777");
    {
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "{POD_SHM_OK_TMPFS}");
    }

    // 3. CRI mounts に `/dev/shm` がある 3 個目は pod の `/dev/shm` を持たず、書いたファイルがホストの元に現れる。
    let src = TempDir::new("shm-src");
    let mount = cri::Mount {
        container_path: "/dev/shm".into(),
        host_path: src.0.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let third = create_started_with_mounts(
        c,
        sb_p,
        "shm-mount",
        &["/bin/sleep", "300"],
        vec![mount],
        token,
        ledger,
    )
    .await;
    assert_eq!(shm_presence(c, &third, POD_SHM_FILE_A).await, "absent");
    assert_ne!(
        shm_identity(c, &third).await,
        id_srv,
        "a /dev/shm mount must not get the pod tmpfs"
    );
    exec_sh(
        c,
        &third,
        &pod_shm_write_script("/dev/shm/from-mount", POD_SHM_PAYLOAD_A),
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(src.0.join("from-mount")).expect("read the host side file"),
        POD_SHM_PAYLOAD_A
    );
    assert_eq!(
        shm_presence(c, cli_p, "/dev/shm/from-mount").await,
        "absent"
    );
    {
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "{POD_SHM_OK_MOUNT}");
    }
    // bind 元は 3 個目の remove 後に消すため呼び出し側へ返す（先に消すとコンテナが元を失う）。
    (third, src)
}

/// コンテナを止めて消し、台帳から外す。
async fn stop_and_remove_container(
    c: &mut RuntimeServiceClient<Channel>,
    id: &str,
    ledger: &reclaim::Ledger,
) {
    let long = Duration::from_secs(120);
    call_with_deadline(
        c.stop_container(cri::StopContainerRequest {
            container_id: id.into(),
            timeout: 1,
        }),
        long,
    )
    .await
    .expect("stop container");
    call_with_deadline(
        c.remove_container(cri::RemoveContainerRequest {
            container_id: id.into(),
        }),
        long,
    )
    .await
    .expect("remove container");
    reclaim::forget_container(ledger, id);
}

/// 段 P の後始末。成功したら台帳から外す（失敗したら panic し、外側の回収がラベルと台帳で片付ける）。
async fn remove_pod(
    c: &mut RuntimeServiceClient<Channel>,
    ledger: &reclaim::Ledger,
    sb: &str,
    cids: &[&str],
) {
    let long = Duration::from_secs(120);
    for cid in cids {
        stop_and_remove_container(c, cid, ledger).await;
    }
    call_with_deadline(
        c.stop_pod_sandbox(cri::StopPodSandboxRequest {
            pod_sandbox_id: sb.into(),
        }),
        long,
    )
    .await
    .expect("stop pod-net sandbox");
    call_with_deadline(
        c.remove_pod_sandbox(cri::RemovePodSandboxRequest {
            pod_sandbox_id: sb.into(),
        }),
        long,
    )
    .await
    .expect("remove pod-net sandbox");
    reclaim::forget_sandbox(ledger, sb);
}

// ---- 段 F: POD ネットワークの port-forward（netns-dial helper 経由）----

/// 段 F の pod B の待ち受けポート（pod A は段 P の 18181）。
const POD_FORWARD_PORT_B: u16 = 18182;
/// 段 F で往復させるバイト列（固定リテラル）。
const POD_FORWARD_PAYLOAD: &str = "fandhe-pod-forward-4487\n";
/// host の listener が返す印。pod の URL 経由でこれが返ったら host の loopback へ縮退している。
const POD_FORWARD_HOST_MARK: &str = "fandhe-host-4487\n";
/// PortForward の SPDY 版。
const PF_VERSION: &str = "portforward.k8s.io";
/// 往復の再試行の上限（nc のループの受理の合間を吸収する。REPAIR-5）。
const PF_RETRY_DEADLINE: Duration = Duration::from_secs(20);

/// 段 F の成功行 5 行（`check-success-lines.sh` が試験ソースから導出して照合する。プレースホルダは使わない）。
const PF_OK_POD_A: &str = "production_binary_exec_real: port-forward ok: pod A listener echoed the payload through the netns-dial helper";
const PF_OK_POD_B: &str = "production_binary_exec_real: port-forward ok: pod B listener echoed the payload only through the pod B url";
const PF_OK_A_TO_B: &str = "production_binary_exec_real: port-forward ok: the pod A url could not reach the pod B listener on 127.0.0.1:18182";
const PF_OK_B_TO_A: &str = "production_binary_exec_real: port-forward ok: the pod B url could not reach the pod A listener on 127.0.0.1:18181";
const PF_OK_HOST: &str = "production_binary_exec_real: port-forward ok: pod urls could not reach the host 127.0.0.1 listener";

/// 否定時に cri が error ストリームへ書く文言（dial 失敗の種類は区別されない）。固定リテラルで持つ。
const PF_ERR_PORT_A: &str = "error forwarding port 18181: connection failed";
const PF_ERR_PORT_B: &str = "error forwarding port 18182: connection failed";

/// pod B の待ち受けの command（固定リテラル。実行時の値を入れない）。
fn pod_forward_server_script_b() -> &'static str {
    "while :; do /bin/nc -l -p 18182 -e /bin/cat; done"
}

/// 1 回の port-forward の結果。
struct PfOutcome {
    data: Vec<u8>,
    error: Vec<u8>,
    rsts: usize,
    goaway: Option<u32>,
}

/// `PortForward` RPC で `sb` の URL を得る。URL・トークンの値は出力しない。
async fn pf_url(c: &mut RuntimeServiceClient<Channel>, sb: &str, port: u16) -> String {
    let url = call_with_deadline(
        c.port_forward(cri::PortForwardRequest {
            pod_sandbox_id: sb.into(),
            port: vec![i32::from(port)],
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("port-forward rpc must return a url")
    .into_inner()
    .url;
    assert!(url.starts_with("http://127.0.0.1:"), "url must be loopback");
    assert!(
        url.contains("/portforward/"),
        "url must be a portforward path"
    );
    url
}

/// URL を取り直して SPDY で `port` へ接続し、`payload` を送って data・error を FIN まで読む（ブロッキングは spawn_blocking）。
async fn pf_round_trip(
    c: &mut RuntimeServiceClient<Channel>,
    sb: &str,
    port: u16,
    payload: &[u8],
) -> PfOutcome {
    let url = pf_url(c, sb, port).await;
    let (authority, path) = split_url(&url);
    let addr: SocketAddr = authority.parse().expect("authority");
    let payload = payload.to_vec();
    let join = tokio::task::spawn_blocking(move || {
        let mut s = Spdy::connect(addr, &path, &[PF_VERSION], PF_VERSION);
        s.tcp
            .set_read_timeout(Some(SPDY_READ_TIMEOUT))
            .expect("read timeout");
        let (error, data) = spdy_client::open_pf_pair(&mut s, &port.to_string(), "0");
        s.send_data(data, &payload, false);
        s.send_data(data, b"", true);
        let data_bytes = s.read_until_fin(data);
        let error_bytes = s.read_until_fin(error);
        PfOutcome {
            data: data_bytes,
            error: error_bytes,
            rsts: s.rsts.len(),
            goaway: s.goaway,
        }
    });
    tokio::time::timeout(Duration::from_secs(90), join)
        .await
        .expect("port-forward deadline")
        .expect("join")
}

/// 正: 応答が `payload` と一致するまで期限つきで繰り返す。一致時は error が空・RST・異常 GOAWAY が無いことも確かめる。
async fn pf_round_trip_until_match(
    c: &mut RuntimeServiceClient<Channel>,
    sb: &str,
    port: u16,
    payload: &str,
) {
    let start = Instant::now();
    loop {
        let o = pf_round_trip(c, sb, port, payload.as_bytes()).await;
        if o.data == payload.as_bytes() {
            assert!(o.error.is_empty(), "error stream must be empty");
            assert_eq!(o.rsts, 0, "no RST_STREAM expected");
            assert!(
                matches!(o.goaway, None | Some(0)),
                "no abnormal GOAWAY expected"
            );
            return;
        }
        assert!(
            start.elapsed() < PF_RETRY_DEADLINE,
            "no echo through port-forward within 20s: data={:?} error={:?}",
            String::from_utf8_lossy(&o.data),
            String::from_utf8_lossy(&o.error)
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// 否定: error ストリームが `expected_error` に完全一致し、data が空で終わる。
async fn pf_expect_refused(
    c: &mut RuntimeServiceClient<Channel>,
    sb: &str,
    port: u16,
    expected_error: &str,
) {
    let o = pf_round_trip(c, sb, port, POD_FORWARD_PAYLOAD.as_bytes()).await;
    assert!(
        o.data.is_empty(),
        "the url must not reach port {port}: data={:?}",
        String::from_utf8_lossy(&o.data)
    );
    assert_eq!(
        String::from_utf8_lossy(&o.error),
        expected_error,
        "dial must fail with the fixed error text"
    );
}

/// host loopback の listener（試験プロセス＝NODE の netns）。受理数を数え、固定の印を返して閉じる。
/// Drop で停止フラグを立てて join する（REPAIR-5）。
struct HostListener {
    port: u16,
    accepted: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl HostListener {
    fn start() -> Self {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind host listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let port = listener.local_addr().expect("addr").port();
        let accepted = std::sync::Arc::new(AtomicUsize::new(0));
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let (a, s) = (accepted.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            use std::io::Write as _;
            while !s.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut conn, _)) => {
                        a.fetch_add(1, Ordering::SeqCst);
                        let _ = conn.set_write_timeout(Some(Duration::from_secs(2)));
                        let _ = conn.write_all(POD_FORWARD_HOST_MARK.as_bytes());
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
        });
        Self {
            port,
            accepted,
            stop,
            thread: Some(thread),
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// 試験プロセスから直接つなぎ、印を受け取る（listener が生きていることのブラケット）。
    fn connect_directly(&self) {
        use std::io::Read as _;
        let addr: SocketAddr = ([127, 0, 0, 1], self.port).into();
        let mut conn = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .expect("connect host listener directly");
        conn.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        let mut buf = Vec::new();
        let _ = conn.read_to_end(&mut buf);
        assert_eq!(buf, POD_FORWARD_HOST_MARK.as_bytes(), "host mark");
    }
}

impl Drop for HostListener {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// `parent` の子のうち第 1 引数が `netns-dial` のもの（helper）の (pid, 開始時刻)。
fn netns_dial_helpers_of(parent: u32) -> Vec<(u32, u64)> {
    let mut found = Vec::new();
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{parent}/task")) else {
        return found;
    };
    for t in tasks.flatten() {
        let Ok(children) = std::fs::read_to_string(t.path().join("children")) else {
            continue;
        };
        for pid in children
            .split_whitespace()
            .filter_map(|v| v.parse::<u32>().ok())
        {
            if cmdline_args(pid).is_some_and(|a| a.get(1).map(String::as_str) == Some("netns-dial"))
                && let Some((state, start)) = proc_state_and_start(pid)
                && state != 'Z'
                && state != 'X'
            {
                found.push((pid, start));
            }
        }
    }
    found
}

/// netns-dial helper が 2 秒以内に残らなくなることを確かめる（REPAIR-5）。
fn assert_no_netns_dial_helpers(plugin_pid: u32) {
    let start = Instant::now();
    loop {
        let left = netns_dial_helpers_of(plugin_pid);
        if left.is_empty() {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "netns-dial helpers remain after the session: {} left",
            left.len()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// 段 F（CRI-6・NET-3・SEC-1・REPAIR-5・REPAIR-12）。本番の `PodNetnsDialer`（dial ごとの
/// `netns-dial` helper）で、pod A・B の URL が自分の pod の `127.0.0.1` だけへつながり（取り違えが無い）、
/// host の `127.0.0.1` へ縮退しないことを 2x2 と host の否定で照合する。否定は dial 失敗の種類が区別できないため、
/// 前後の正の往復と host への直接接続を括弧として置く。pod A（18181。段 P の待ち受け）の URL は B へ・B（18182）の URL は A へ届かず、
/// どちらの URL も host の `127.0.0.1` の listener へ縮退しない（受理数の不変）。各セッションの後に helper が残らないことも確かめる。
/// 成功行 5 行（`port-forward ok:`）は CI が試験ソースから導出して照合する。pull は増やさない。
async fn pod_forward_stage(
    c: &mut RuntimeServiceClient<Channel>,
    sb_p: &str,
    sb_q: &str,
    plugin_pid: u32,
) {
    let started = Instant::now();
    let host = HostListener::start();
    assert!(
        host.port != POD_NET_PORT && host.port != POD_FORWARD_PORT_B,
        "host listener port collides with a pod port"
    );

    // 正（前）: 各 pod の URL は自分の pod の待ち受けへ往復する。
    pf_round_trip_until_match(c, sb_p, POD_NET_PORT, POD_FORWARD_PAYLOAD).await;
    assert_no_netns_dial_helpers(plugin_pid);
    pf_round_trip_until_match(c, sb_q, POD_FORWARD_PORT_B, POD_FORWARD_PAYLOAD).await;
    assert_no_netns_dial_helpers(plugin_pid);

    // host の listener の生存（括弧の前）。以降の URL 経由の受理数はこの値から増えないことで比べる。
    host.connect_directly();
    let before = host.accepted();
    assert_eq!(before, 1, "only the direct connection must be accepted");

    // 否定: 取り違え（A→B・B→A）と host への縮退（A・B の両方）。
    pf_expect_refused(c, sb_p, POD_FORWARD_PORT_B, PF_ERR_PORT_B).await;
    assert_no_netns_dial_helpers(plugin_pid);
    pf_expect_refused(c, sb_q, POD_NET_PORT, PF_ERR_PORT_A).await;
    assert_no_netns_dial_helpers(plugin_pid);
    let host_err = format!("error forwarding port {}: connection failed", host.port);
    pf_expect_refused(c, sb_p, host.port, &host_err).await;
    assert_no_netns_dial_helpers(plugin_pid);
    pf_expect_refused(c, sb_q, host.port, &host_err).await;
    assert_no_netns_dial_helpers(plugin_pid);
    assert_eq!(
        host.accepted(),
        before,
        "a pod url must not reach the host loopback listener"
    );

    // 括弧（後）: 否定の時点で pod の待ち受けも host の待ち受けも生きていた。
    pf_round_trip_until_match(c, sb_p, POD_NET_PORT, POD_FORWARD_PAYLOAD).await;
    pf_round_trip_until_match(c, sb_q, POD_FORWARD_PORT_B, POD_FORWARD_PAYLOAD).await;
    host.connect_directly();
    assert_eq!(host.accepted(), before + 1);
    assert_no_netns_dial_helpers(plugin_pid);

    {
        use std::io::Write as _;
        let mut e = std::io::stderr();
        let _ = writeln!(e, "{PF_OK_POD_A}");
        let _ = writeln!(e, "{PF_OK_POD_B}");
        let _ = writeln!(e, "{PF_OK_A_TO_B}");
        let _ = writeln!(e, "{PF_OK_B_TO_A}");
        let _ = writeln!(e, "{PF_OK_HOST}");
        let _ = writeln!(
            e,
            "production_binary_exec_real: info pod_forward_elapsed_ms={}",
            started.elapsed().as_millis()
        );
    }
}

/// 段 P（CRI-2・CORE-3・NET-3・REPAIR-12）。pod network provider の無い本番構成で、`POD` の network を持つ
/// 同じ pod の 2 コンテナが保持役の netns 内で `127.0.0.1` を往復し、別の pod からは届かないことを照合する。
/// netns の inode が pod ごとに異なり、保持役（`pod-holder`）の netns と一致することも具体値で照合する。
/// 成功行 2 行（`pod-net ok:`）は CI が試験ソースから導出して照合する。pull は増やさない（既存の busybox を使う）。
async fn pod_network_stage(
    c: &mut RuntimeServiceClient<Channel>,
    node_id: &str,
    token: &str,
    ledger: &reclaim::Ledger,
    plugin_pid: u32,
) {
    // image の前提確認: nc の applet があること。
    let o = exec_once(c, node_id, &["/bin/busybox", "--list"]).await;
    let applets = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(
        applets.lines().any(|l| l.trim() == "nc"),
        "production_binary_exec_real: busybox image lacks the nc applet"
    );

    let sb_p = run_pod_net_sandbox(
        c,
        "pod-exec-real-net-a",
        "uid-exec-neta",
        POD_UTS_HOST_P,
        token,
        ledger,
    )
    .await;
    let sb_q = run_pod_net_sandbox(
        c,
        "pod-exec-real-net-b",
        "uid-exec-netb",
        POD_UTS_HOST_Q,
        token,
        ledger,
    )
    .await;
    let server_script = pod_net_server_script();
    let srv = create_started(
        c,
        &sb_p,
        "srv",
        &["/bin/sh", "-c", &server_script],
        token,
        ledger,
    )
    .await;
    let cli_p = create_started(c, &sb_p, "cli", &["/bin/sleep", "300"], token, ledger).await;
    let cli_q = create_started(c, &sb_q, "cli", &["/bin/sleep", "300"], token, ledger).await;
    // 段 F 用: pod B の待ち受け（18182）。段 P の否定（18181）の照合には影響しない。
    let srv_q = create_started(
        c,
        &sb_q,
        "srv",
        &["/bin/sh", "-c", pod_forward_server_script_b()],
        token,
        ledger,
    )
    .await;

    // netns の素性: 同じ pod は同じ、別の pod は別、NODE（試験プロセス）とも別。保持役の netns と一致する。
    let (ns_srv, ns_p, ns_q) = (
        exec_netns(c, &srv).await,
        exec_netns(c, &cli_p).await,
        exec_netns(c, &cli_q).await,
    );
    assert_eq!(ns_srv, ns_p, "same-pod containers must share a netns");
    assert_ne!(ns_p, ns_q, "different pods must not share a netns");
    let node_ns = std::fs::read_link("/proc/self/ns/net")
        .expect("read own netns")
        .to_string_lossy()
        .into_owned();
    assert_ne!(ns_p, node_ns, "pod netns must differ from the NODE netns");
    assert_ne!(ns_q, node_ns, "pod netns must differ from the NODE netns");
    assert_eq!(
        holders_with_netns(&ns_p),
        1,
        "exactly one pod-holder must own the netns {ns_p}"
    );

    // 正: 同じ pod の接続側から待ち受けへ往復する。
    round_trip_until_match(c, &cli_p).await;
    // 否定対照: 別の pod からは届かない（拒否か期限切れ）。
    let o = pod_net_client_once(c, &cli_q).await;
    assert!(
        o.stdout.is_empty(),
        "another pod must not reach the listener: stdout={:?}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert_eq!(
        status_str(&o.status, "status"),
        "Failure",
        "stderr={:?} {:?}",
        String::from_utf8_lossy(&o.stderr),
        o.status
    );
    // ブラケット: 否定の時点で待ち受けが生きていた。
    round_trip_until_match(c, &cli_p).await;

    {
        use std::io::Write as _;
        let mut e = std::io::stderr();
        let _ = writeln!(e, "{POD_NET_OK_ROUND_TRIP}");
        let _ = writeln!(e, "{POD_NET_OK_ISOLATED}");
    }
    // 段 U: pod の uts の共有。
    pod_uts_stage(c, (&srv, &cli_p, &cli_q), &ns_p).await;
    // 段 F: pod の後始末と段 4 の plugin-cri の SIGKILL の前に置く。
    pod_forward_stage(c, &sb_p, &sb_q, plugin_pid).await;
    // 段 M: pod の `/dev/shm` の共有。pod の後始末の前に置く。
    let (third, shm_src) =
        pod_shm_stage(c, &sb_p, (&srv, &cli_p, &cli_q), &ns_p, token, ledger).await;
    remove_pod(c, ledger, &sb_p, &[&srv, &cli_p, &third]).await;
    // コンテナ（範囲写像の uid）が作ったファイルをホスト uid が消せない場合、`TempDir` の Drop は失敗を無視して残骸を残す
    // （他段の一時ディレクトリと同じ扱い。0700 の `temp_dir()` 配下で実行ごとに名前が違い、次の実行を塞がない）。
    drop(shm_src);
    remove_pod(c, ledger, &sb_q, &[&cli_q, &srv_q]).await;
}

// ---- 段 U: pod の uts namespace の共有 ----

/// 段 U の sandbox の hostname（固定リテラル。段 P の pod P・Q と、段 S の network `NODE` の pod）。
const POD_UTS_HOST_P: &str = "fandhe-pod-uts-4612-p";
const POD_UTS_HOST_Q: &str = "fandhe-pod-uts-4612-q";
const POD_UTS_HOST_NODE_NET: &str = "fandhe-pod-uts-4612-node";
/// 段 U の成功行 3 行（`check-success-lines.sh` が試験ソースから導出して照合する）。
const POD_UTS_OK_SHARED: &str = "production_binary_exec_real: pod-uts ok: same-pod containers share the holder uts namespace and hostname";
const POD_UTS_OK_ISOLATED: &str = "production_binary_exec_real: pod-uts ok: another pod and the node have a different uts namespace and hostname";
const POD_UTS_OK_NODE_NET: &str = "production_binary_exec_real: pod-uts ok: a NODE-network pod shares the holder uts, not the node's";

/// コンテナの uts の識別子（`uts:[<inode>]`）と hostname。
async fn exec_uts(c: &mut RuntimeServiceClient<Channel>, id: &str) -> (String, String) {
    let out = exec_sh(c, id, "readlink /proc/self/ns/uts; hostname").await;
    let mut lines = out.lines();
    let (Some(ns), Some(host), None) = (lines.next(), lines.next(), lines.next()) else {
        panic!("unexpected uts output from {id}: {out:?}");
    };
    assert!(ns.starts_with("uts:["), "unexpected uts link: {ns}");
    (ns.to_owned(), host.to_owned())
}

/// 試験プロセス（node）の uts の識別子と hostname。
fn node_uts() -> (String, String) {
    let ns = std::fs::read_link("/proc/self/ns/uts")
        .expect("read own uts ns")
        .to_string_lossy()
        .into_owned();
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").expect("node hostname");
    (ns, host.trim().to_owned())
}

/// 段 U（CRI-2・CORE-3・SEC-5）。段 P の pod P（`srv`・`cli`）と pod Q（`cli`）で、P の 2 コンテナの uts の
/// inode が一致して P の保持役の uts と同じで、hostname が P の sandbox の値であること、Q・node の uts と hostname が
/// P と違うことを具体値で照合する。network `NODE` の段 S の pod でもホストではなく保持役の uts を共有する（containerd との差）。
/// 成功行 3 行（`pod-uts ok:`）は CI が試験ソースから導出して照合する。pull は増やさない。
async fn pod_uts_stage(
    c: &mut RuntimeServiceClient<Channel>,
    (srv, cli_p, cli_q): (&str, &str, &str),
    ns_p: &str,
) {
    let (uts_srv, host_srv) = exec_uts(c, srv).await;
    let (uts_p, host_p) = exec_uts(c, cli_p).await;
    assert_eq!(uts_srv, uts_p, "same-pod containers must share the uts ns");
    assert_eq!(host_srv, POD_UTS_HOST_P);
    assert_eq!(host_p, POD_UTS_HOST_P);
    // 保持役（段 P の netns の持ち主）の uts と一致する。
    let holders = holder_pids_with_netns(ns_p);
    let [holder] = holders.as_slice() else {
        panic!("exactly one pod-holder must own the netns {ns_p}: {holders:?}");
    };
    assert_eq!(
        holder_pids_with_ns("uts", &uts_p),
        vec![*holder],
        "the pod uts ns must be the holder's"
    );
    let _ = writeln_stderr(POD_UTS_OK_SHARED);

    let (uts_q, host_q) = exec_uts(c, cli_q).await;
    let (uts_node, host_node) = node_uts();
    assert_ne!(uts_p, uts_q, "different pods must not share a uts ns");
    assert_ne!(
        uts_p, uts_node,
        "the pod uts ns must differ from the node's"
    );
    assert_ne!(
        uts_q, uts_node,
        "the pod uts ns must differ from the node's"
    );
    assert_eq!(host_q, POD_UTS_HOST_Q);
    assert_ne!(host_node, POD_UTS_HOST_P);
    // Q も Q の保持役の uts を持つ（Q 側の join が落ちたコンテナごとの uts を通さない）。
    let holders_q = holder_pids_with_ns("uts", &uts_q);
    assert!(
        matches!(holders_q.as_slice(), [h] if h != holder),
        "the other pod uts ns must be its own holder's: {holders_q:?} (pod P holder {holder})"
    );
    let _ = writeln_stderr(POD_UTS_OK_ISOLATED);
}

// ---- 段 S: pod の pid namespace の共有 ----

/// 段 S の成功行 5 行（`check-success-lines.sh` が試験ソースから導出して照合する。プレースホルダは使わない）。
const POD_PID_OK_SHARED: &str = "production_binary_exec_real: pod-pid ok: two containers in the pod share the pid namespace and see each other";
const POD_PID_OK_PROC: &str = "production_binary_exec_real: pod-pid ok: root, environ and fd of the sibling and the pod init are not readable";
const POD_PID_OK_SIGNAL: &str = "production_binary_exec_real: pod-pid ok: a same-uid USR1 from the sibling ended the container init with 42";
const POD_PID_OK_ORPHAN: &str =
    "production_binary_exec_real: pod-pid ok: the orphan left by an exited init was stopped";
const POD_PID_OK_NOTREADY: &str =
    "production_binary_exec_real: pod-pid ok: killing the pod init made the sandbox NOTREADY";

/// 兄弟の init の command。`USR1` で終了コード 42 になる（同じ uid の signal が届いたことの観測）。
const POD_PID_TRAP: &str = "trap 'exit 42' USR1; while :; do /bin/sleep 1; done";
/// init が終わった後に残る孤児を作る command（孤児は `/bin/sleep 613`。init は 3 秒後に終わる）。
const POD_PID_ORPHAN: &str = "(/bin/sleep 613 &); /bin/sleep 3";

/// pid・ipc を `POD`、network を `NODE` にした sandbox を作り、台帳へ載せる。
async fn run_pod_pid_sandbox(
    c: &mut RuntimeServiceClient<Channel>,
    token: &str,
    ledger: &reclaim::Ledger,
) -> String {
    let mut config = cri::PodSandboxConfig {
        metadata: Some(cri::PodSandboxMetadata {
            name: "pod-exec-real-pid".into(),
            uid: reclaim::sandbox_uid("uid-exec-pid", token),
            namespace: "default".into(),
            attempt: 0,
        }),
        // network `NODE` の pod も保持役の uts を共有する（段 U の 3 行目）。
        hostname: POD_UTS_HOST_NODE_NET.into(),
        labels: reclaim::config_labels(TEST, token),
        ..Default::default()
    };
    config
        .linux
        .get_or_insert_with(Default::default)
        .security_context
        .get_or_insert_with(Default::default)
        .namespace_options = Some(cri::NamespaceOption {
        network: cri::NamespaceMode::Node as i32,
        pid: cri::NamespaceMode::Pod as i32,
        ipc: cri::NamespaceMode::Pod as i32,
        ..Default::default()
    });
    let sb = call_with_deadline(
        c.run_pod_sandbox(cri::RunPodSandboxRequest {
            config: Some(config),
            ..Default::default()
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("run pod-pid sandbox")
    .into_inner()
    .pod_sandbox_id;
    reclaim::record_sandbox(ledger, &sb);
    sb
}

/// exec したシェルの stdout（成功を要求する）。
async fn exec_sh(c: &mut RuntimeServiceClient<Channel>, id: &str, script: &str) -> String {
    let o = exec_once(c, id, &["/bin/sh", "-c", script]).await;
    assert_eq!(
        status_str(&o.status, "status"),
        "Success",
        "{script}: stderr={:?} {:?}",
        String::from_utf8_lossy(&o.stderr),
        o.status
    );
    String::from_utf8(o.stdout)
        .expect("utf-8")
        .trim()
        .to_owned()
}

/// コンテナの視点で、cmdline が正規表現 `pattern` に当たるプロセスの pid（1 件だけを要求する）。`pattern` は自分自身
/// （このスクリプトの cmdline）に当たらない形（`sleep 61[2]` のように文字クラスを含める）で渡す。
async fn pid_in_pod(c: &mut RuntimeServiceClient<Channel>, viewer: &str, pattern: &str) -> String {
    let script = format!(
        "for d in /proc/[0-9]*; do tr '\\0' ' ' < $d/cmdline 2>/dev/null | grep -q -- '{pattern}' && echo ${{d#/proc/}}; done; true"
    );
    let out = exec_sh(c, viewer, &script).await;
    let pids: Vec<&str> = out.lines().filter(|l| !l.is_empty()).collect();
    let [pid] = pids.as_slice() else {
        panic!("exactly one process matching {pattern:?} must be visible: {pids:?}");
    };
    (*pid).to_owned()
}

/// コンテナの現在の状態（`ContainerState` の値）。
async fn container_state(c: &mut RuntimeServiceClient<Channel>, id: &str) -> i32 {
    call_with_deadline(
        c.container_status(cri::ContainerStatusRequest {
            container_id: id.into(),
            verbose: false,
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("container status")
    .into_inner()
    .status
    .expect("status body")
    .state
}

/// コンテナの状態と終了コードを期限つきで待つ（Exited になるまで）。
async fn wait_exited(c: &mut RuntimeServiceClient<Channel>, id: &str) -> i32 {
    let start = Instant::now();
    loop {
        let st = call_with_deadline(
            c.container_status(cri::ContainerStatusRequest {
                container_id: id.into(),
                verbose: false,
            }),
            RPC_DEADLINE,
        )
        .await
        .expect("container status")
        .into_inner()
        .status
        .expect("status body");
        if st.state == cri::ContainerState::ContainerExited as i32 {
            return st.exit_code;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{id} did not exit within 30s: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// argv の先頭が `pod-holder` を含む保持役のうち、`pid_for_children` が `want` のものの子（pod-init）の pid。
fn pod_init_of_pid_ns(want: &str) -> u32 {
    let Ok(dir) = std::fs::read_dir("/proc") else {
        panic!("cannot list /proc");
    };
    let holders: Vec<u32> = dir
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| {
            is_pod_holder(*pid)
                && std::fs::read_link(format!("/proc/{pid}/ns/pid_for_children"))
                    .is_ok_and(|l| l.to_string_lossy() == want)
        })
        .collect();
    let [holder] = holders.as_slice() else {
        panic!("exactly one pod-holder must own the pid ns {want}: {holders:?}");
    };
    let children = std::fs::read_to_string(format!("/proc/{holder}/task/{holder}/children"))
        .expect("holder children");
    let kids: Vec<u32> = children
        .split_whitespace()
        .filter_map(|t| t.parse().ok())
        .collect();
    let [init] = kids.as_slice() else {
        panic!("the pod-holder must have exactly one child (pod init): {kids:?}");
    };
    *init
}

/// 段 S の sandbox に、uid 1000 で `/bin/sleep 621`・`/bin/sleep 622` を動かす兄弟コンテナを作る（SEC-5・SUP-7）。
/// uid 1000 が写像されていることは、先に走る段 R が確かめている。
async fn uid_1000_siblings(
    c: &mut RuntimeServiceClient<Channel>,
    sb: &str,
    token: &str,
    ledger: &reclaim::Ledger,
) -> [String; 2] {
    let mut ids = [String::new(), String::new()];
    for (id, (name, secs)) in ids.iter_mut().zip([("pid-u1", "621"), ("pid-u2", "622")]) {
        let sc = cri::LinuxContainerSecurityContext {
            run_as_user: Some(cri::Int64Value { value: 1000 }),
            namespace_options: Some(cri::NamespaceOption {
                network: cri::NamespaceMode::Node as i32,
                pid: cri::NamespaceMode::Pod as i32,
                ipc: cri::NamespaceMode::Pod as i32,
                ..Default::default()
            }),
            ..Default::default()
        };
        let command = ["/bin/sleep", secs];
        *id = create_started_full(
            c,
            sb,
            name,
            &command,
            Vec::new(),
            Some(sc),
            "",
            token,
            ledger,
        )
        .await;
    }
    ids
}

/// 段 S（CRI-2・SEC-1・SEC-5・SUP-1・REPAIR-12）。pid・ipc を `POD` にした sandbox（保持役が pod の pid ns と pod-init を持つ）で、
/// 次の 5 点を照合する。成功行 5 行（`pod-pid ok:`）は CI が試験ソースから導出して照合する。pull は増やさない。
/// - pod 内 2 コンテナが同じ pid ns に入り互いの pid が見える。
/// - 兄弟コンテナと pod-init（pod の PID 1）の `/proc/<pid>/root`・`environ`・`fd` を開けない（Landlock の ptrace の境界・non-dumpable）。
///   uid 1000 どうしの兄弟も、相手の標準入出力（`/proc/<pid>/fd/0`〜`2`）を開けない（SUP-7）。
/// - 同じ uid の signal が兄弟の init へ届く（`USR1` の trap で終了コード 42）。
/// - init が終わると孤児（`/bin/sleep 613`）が止まり、兄弟 B は pid と開始時刻を変えずに running のまま残る（kill-all はコンテナの cgroup に限る）。
/// - pod-init を SIGKILL すると sandbox が `SANDBOX_NOTREADY` になる。
async fn pod_pid_stage(
    c: &mut RuntimeServiceClient<Channel>,
    token: &str,
    ledger: &reclaim::Ledger,
) {
    let sb = run_pod_pid_sandbox(c, token, ledger).await;
    let a = create_started(
        c,
        &sb,
        "pid-a",
        &["/bin/sh", "-c", POD_PID_TRAP],
        token,
        ledger,
    )
    .await;
    let b = create_started(c, &sb, "pid-b", &["/bin/sleep", "612"], token, ledger).await;

    // 1. 同じ pid ns で、互いの init が見える。pod の PID 1 は pod-init（コンテナの init ではない）。
    let ns_a = exec_sh(c, &a, "readlink /proc/self/ns/pid").await;
    let ns_b = exec_sh(c, &b, "readlink /proc/self/ns/pid").await;
    assert_eq!(ns_a, ns_b, "pod containers must share the pid namespace");
    assert!(ns_a.starts_with("pid:["), "{ns_a}");
    let self_ns = std::fs::read_link("/proc/self/ns/pid")
        .expect("own pid ns")
        .to_string_lossy()
        .into_owned();
    assert_ne!(ns_a, self_ns, "the pod pid ns must differ from the node's");
    let a_from_b = pid_in_pod(c, &b, "whil[e] :; do").await;
    let b_from_a = pid_in_pod(c, &a, "sleep 61[2]").await;
    assert_ne!(a_from_b, "1", "the container init is not the pod PID 1");
    assert_ne!(b_from_a, "1", "the container init is not the pod PID 1");
    let _ = writeln_stderr(POD_PID_OK_SHARED);

    // 段 U の 3 行目: network `NODE` の pod でも、2 コンテナはホストではなく保持役の uts を共有する
    // （containerd はホストの uts に入る。rootless では初期 userns が所有するホストの uts へ入れないため）。
    let (uts_a, host_a) = exec_uts(c, &a).await;
    let (uts_b, host_b) = exec_uts(c, &b).await;
    let (uts_node, _) = node_uts();
    assert_eq!(
        uts_a, uts_b,
        "NODE-network pod containers must share the uts ns"
    );
    assert_ne!(
        uts_a, uts_node,
        "a NODE-network pod must not use the node uts ns"
    );
    assert_eq!(host_a, POD_UTS_HOST_NODE_NET);
    assert_eq!(host_b, POD_UTS_HOST_NODE_NET);
    let holders = holder_pids_with_ns("uts", &uts_a);
    let [holder] = holders.as_slice() else {
        panic!("exactly one pod-holder must own the uts ns {uts_a}: {holders:?}");
    };
    assert_eq!(
        std::fs::read_link(format!("/proc/{holder}/ns/pid_for_children"))
            .expect("holder pid_for_children")
            .to_string_lossy(),
        ns_a,
        "the uts holder must be the pod pid ns holder"
    );
    let _ = writeln_stderr(POD_UTS_OK_NODE_NET);

    // 2. 兄弟の init と pod-init の root・environ・fd は開けない（開けたら OPEN を出す）。
    for target in [a_from_b.as_str(), "1"] {
        // root はディレクトリの一覧、environ は中身の読み取り、fd は fd 0 のリンクの解決で確かめる。`fd/` の一覧自体は
        // 所有者の DAC（0500）だけで読め、ptrace の境界が掛かるのは各 fd のリンクの解決（`proc_fd_access_allowed`）のため。
        let script = format!(
            "ls /proc/{target}/root/ >/dev/null 2>&1 && echo OPEN root; cat /proc/{target}/environ >/dev/null 2>&1 && echo OPEN environ; readlink /proc/{target}/fd/0 >/dev/null 2>&1 && echo OPEN fd; echo done"
        );
        assert_eq!(
            exec_sh(c, &b, &script).await,
            "done",
            "/proc/{target} must not be readable from the sibling"
        );
    }
    // uid 1000 どうしでも開けない。fd の一覧と Uid が読めることで、拒否が所有者の違いによるものでないと分かる。
    let [u1, u2] = uid_1000_siblings(c, &sb, token, ledger).await;
    let u1_pid = pid_in_pod(c, &u2, "sleep 62[1]").await;
    let u2_pid = pid_in_pod(c, &u1, "sleep 62[2]").await;
    for (viewer, target) in [(&u1, &u2_pid), (&u2, &u1_pid)] {
        let script = format!(
            "echo own > /proc/self/fd/1; awk '/^Uid:/ {{ print $2 }}' /proc/{target}/status; for f in /proc/{target}/fd/[0-2]; do echo ${{f##*/}}; readlink $f >/dev/null 2>&1 && echo OPEN link; (: < $f) 2>/dev/null && echo OPEN read; (: > $f) 2>/dev/null && echo OPEN write; done; echo done"
        );
        assert_eq!(
            exec_sh(c, viewer, &script).await,
            "own\n1000\n0\n1\n2\ndone",
            "the stdio of a uid 1000 sibling must not be opened"
        );
    }
    let _ = writeln_stderr(POD_PID_OK_PROC);

    // 3. 同じ uid の signal は届く: B から A の init へ USR1 を送ると、A の init が trap で 42 で終わる。
    exec_sh(c, &b, &format!("kill -USR1 {a_from_b}")).await;
    assert_eq!(
        wait_exited(c, &a).await,
        42,
        "USR1 must reach the sibling init"
    );
    let _ = writeln_stderr(POD_PID_OK_SIGNAL);

    // 4. init が終わると孤児が止まる（kill-all）。孤児の存在を先に確かめる（陽性対照）。止める範囲は孤児を作った
    // コンテナの cgroup に限られ、兄弟 B は巻き込まない。B のホスト視点の pid と開始時刻を先に控える。
    let sibling_argv = ["/bin/sleep", "612"];
    let sibling = live_pids_with_argv(&sibling_argv);
    assert_eq!(
        sibling.len(),
        1,
        "the sibling B must be running: {sibling:?}"
    );
    let orphan_argv = ["/bin/sleep", "613"];
    let o = create_started(
        c,
        &sb,
        "pid-orphan",
        &["/bin/sh", "-c", POD_PID_ORPHAN],
        token,
        ledger,
    )
    .await;
    let seen = Instant::now();
    while live_pids_with_argv(&orphan_argv).is_empty() {
        assert!(
            seen.elapsed() < Duration::from_secs(10),
            "the orphan never appeared"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(wait_exited(c, &o).await, 0);
    let gone = Instant::now();
    while !live_pids_with_argv(&orphan_argv).is_empty() {
        assert!(
            gone.elapsed() < Duration::from_secs(10),
            "the orphan must be stopped after the init exited: {:?}",
            live_pids_with_argv(&orphan_argv)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        live_pids_with_argv(&sibling_argv),
        sibling,
        "the kill-all must not stop the sibling B"
    );
    assert_eq!(
        container_state(c, &b).await,
        cri::ContainerState::ContainerRunning as i32,
        "the sibling B must stay running after the kill-all"
    );
    assert_eq!(
        pid_in_pod(c, &b, "sleep 61[2]").await,
        b_from_a,
        "the sibling B must keep its pid in the pod pid namespace"
    );
    let _ = writeln_stderr(POD_PID_OK_ORPHAN);

    // 5. pod-init を SIGKILL すると sandbox が NOTREADY になる。
    let init = pod_init_of_pid_ns(&ns_a);
    let killed = std::process::Command::new("kill")
        .args(["-9", &init.to_string()])
        .status()
        .expect("kill the pod init");
    assert!(killed.success());
    let start = Instant::now();
    loop {
        let st = call_with_deadline(
            c.pod_sandbox_status(cri::PodSandboxStatusRequest {
                pod_sandbox_id: sb.clone(),
                verbose: false,
            }),
            RPC_DEADLINE,
        )
        .await
        .expect("pod sandbox status")
        .into_inner()
        .status
        .expect("status body");
        if st.state == cri::PodSandboxState::SandboxNotready as i32 {
            break;
        }
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "the sandbox must become NOTREADY after the pod init died: {st:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let _ = writeln_stderr(POD_PID_OK_NOTREADY);
    remove_pod(c, ledger, &sb, &[&a, &b, &o, &u1, &u2]).await;
}

/// 段 G の成功行 2 行（`check-success-lines.sh` が試験ソースから導出して照合する）。
const PID_TARGET_OK_VIEW: &str =
    "production_binary_exec_real: pid-target ok: the debug container saw the target init as PID 1";
const PID_TARGET_OK_STOP: &str =
    "production_binary_exec_real: pid-target ok: stopping the target stopped the debug container";

/// 段 G（CRI-2・CORE-3・SEC-1・SEC-5・REPAIR-12）。kubelet の ephemeral container と同じ形（debug コンテナの pid を
/// `TARGET`・`target_id` に対象の ID）で、本番の plugin-cri → supervisor `--pid-target` → 対象の pid namespace への参加を通す。
/// sandbox は pid `CONTAINER`・ipc `POD`（保持役の user ns に入る）。pull は増やさない（既存のイメージを使い回す）。
///
/// 1. 対象の init（`/bin/sleep 614`）は自身の pid ns の PID 1。debug の exec が `/proc/1/cmdline` で同じ cmdline を読む。
/// 2. 対象を SIGKILL で止めると pid ns ごと止まり（カーネルが ns 内を SIGKILL する。k8s と同じ）、debug は期限内に Exited になり、
///    ホストの `/bin/sleep 615` も残らない（対象の再起動には追従しない）。
async fn pid_target_stage(
    c: &mut RuntimeServiceClient<Channel>,
    token: &str,
    ledger: &reclaim::Ledger,
) {
    // network は core が受けられる NODE（段 S と同じ）。ipc `POD` が TARGET の前提（core の PidOwnerMismatch）。
    let node_net = |pid: i32, target_id: &str| cri::NamespaceOption {
        network: cri::NamespaceMode::Node as i32,
        pid,
        ipc: cri::NamespaceMode::Pod as i32,
        target_id: target_id.into(),
        ..Default::default()
    };
    let mut config = cri::PodSandboxConfig {
        metadata: Some(cri::PodSandboxMetadata {
            name: "pod-exec-real-pid-target".into(),
            uid: reclaim::sandbox_uid("uid-exec-pid-target", token),
            namespace: "default".into(),
            attempt: 0,
        }),
        labels: reclaim::config_labels(TEST, token),
        ..Default::default()
    };
    config
        .linux
        .get_or_insert_with(Default::default)
        .security_context
        .get_or_insert_with(Default::default)
        .namespace_options = Some(node_net(cri::NamespaceMode::Container as i32, ""));
    let sb = call_with_deadline(
        c.run_pod_sandbox(cri::RunPodSandboxRequest {
            config: Some(config),
            ..Default::default()
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("run pid-target sandbox")
    .into_inner()
    .pod_sandbox_id;
    reclaim::record_sandbox(ledger, &sb);

    let target = create_started_ns(
        c,
        &sb,
        "pid-target",
        &["/bin/sleep", "614"],
        node_net(cri::NamespaceMode::Container as i32, ""),
        token,
        ledger,
    )
    .await;
    let dbg = create_started_ns(
        c,
        &sb,
        "pid-debug",
        &["/bin/sleep", "615"],
        node_net(cri::NamespaceMode::Target as i32, &target),
        token,
        ledger,
    )
    .await;

    // 1. debug から見て PID 1 が対象の init。debug 自身の init は PID 1 ではない。
    let ns_t = exec_sh(c, &target, "readlink /proc/self/ns/pid").await;
    let ns_d = exec_sh(c, &dbg, "readlink /proc/self/ns/pid").await;
    assert_eq!(ns_t, ns_d, "debug must be in the target's pid namespace");
    assert_eq!(
        exec_sh(c, &dbg, "tr '\\0' ' ' < /proc/1/cmdline").await,
        "/bin/sleep 614"
    );
    assert_ne!(
        pid_in_pod(c, &dbg, "sleep 61[5]").await,
        "1",
        "the debug init is not PID 1"
    );
    let _ = writeln_stderr(PID_TARGET_OK_VIEW);

    // 2. 対象を止める（SIGKILL）と、debug が期限内に Exited になり、ホストに `/bin/sleep 615` が残らない。
    let debug_argv = ["/bin/sleep", "615"];
    // 陽性対照: 止める前は debug の init がちょうど 1 件見える（消失確認が空振りでないことの裏づけ）。
    assert_eq!(
        live_pids_with_argv(&debug_argv).len(),
        1,
        "exactly one debug init must be visible before the stop"
    );
    call_with_deadline(
        c.stop_container(cri::StopContainerRequest {
            container_id: target.clone(),
            timeout: 0,
        }),
        Duration::from_secs(120),
    )
    .await
    .expect("stop the pid target");
    // pid ns の init の死でカーネルが SIGKILL した debug の init は Signaled(9)。supervisor が 128 + 9 に写す。
    assert_eq!(wait_exited(c, &dbg).await, 137, "debug exit code");
    let gone = Instant::now();
    while !live_pids_with_argv(&debug_argv).is_empty() {
        assert!(
            gone.elapsed() < Duration::from_secs(10),
            "the debug init must be gone after the target stopped: {:?}",
            live_pids_with_argv(&debug_argv)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = writeln_stderr(PID_TARGET_OK_STOP);
    remove_pod(c, ledger, &sb, &[&dbg, &target]).await;
}

/// 段 L（#4652）の成功行 3 行（`check-success-lines.sh` が試験ソースから導出して照合する）。
const LOG_REOPEN_OK_SWITCH: &str = "production_binary_exec_real: log-reopen ok: after ReopenContainerLog the renamed file stopped growing and the original path got a new file";
const LOG_REOPEN_OK_CONTINUES: &str = "production_binary_exec_real: log-reopen ok: the new file holds CRI lines whose numbers continue right after the renamed file";
const LOG_REOPEN_OK_STOPPED: &str = "production_binary_exec_real: log-reopen ok: ReopenContainerLog on a stopped container is FAILED_PRECONDITION and creates no file";

/// 段 L の出力コマンド。番号つきの固定行を 0.2 秒おきに出し続ける。
const LOG_REOPEN_SCRIPT: &str = "i=0; while :; do echo line-$i; i=$((i+1)); sleep 0.2; done";

/// CRI ログ（`<RFC3339Nano> stdout F line-N`）を解析して番号の列を返す。完結した行（`\n` で終わる）だけを見て、
/// 形式に合わない行があれば panic する（具体値の照合。末尾の書きかけは無視する）。
fn parse_cri_log_numbers(text: &str) -> Vec<u64> {
    let complete = text.rfind('\n').map_or("", |i| &text[..=i]);
    complete
        .lines()
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            let [ts, stream, tag, body] = f.as_slice() else {
                panic!("not a CRI log line: {l:?}");
            };
            assert!(ts.contains('T') && ts.len() >= 20, "bad timestamp: {l:?}");
            assert_eq!((*stream, *tag), ("stdout", "F"), "bad stream/tag: {l:?}");
            body.strip_prefix("line-")
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or_else(|| panic!("bad body: {l:?}"))
        })
        .collect()
}

/// `path` に完結した CRI 行が `want` 行以上現れるまで期限つきで待ち、その番号列を返す。
async fn wait_cri_numbers(path: &Path, want: usize) -> Vec<u64> {
    let start = Instant::now();
    loop {
        let nums = std::fs::read_to_string(path)
            .map(|t| parse_cri_log_numbers(&t))
            .unwrap_or_default();
        if nums.len() >= want {
            return nums;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "{} did not reach {want} CRI lines within 30s: {nums:?}",
            path.display()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `ReopenContainerLog` を期限つきで呼ぶ（段 L）。
async fn reopen_log(
    c: &mut RuntimeServiceClient<Channel>,
    id: &str,
) -> Result<tonic::Response<cri::ReopenContainerLogResponse>, fandhe_container_plugin::PluginError>
{
    call_with_deadline(
        c.reopen_container_log(cri::ReopenContainerLogRequest {
            container_id: id.into(),
        }),
        RPC_DEADLINE,
    )
    .await
}

/// 段 L（#4652・CRI-2・SUP-7・REPAIR-5・REPAIR-12）。kubelet の手順（ログを `<log>.1` へ rename → `ReopenContainerLog`）を本番の
/// plugin-cri → supervisor（kind 10）で通す。pull は増やさない。
///
/// 1. 稼働中: rename 後に reopen が成功し、旧ファイルは増えなくなり、元のパスに新しいファイルが現れて、番号が旧ファイルの最後より大きく連続する。
/// 2. 停止後: rename して空にした状態で reopen は `FAILED_PRECONDITION` で、元のパスにファイルが作られない。
async fn log_reopen_stage(
    c: &mut RuntimeServiceClient<Channel>,
    token: &str,
    ledger: &reclaim::Ledger,
) {
    let dir = TempDir::new("logreopen");
    let log = dir.0.join("0.log");
    let old = dir.0.join("0.log.1");
    let long = Duration::from_secs(120);
    let sb = call_with_deadline(
        c.run_pod_sandbox(cri::RunPodSandboxRequest {
            config: Some(cri::PodSandboxConfig {
                metadata: Some(cri::PodSandboxMetadata {
                    name: "pod-exec-real-log-reopen".into(),
                    uid: reclaim::sandbox_uid("uid-exec-log-reopen", token),
                    namespace: "default".into(),
                    attempt: 0,
                }),
                log_directory: dir.0.to_string_lossy().into_owned(),
                labels: reclaim::config_labels(TEST, token),
                ..Default::default()
            }),
            ..Default::default()
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("run log-reopen sandbox")
    .into_inner()
    .pod_sandbox_id;
    reclaim::record_sandbox(ledger, &sb);
    let id = call_with_deadline(
        c.create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sb.clone(),
            config: Some(cri::ContainerConfig {
                metadata: Some(cri::ContainerMetadata {
                    name: "log-reopen".into(),
                    attempt: 0,
                }),
                image: Some(image_spec(IMAGE)),
                command: vec!["/bin/sh".into(), "-c".into(), LOG_REOPEN_SCRIPT.into()],
                log_path: "0.log".into(),
                labels: reclaim::config_labels(TEST, token),
                ..Default::default()
            }),
            sandbox_config: None,
        }),
        long,
    )
    .await
    .expect("create log-reopen container")
    .into_inner()
    .container_id;
    reclaim::record_container(ledger, &id);
    call_with_deadline(
        c.start_container(cri::StartContainerRequest {
            container_id: id.clone(),
        }),
        long,
    )
    .await
    .expect("start log-reopen container");

    // 1. kubelet と同じ順序: rename → reopen。
    let before = wait_cri_numbers(&log, 3).await;
    std::fs::rename(&log, &old).expect("rename the CRI log");
    reopen_log(c, &id).await.expect("reopen the CRI log");
    // 戻った後は旧ファイルへ書かれない（rename から reopen までの増分は旧ファイルに入りうる）。
    let old_text = std::fs::read_to_string(&old).expect("read the renamed log");
    let old_nums = parse_cri_log_numbers(&old_text);
    assert!(
        old_nums.starts_with(&before),
        "the renamed file must keep what was written before the rename: {before:?} vs {old_nums:?}"
    );
    let new_nums = wait_cri_numbers(&log, 2).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        std::fs::read_to_string(&old).expect("re-read the renamed log"),
        old_text,
        "the renamed file must not grow after ReopenContainerLog"
    );
    let _ = writeln_stderr(LOG_REOPEN_OK_SWITCH);
    let last_old = *old_nums.last().expect("old lines");
    // 切り替えの境界でも欠落・重複が無いこと（SUP-7・TASK-164 の「ローテーション下で欠落・重複 0 行」）。同じ捕捉
    // スレッドが順に書くため、新しいファイルの先頭は旧ファイルの末尾のちょうど次の番号になる。
    assert_eq!(
        new_nums[0],
        last_old + 1,
        "new file must start right after the renamed file: old_last={last_old} new={new_nums:?}"
    );
    assert!(
        new_nums.windows(2).all(|w| w[1] == w[0] + 1),
        "new file numbers must be consecutive: {new_nums:?}"
    );
    let _ = writeln_stderr(LOG_REOPEN_OK_CONTINUES);

    // 2. 停止後: 空にした（rename 済みの）状態で reopen しても新しいファイルは作られない。
    call_with_deadline(
        c.stop_container(cri::StopContainerRequest {
            container_id: id.clone(),
            timeout: 1,
        }),
        long,
    )
    .await
    .expect("stop the log-reopen container");
    std::fs::rename(&log, dir.0.join("0.log.2")).expect("rename the CRI log again");
    let err = reopen_log(c, &id)
        .await
        .expect_err("reopen on a stopped container");
    assert_eq!(err.code(), PluginErrorCode::FailedPrecondition, "{err:?}");
    assert!(
        !log.exists(),
        "a stopped container must not get a new CRI log"
    );
    let _ = writeln_stderr(LOG_REOPEN_OK_STOPPED);
    remove_pod(c, ledger, &sb, &[&id]).await;
}

fn writeln_stderr(line: &str) -> std::io::Result<()> {
    use std::io::Write as _;
    writeln!(std::io::stderr(), "{line}")
}
// ---- 段 X: ExecSync（単項 RPC） ----

/// 段 X の成功行 5 行（`check-success-lines.sh` が試験ソースから導出して照合する。プレースホルダは使わない）。
const EXEC_SYNC_OK_ECHO: &str =
    "production_binary_exec_real: exec-sync ok: echo returned its stdout with exit code 0";
const EXEC_SYNC_OK_EXIT: &str =
    "production_binary_exec_real: exec-sync ok: exit 3 returned exit code 3";
const EXEC_SYNC_OK_SPLIT: &str =
    "production_binary_exec_real: exec-sync ok: stdout and stderr were returned separately";
const EXEC_SYNC_OK_TIMEOUT: &str = "production_binary_exec_real: exec-sync ok: timeout 1 returned DEADLINE_EXCEEDED and left no process or exec cgroup";
const EXEC_SYNC_OK_CAP: &str = "production_binary_exec_real: exec-sync ok: output over the cap was cut to exactly the cap with OK";
/// 段 X の timeout の対象。host の `/proc` で一意に見分けるための固定の引数。
const EXEC_SYNC_SLEEP_ARG: &str = "619";
/// 段 X の 1 回の RPC の上限（起動 30 秒 + コマンド + 流し切り 5 秒より長い）。
const EXEC_SYNC_RPC_DEADLINE: Duration = Duration::from_secs(60);
/// timeout の後にコマンドと `exec-*` 子 cgroup が消えるまでの合格の上限（helper の SIGKILL とガードの回収の待ち）。
const EXEC_SYNC_REAP_DEADLINE: Duration = Duration::from_secs(10);

/// `ExecSync` を期限つきで呼び、gRPC の `Status` をそのまま返す（コードを照合するため `call_with_deadline` を使わない）。
async fn exec_sync(
    mut c: RuntimeServiceClient<Channel>,
    id: String,
    cmd: &[&str],
    timeout: i64,
) -> Result<cri::ExecSyncResponse, tonic::Status> {
    let req = cri::ExecSyncRequest {
        container_id: id,
        cmd: cmd.iter().map(|s| s.to_string()).collect(),
        timeout,
    };
    tokio::time::timeout(EXEC_SYNC_RPC_DEADLINE, c.exec_sync(req))
        .await
        .unwrap_or_else(|_| panic!("exec sync rpc deadline: cmd={cmd:?}"))
        .map(tonic::Response::into_inner)
}

/// host の `/proc/<pid>/cgroup` の cgroup v2 のパス（`0::<path>`）。
fn cgroup_v2_path(pid: u32) -> Option<String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(str::to_string)
}

/// 段 X（CRI-2・CRI-6・SEC-1・REPAIR-5・REPAIR-12）。本番の `ExecSync`（Exec と同じ stream-exec helper）を本体のコンテナで通す。
///
/// echo の stdout と終了コード 0・`exit 3` の 3・stdout と stderr の分離・timeout 1 秒の `sleep` が `DEADLINE_EXCEEDED`
/// になりコマンドと `exec-*` 子 cgroup が host に残らないこと・上限を超える出力がちょうど上限で切られ `OK` になることを照合する。
/// 方式は `docs/design/cri-streaming-server.md` の「ExecSync（#4137）」。
async fn exec_sync_stage(c: &RuntimeServiceClient<Channel>, id: &str) {
    let r = exec_sync(
        c.clone(),
        id.into(),
        &["/bin/echo", "hello", "exec-sync"],
        10,
    )
    .await
    .expect("exec sync echo");
    assert_eq!(r.stdout, b"hello exec-sync\n");
    assert_eq!(r.stderr, b"");
    assert_eq!(r.exit_code, 0);
    let _ = writeln_stderr(EXEC_SYNC_OK_ECHO);

    let r = exec_sync(c.clone(), id.into(), &["/bin/sh", "-c", "exit 3"], 10)
        .await
        .expect("exec sync exit 3");
    assert_eq!(
        (r.stdout.as_slice(), r.stderr.as_slice(), r.exit_code),
        (&b""[..], &b""[..], 3)
    );
    let _ = writeln_stderr(EXEC_SYNC_OK_EXIT);

    let r = exec_sync(
        c.clone(),
        id.into(),
        &["/bin/sh", "-c", "echo out; echo err >&2"],
        10,
    )
    .await
    .expect("exec sync split");
    assert_eq!(
        (r.stdout.as_slice(), r.stderr.as_slice(), r.exit_code),
        (&b"out\n"[..], &b"err\n"[..], 0)
    );
    let _ = writeln_stderr(EXEC_SYNC_OK_SPLIT);

    // timeout: 期限（`Started` から 1 秒）の間に host の `/proc` でコマンドを見つけ、開始時刻と cgroup を控える。
    const ARGV: &[&str] = &["/bin/sleep", EXEC_SYNC_SLEEP_ARG];
    let argv = ARGV;
    assert!(
        live_pids_with_argv(argv).is_empty(),
        "a stale {argv:?} is already running"
    );
    let call = tokio::spawn(exec_sync(c.clone(), id.into(), ARGV, 1));
    let seen_deadline = Instant::now() + EXEC_SYNC_RPC_DEADLINE;
    let (pid, start, cg) = loop {
        if let [(pid, start)] = live_pids_with_argv(argv)[..]
            && let Some(cg) = cgroup_v2_path(pid)
        {
            break (pid, start, cg);
        }
        assert!(
            !call.is_finished(),
            "exec sync finished before {argv:?} was seen on the host"
        );
        assert!(
            Instant::now() < seen_deadline,
            "{argv:?} never appeared on the host"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let leaf = Path::new(&cg)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    assert!(
        leaf.starts_with("exec-"),
        "the command is not in an exec-* cgroup: {cg}"
    );
    let cg_dir = Path::new("/sys/fs/cgroup").join(cg.trim_start_matches('/'));
    assert!(
        cg_dir.is_dir(),
        "the exec cgroup is not visible on the host: {}",
        cg_dir.display()
    );
    let st = call
        .await
        .expect("exec sync join")
        .expect_err("timeout 1 must fail");
    assert_eq!(st.code(), tonic::Code::DeadlineExceeded, "{st:?}");
    assert_eq!(
        st.message(),
        fandhe_container_cri::streaming::exec_sync::MSG_EXEC_SYNC_TIMED_OUT
    );
    let reap_deadline = Instant::now() + EXEC_SYNC_REAP_DEADLINE;
    while !(is_gone(pid, start) && !cg_dir.exists()) {
        assert!(
            Instant::now() < reap_deadline,
            "after the timeout the command (pid {pid}) or {} is still present",
            cg_dir.display()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = writeln_stderr(EXEC_SYNC_OK_TIMEOUT);

    // 出力の上限: 上限を超える 0 バイト列が、ちょうど上限で切られ OK と終了コード 0 で返る。
    let cap = fandhe_container_cri::streaming::exec_sync::MAX_EXEC_SYNC_OUTPUT_BYTES;
    let script = format!("head -c {} /dev/zero", cap + 64 * 1024);
    let r = exec_sync(c.clone(), id.into(), &["/bin/sh", "-c", &script], 30)
        .await
        .expect("exec sync over the cap");
    assert_eq!(r.stdout.len(), cap);
    assert!(
        r.stdout.iter().all(|b| *b == 0),
        "the capped stdout is not the zero bytes"
    );
    assert_eq!((r.stderr.as_slice(), r.exit_code), (&b""[..], 0));
    let _ = writeln_stderr(EXEC_SYNC_OK_CAP);
}

// ---- 段 R: 標準入出力をパスで開き直す ----

/// 段 R の成功行 3 行（`check-success-lines.sh` が試験ソースから導出して照合する。プレースホルダは使わない）。
const REOPEN_OK_INIT: &str = "production_binary_exec_real: stdio-reopen ok: the container init as uid 1000 wrote to its log through /dev/stdout and /dev/stderr";
const REOPEN_OK_SYNC: &str = "production_binary_exec_real: stdio-reopen ok: ExecSync commands as uid 0 and 1000 wrote through /dev/stdout and /dev/stderr";
const REOPEN_OK_EXEC: &str = "production_binary_exec_real: stdio-reopen ok: Exec commands as uid 0 and 1000 reopened stdin, stdout and stderr by path";
/// 段 R のコマンド。uid を出してから、出力先をパスで開き直して書く。
const REOPEN_SCRIPT: &str =
    "id -u; echo out > /dev/stdout; echo err > /dev/stderr; echo fd > /proc/self/fd/1";
/// 段 R の Exec だけで続けるコマンド。stdin を開き直して EOF まで読み、最後に逆向き（stdin へ書く・stdout を読む）を試す。
const REOPEN_STDIN_SCRIPT: &str =
    "cat /proc/self/fd/0; (: > /proc/self/fd/0) 2>&1; (: < /proc/self/fd/1) 2>&1; exit 0";
/// 逆向きを拒否されたときの busybox の文言（`CAP_DAC_OVERRIDE` の無い uid 1000 だけ）。
const REOPEN_DENIED: &str = "/bin/sh: can't create /proc/self/fd/0: Permission denied\n\
                             /bin/sh: can't open /proc/self/fd/1: Permission denied\n";

/// `path` の CRI ログに stdout が 4 行・stderr が 1 行そろうまで期限つきで待ち、本文を (stdout, stderr) で返す。
async fn wait_reopen_log(path: &Path) -> (String, String) {
    let start = Instant::now();
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        // 書きかけの最終行を数えないよう、改行で終わる行だけを見る。
        let body = |stream: &str| -> String {
            text.split_inclusive('\n')
                .filter(|l| l.ends_with('\n'))
                .filter_map(|l| l.split_once(&format!(" {stream} F ")))
                .map(|(_, body)| body)
                .collect()
        };
        let (out, err) = (body("stdout"), body("stderr"));
        if out.lines().count() >= 4 && err.lines().count() >= 1 {
            return (out, err);
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "stdio-reopen FAILED: the init log is incomplete after 30s: {text:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// `script` を stdin つきの Exec で動かし、`in\n` と FIN を送って (stdout, stderr, Status の status) を返す。
async fn exec_with_stdin(
    c: &mut RuntimeServiceClient<Channel>,
    id: &str,
    script: String,
) -> (String, String, String) {
    let url = call_with_deadline(
        c.exec(cri::ExecRequest {
            container_id: id.into(),
            cmd: vec!["/bin/sh".into(), "-c".into(), script],
            tty: false,
            stdin: true,
            stdout: true,
            stderr: true,
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("stdin exec rpc")
    .into_inner()
    .url;
    let (authority, path) = split_url(&url);
    let addr: SocketAddr = authority.parse().expect("authority");
    let join = tokio::task::spawn_blocking(move || {
        let mut s = Spdy::connect(addr, &path, &EXEC_VERSIONS, "v4.channel.k8s.io");
        s.tcp
            .set_read_timeout(Some(SPDY_READ_TIMEOUT))
            .expect("read timeout");
        let error = s.create_stream(&[("streamtype", "error")]);
        let stdin = s.create_stream(&[("streamtype", "stdin")]);
        let stdout = s.create_stream(&[("streamtype", "stdout")]);
        let stderr = s.create_stream(&[("streamtype", "stderr")]);
        s.send_data(stdin, b"in\n", true);
        let [out, err, raw] = [stdout, stderr, error]
            .map(|id| String::from_utf8(s.read_until_fin(id)).expect("utf-8"));
        let status = mini_json::parse(&raw).unwrap_or_else(|| panic!("status is not JSON: {raw}"));
        assert_eq!(s.wait_goaway(), goaway_status::OK);
        (out, err, status_str(&status, "status").to_owned())
    });
    tokio::time::timeout(Duration::from_secs(90), join)
        .await
        .expect("stdin exec deadline")
        .expect("stdin exec join")
}

/// 段 R（CRI-6・SUP-6・SUP-7・SEC-5）: ExecSync と Exec のコマンド（uid 0 と 1000。#5876）と、uid 1000 のコンテナ本体
/// （#5877）が、標準入出力をパスで開き直せる。本体の出力は CRI ログ（`log_dir` の下）で照合する。
///
/// uid 1000 では逆向き（stdin への書き込み・stdout の読み取り）が `EACCES` になることも照合する。uid 1000 のコンテナは
/// 同じ sandbox に作り、段の終わりに消す。
async fn stdio_reopen_stage(
    c: &mut RuntimeServiceClient<Channel>,
    sb: &str,
    root_id: &str,
    log_dir: &Path,
    token: &str,
    ledger: &reclaim::Ledger,
) {
    // 1000 が写像されていないと uid 1000 のコンテナは作れない。環境の不足と分かる文言で先に落とす。
    let map = exec_sh(c, root_id, "cat /proc/self/uid_map").await;
    let mapped = map.lines().any(|line| {
        let columns: Vec<u32> = line
            .split_whitespace()
            .filter_map(|v| v.parse().ok())
            .collect();
        matches!(columns[..], [first, _, count] if (first..first.saturating_add(count)).contains(&1000))
    });
    assert!(mapped, "uid 1000 is not mapped (test environment): {map:?}");
    let sc = cri::LinuxContainerSecurityContext {
        run_as_user: Some(cri::Int64Value { value: 1000 }),
        namespace_options: Some(cri::NamespaceOption {
            network: cri::NamespaceMode::Node as i32,
            pid: cri::NamespaceMode::Container as i32,
            ..Default::default()
        }),
        ..Default::default()
    };
    let script = format!("{REOPEN_SCRIPT}; (: < /proc/self/fd/1) 2>&1; exec /bin/sleep 300");
    let command = ["/bin/sh", "-c", &script];
    let log = "user.log";
    let user_id = create_started_full(
        c,
        sb,
        "user",
        &command,
        Vec::new(),
        Some(sc),
        log,
        token,
        ledger,
    )
    .await;
    let (out, err) = wait_reopen_log(&log_dir.join(log)).await;
    let denied = "/bin/sh: can't open /proc/self/fd/1: Permission denied\n";
    assert_eq!(out, format!("1000\nout\nfd\n{denied}"));
    assert_eq!(err, "err\n");
    let _ = writeln_stderr(REOPEN_OK_INIT);

    let cases = [
        (root_id, "0", ""),
        (user_id.as_str(), "1000", REOPEN_DENIED),
    ];

    for (id, uid, _) in cases {
        let r = exec_sync(c.clone(), id.into(), &["/bin/sh", "-c", REOPEN_SCRIPT], 10)
            .await
            .expect("exec sync reopen");
        let got = [r.stdout, r.stderr].map(|b| String::from_utf8(b).expect("utf-8"));
        assert_eq!(got, [format!("{uid}\nout\nfd\n"), "err\n".into()]);
        assert_eq!(r.exit_code, 0);
    }
    let _ = writeln_stderr(REOPEN_OK_SYNC);

    for (id, uid, denied) in cases {
        let script = format!("{REOPEN_SCRIPT}; {REOPEN_STDIN_SCRIPT}");
        let (out, err, status) = exec_with_stdin(c, id, script).await;
        assert_eq!(out, format!("{uid}\nout\nfd\nin\n{denied}"));
        assert_eq!((err.as_str(), status.as_str()), ("err\n", "Success"));
    }
    let _ = writeln_stderr(REOPEN_OK_EXEC);
    stop_and_remove_container(c, &user_id, ledger).await;
}

/// 試験本体（sandbox の作成から exec の照合・後始末まで）。`inject` が真なら StartContainer と Running の確認の直後に
/// 固定文言で panic する（失敗後の回収の自己照合）。作った ID は台帳へ登録し、Remove が成功したら外す。
///
/// 基本の照合: `echo` の stdout と `Success` の Status、`exit 3` の `NonZeroExitCode`（cause の reason `ExitCode`・message `"3"`）。
/// exec のプロセスの `/proc/<pid>/status` の `CapEff`・`CapPrm`・`CapBnd`・`Seccomp` が、コンテナの init を超えないこと（SEC-1）。
/// `CapEff` は OCI 既定（`0xa80425fb`）と一致し、`Seccomp` は 2（filter）。
///
/// 段 4（要求元の異常終了。SUP-6・SEC-1・REPAIR-5）: 終わらない exec（`sleep 617`）を SPDY で開いたまま plugin-cri を SIGKILL
/// すると、helper（`--timeout-ms` は 60 秒以上）が fd 0 の切断を検知して 2 秒以内に終わり、exec のコマンドが `/proc` に残らない。
/// helper は plugin-cri の子から探し、開始時刻つきで消滅を判定する（plugin-cri の死後は init 等へ再親付けされるため）。
/// 段 4 の後は再起動した plugin-cri が記録を再採用して後始末する（本物の状態ルートに記録を残さないため）。
///
/// 段 P・F・S・U・G・T・X・R は各段の関数の doc。
async fn scenario(
    mut c: RuntimeServiceClient<Channel>,
    token: String,
    ledger: reclaim::Ledger,
    inject: bool,
    srv: SharedSrv,
    plugin_bin: PathBuf,
    sock2: PathBuf,
) {
    let log_dir = TempDir::new("podlog");
    // core の start が受けられる NODE の network namespace にする（container_grpc.rs の段 C と同じ）。
    let mut run = cri::RunPodSandboxRequest {
        config: Some(cri::PodSandboxConfig {
            metadata: Some(cri::PodSandboxMetadata {
                name: "pod-exec-real".into(),
                uid: reclaim::sandbox_uid("uid-exec", &token),
                namespace: "default".into(),
                attempt: 0,
            }),
            log_directory: log_dir.0.to_string_lossy().into_owned(),
            labels: reclaim::config_labels(TEST, &token),
            ..Default::default()
        }),
        ..Default::default()
    };
    run.config
        .as_mut()
        .expect("config")
        .linux
        .get_or_insert_with(Default::default)
        .security_context
        .get_or_insert_with(Default::default)
        .namespace_options = Some(cri::NamespaceOption {
        network: cri::NamespaceMode::Node as i32,
        // kubelet の既定（shareProcessNamespace なし）と同じくコンテナごとの pid ns にする。CRI の enum の 0 は `POD` で、
        // 未指定だと pod の pid ns を共有し `/proc/1` が pod-init になる。共有は段 Sが照合する。
        pid: cri::NamespaceMode::Container as i32,
        ..Default::default()
    });
    let sb = call_with_deadline(c.run_pod_sandbox(run), RPC_DEADLINE)
        .await
        .expect("run sandbox")
        .into_inner()
        .pod_sandbox_id;
    reclaim::record_sandbox(&ledger, &sb);

    // termination-log: ホストの一時ファイルを `/dev/termination-log` へ bind する。本体は 2 回走るため
    // 実行ごとに作る（`temp_dir()` 配下・symlink なし・状態ルートと重ならない）。
    let tl_dir = TempDir::new("termlog");
    let tl_file = tl_dir.0.join("termination-log");
    std::fs::write(&tl_file, b"").expect("create the termination-log source");
    let long = Duration::from_secs(120);
    let id = call_with_deadline(
        c.create_container(cri::CreateContainerRequest {
            pod_sandbox_id: sb.clone(),
            config: Some(cri::ContainerConfig {
                metadata: Some(cri::ContainerMetadata {
                    name: "c".into(),
                    attempt: 0,
                }),
                image: Some(image_spec(IMAGE)),
                command: vec!["/bin/sleep".into(), "300".into()],
                labels: reclaim::config_labels(TEST, &token),
                mounts: vec![cri::Mount {
                    container_path: "/dev/termination-log".into(),
                    host_path: tl_file.to_string_lossy().into_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            sandbox_config: None,
        }),
        long,
    )
    .await
    .expect("create by tag")
    .into_inner()
    .container_id;
    reclaim::record_container(&ledger, &id);
    call_with_deadline(
        c.start_container(cri::StartContainerRequest {
            container_id: id.clone(),
        }),
        long,
    )
    .await
    .expect("start");
    let st = call_with_deadline(
        c.container_status(cri::ContainerStatusRequest {
            container_id: id.clone(),
            verbose: false,
        }),
        RPC_DEADLINE,
    )
    .await
    .expect("status")
    .into_inner()
    .status
    .expect("status body");
    assert_eq!(st.state, cri::ContainerState::ContainerRunning as i32);
    if inject {
        // plugin-cri が予期せず死んだ場面を作る。外側の回収が起動し直して回収する。
        kill_and_reap(&mut lock_srv(&srv).guard);
        panic!("{}", reclaim::injected_message(TEST));
    }

    // 1. echo: stdout の内容・stderr が空・Success。
    let o = exec_once(&mut c, &id, &["/bin/echo", "hello", "exec"]).await;
    assert_eq!(o.stdout, b"hello exec\n");
    assert_eq!(o.stderr, b"");
    assert_eq!(status_str(&o.status, "status"), "Success", "{:?}", o.status);
    assert_eq!(o.goaway, goaway_status::OK);

    // 2. exit 3: NonZeroExitCode と cause の ExitCode / "3"。
    let o = exec_once(&mut c, &id, &["/bin/sh", "-c", "exit 3"]).await;
    assert_eq!(status_str(&o.status, "status"), "Failure", "{:?}", o.status);
    assert_eq!(
        status_str(&o.status, "reason"),
        "NonZeroExitCode",
        "{:?}",
        o.status
    );
    let causes = match o.status.get("details").and_then(|d| d.get("causes")) {
        Some(mini_json::Json::Array(v)) => v,
        other => panic!("details.causes is not an array: {other:?}"),
    };
    assert_eq!(causes.len(), 1, "{:?}", o.status);
    assert_eq!(status_str(&causes[0], "reason"), "ExitCode");
    assert_eq!(status_str(&causes[0], "message"), "3");
    assert_eq!(o.goaway, goaway_status::OK);

    // 3. SEC-1: exec のプロセス自身とコンテナの init の capability・seccomp を照合する。
    let exec_st = status_of_pid(&mut c, &id, "self").await;
    assert_eq!(exec_st.get("Name").map(String::as_str), Some("cat"));
    let init_st = status_of_pid(&mut c, &id, "1").await;
    assert_eq!(init_st.get("Name").map(String::as_str), Some("sleep"));

    let init_eff = hex_field(&init_st, "CapEff");
    assert_eq!(
        init_eff, OCI_DEFAULT_MASK,
        "init CapEff {init_eff:#x} is not the OCI default {OCI_DEFAULT_MASK:#x}"
    );
    assert_eq!(init_st.get("Seccomp").map(String::as_str), Some("2"));
    for key in ["CapEff", "CapPrm", "CapBnd"] {
        let (e, i) = (hex_field(&exec_st, key), hex_field(&init_st, key));
        assert_eq!(
            e & !i,
            0,
            "exec {key} {e:#x} exceeds the container init {i:#x} (SEC-1)"
        );
    }
    let exec_eff = hex_field(&exec_st, "CapEff");
    assert_eq!(
        exec_eff, OCI_DEFAULT_MASK,
        "exec CapEff {exec_eff:#x} is not the OCI default {OCI_DEFAULT_MASK:#x}"
    );
    assert_eq!(exec_st.get("Seccomp").map(String::as_str), Some("2"));
    assert_eq!(hex_field(&exec_st, "CapInh"), 0);
    assert_eq!(hex_field(&exec_st, "CapAmb"), 0);

    // 本体 c（ipc 未指定 = POD）が pod の `/dev/shm` に入っていること。本体の network は NODE のため、ipc namespace が
    // c と同じ保持役を引き、その `/dev/shm` の `dev:ino` と c の `/dev/shm` を照合する。
    {
        use std::os::unix::fs::MetadataExt as _;
        let c_ipc = exec_sh(&mut c, &id, "readlink /proc/self/ns/ipc").await;
        let holders: Vec<u32> = std::fs::read_dir("/proc")
            .expect("read /proc")
            .flatten()
            .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
            .filter(|p| {
                is_pod_holder(*p)
                    && std::fs::read_link(format!("/proc/{p}/ns/ipc"))
                        .is_ok_and(|l| l.to_string_lossy() == c_ipc)
            })
            .collect();
        assert_eq!(
            holders.len(),
            1,
            "the main container must share the ipc namespace of exactly one pod-holder: {c_ipc} {holders:?}"
        );
        let md = std::fs::metadata(format!("/proc/{}/root/dev/shm", holders[0]))
            .expect("stat the holder /dev/shm");
        assert_eq!(
            shm_identity(&mut c, &id).await,
            format!("{}:{}", md.dev(), md.ino()),
            "the main container /dev/shm is not the pod holder tmpfs (pod shm was not shared)"
        );
    }
    // termination-log: exec が `/dev/termination-log` へ書いた内容がホストのファイルに現れる（pod shm と termination-log の
    // 両方を持つコンテナへの exec の再適用を通す）。
    exec_sh(
        &mut c,
        &id,
        &format!("printf %s '{TERMINATION_LOG_MESSAGE}' > /dev/termination-log"),
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(&tl_file).expect("read the termination-log source"),
        TERMINATION_LOG_MESSAGE
    );
    {
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "{TERMINATION_LOG_OK}");
    }

    // 段 T: tty の往復と resize。段 4 は plugin-cri を殺すため、その前に置く。
    tty_stage(&mut c, &id).await;
    {
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr(), "{TTY_OK}");
    }
    // 段 X: ExecSync。段 4 は plugin-cri を殺すため、その前に置く。
    exec_sync_stage(&c, &id).await;
    // 段 R（#5876・#5877）: 標準入出力をパスで開き直す。
    stdio_reopen_stage(&mut c, &sb, &id, &log_dir.0, &token, &ledger).await;

    // 段 P: POD ネットワークの pod 内往復。
    let plugin_pid = lock_srv(&srv).guard.0.id();
    pod_network_stage(&mut c, &id, &token, &ledger, plugin_pid).await;
    // 段 S: pod の pid namespace の共有。
    pod_pid_stage(&mut c, &token, &ledger).await;
    // 段 G: pid namespace の TARGET（debug コンテナ）。
    pid_target_stage(&mut c, &token, &ledger).await;
    // 段 L（#4652）: ログの再オープン（ReopenContainerLog）。
    log_reopen_stage(&mut c, &token, &ledger).await;

    // 4. 要求元の異常終了（SUP-6・SEC-1・REPAIR-5）: 終わらない exec を開いたまま plugin-cri を SIGKILL すると、
    //    helper が 2 秒以内に終わり、exec のコマンドが残らない。helper の期限は 60 秒以上で、期限や hold_grace では説明できない。
    const LONG_ARG: &str = "617";
    let long_argv = ["/bin/sleep", LONG_ARG];
    let spdy = exec_open_until_marker(
        &mut c,
        &id,
        &["/bin/sh", "-c", "echo started; exec /bin/sleep 617"],
        b"started\n",
    )
    .await;
    let helpers = stream_exec_helpers_of(lock_srv(&srv).guard.0.id());
    assert_eq!(
        helpers.len(),
        1,
        "exactly one helper under plugin-cri: {helpers:?}"
    );
    let (helper_pid, helper_start, helper_timeout_ms) = helpers[0];
    assert!(
        helper_timeout_ms >= 60_000,
        "the helper timeout {helper_timeout_ms} ms must be far above the 2s budget"
    );
    // started の出力は sh が sleep へ exec する前に出るため、期待 argv のプロセスが現れるまで有限の期限で待つ（REPAIR-12）。
    let cmds = {
        let wait_start = Instant::now();
        loop {
            let found = live_pids_with_argv(&long_argv);
            if !found.is_empty() || wait_start.elapsed() >= Duration::from_secs(10) {
                break found;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    assert_eq!(
        cmds.len(),
        1,
        "exactly one live long exec command: {cmds:?}"
    );
    let (cmd_pid, cmd_start) = cmds[0];

    let t0 = Instant::now();
    kill_and_reap(&mut lock_srv(&srv).guard);
    let elapsed = loop {
        if is_gone(helper_pid, helper_start) {
            break t0.elapsed();
        }
        assert!(
            t0.elapsed() < Duration::from_secs(15),
            "the helper did not exit within 15s after plugin-cri was killed"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    assert!(
        elapsed <= Duration::from_secs(2),
        "the helper took {elapsed:?} to exit after plugin-cri was killed (budget 2s)"
    );
    // helper は cgroup の回収を終えてから終わるため、終了の直後に確かめる。
    assert!(
        is_gone(cmd_pid, cmd_start),
        "the exec command (pid {cmd_pid}) must be gone once the helper has exited"
    );
    assert_eq!(
        live_pids_with_argv(&long_argv),
        Vec::<(u32, u64)>::new(),
        "no long exec command may remain"
    );
    // libtest のキャプチャを迂回して情報行を出す（`^test ... ` の形にしない）。
    {
        use std::io::Write as _;
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let _ = writeln!(
            std::io::stderr(),
            "production_binary_exec_real: info plugin_kill_elapsed_ms={} budget_ms=2000 helper_timeout_ms={helper_timeout_ms} kernel={kernel}",
            elapsed.as_millis()
        );
    }
    // kill の後は pump せず、接続は drop するだけにする。
    drop(spdy);

    // plugin-cri を再起動して記録を再採用させ、同じ状態ルートの後始末をそこで行う
    // （本物の状態ルートに記録を残さない。残った場合は docs/setup/cri-record-recovery.md の手順で回収する）。
    // 新しい接続は共有の `srv` へも入れる（外側の回収が最新の接続を使えるように）。
    let mut new_guard = spawn_server_inherit_env(&plugin_bin, &sock2);
    let config2 = GrpcClientConfig::new()
        .with_request_timeout(Duration::from_secs(600))
        .expect("request timeout");
    let new_ch = connect_when_ready_with(&sock2, &mut new_guard, config2).await;
    c = RuntimeServiceClient::new(new_ch.clone());
    *lock_srv(&srv) = Srv {
        guard: new_guard,
        ch: new_ch,
    };

    // 後始末（成功経路）。SIGKILL の後に再採用された記録を、台帳とトークンの回収で消す。Stop だけは先に通して
    // 結果を厳密に見る。回収が Remove・一覧での残存確認を担い、回収した ID が自分の 1 件ずつであることを具体値で照合する。
    call_with_deadline(
        c.stop_container(cri::StopContainerRequest {
            container_id: id.clone(),
            timeout: 2,
        }),
        long,
    )
    .await
    .expect("stop");
    call_with_deadline(
        c.stop_pod_sandbox(cri::StopPodSandboxRequest {
            pod_sandbox_id: sb.clone(),
        }),
        long,
    )
    .await
    .expect("stop sandbox");
    let rep = reclaim::reclaim(&mut c, &ledger, &token, reclaim::CLEANUP_BUDGET).await;
    assert_eq!(rep.reclaimed_containers, vec![id.clone()], "{rep:?}");
    assert_eq!(rep.reclaimed_sandboxes, vec![sb.clone()], "{rep:?}");
    assert!(rep.is_clean(), "{rep:?}");
    eprintln!(
        "{TEST}: info readopted records reclaimed containers=1 sandboxes=1 after plugin restart"
    );
}

/// 段階（本番バイナリ越しの実コンテナへの exec）。
///
/// 失敗後の回収: 本体（[`scenario`]）を 2 回走らせる。1 回目は StartContainer の直後に固定文言で panic させ
/// （注入）、回収が `containers=1 sandboxes=1 left=0` で旧 ID を `NOT_FOUND` にすることを照合する。2 回目は同じ metadata で
/// 最後まで通し、`ALREADY_EXISTS` にならないことを機械照合する。2 回目が失敗しても回収してから元の panic を再送出する。
/// 回収にも失敗したら残った ID と回収手順の文書を 1 行で出す（uid にトークンが入るので次の実行は守られる）。
///
/// `#[ignore]` の理由（既定の集合から分ける）: (1) StartContainer と Exec は supervisor 経由の本番経路で、`systemd --user` の
/// 委譲 cgroup scope の中で動かす必要がある（Landlock ABI 6 以上・user manager の private ソケット・`XDG_RUNTIME_DIR` も要る）、
/// (2) 外向き HTTPS で実レジストリ（Docker Hub）から取得する、(3) supervisor の bin を plugin の bin と同じ
/// `target/<profile>/` に先にビルドしておく（`cargo build -p fandhe-container-supervisor --bin fandhe-container-supervisor`）。
/// 前提が欠けていれば skip せず失敗させる。委譲 cgroup と Landlock の欠如は `PRECONDITION FAILED` の 1 行目で見分けられる。
/// pull の失敗時は `production_binary_exec_real:` で始まる固定行で出す（429 は rate limit と識別）。
/// CI では `platform-ci`（ubuntu）が委譲スコープの中で実行する。実機の crictl での確認は人間担当（#3730 の子）。実行例:
/// `systemd-run --user --scope -p Delegate=yes cargo test -p fandhe-container-plugin-cri --test cri_exec_real -- --ignored --exact production_binary_exec_real`
#[tokio::test]
#[ignore = "requires systemd --user delegated scope, supervisor bin, Landlock ABI 6+, and outbound HTTPS to a registry (CRI-6/SEC-1, #3762)"]
async fn production_binary_exec_real() {
    let started = Instant::now();
    tokio::time::timeout(WATCHDOG, async {
        // 前提欠如は plugin を起動する前に 1 行目で見分けられる形で失敗させる（skip しない）。
        let _cgroup = precondition::delegated_cgroup();
        let _landlock = precondition::landlock_support();
        let xdg = std::env::var_os("XDG_RUNTIME_DIR")
            .unwrap_or_else(|| panic!("production_binary_exec_real: XDG_RUNTIME_DIR is not set"));
        assert!(
            PathBuf::from(xdg).is_absolute(),
            "XDG_RUNTIME_DIR must be absolute"
        );

        let dir = TempDir::new("sock");
        let sock = dir.0.join("s.sock");
        let (bin_dir, plugin_bin) = production_bin_dir("bin");
        let _keep_bin_dir = &bin_dir;
        let mut guard = spawn_server_inherit_env(&plugin_bin, &sock);
        let config = GrpcClientConfig::new()
            .with_request_timeout(Duration::from_secs(600))
            .expect("request timeout");
        let ch = connect_when_ready_with(&sock, &mut guard, config).await;
        let mut c = RuntimeServiceClient::new(ch.clone());
        let mut images = ImageServiceClient::new(ch.clone());
        // 段 4 が plugin-cri を殺して再起動するため、起動中の plugin-cri と接続は共有の入れ物に置く。
        let srv: SharedSrv = std::sync::Arc::new(std::sync::Mutex::new(Srv {
            guard,
            ch: ch.clone(),
        }));
        let sock2 = dir.0.join("b.sock");
        let r1_sock = dir.0.join("r1.sock");
        let r2_sock = dir.0.join("r2.sock");

        if let Err(st) = pull_image_raw(&mut images, IMAGE, PULL_DEADLINE).await {
            let line = pull_failure_line(&st);
            eprintln!("{line}");
            panic!("pull image: {line}");
        }

        let token = reclaim::run_token();
        let ledger = reclaim::Ledger::default();

        // 試行 1（注入）: StartContainer の直後に固定文言で panic させ、回収が効くことを確かめる。
        // 試行 1 が確保するのは自分の回収（再起動を含め 2 回）分だけにする。試行 2 の分は試行 2 の直前に
        // 経過を差し引いて確保するため、ここで先取りすると pull が長引いたときに注入の期限が 0 になる。
        let b1 = reclaim::scenario_budget(started.elapsed(), WATCHDOG, 2)
            .min(reclaim::INJECT_ATTEMPT_LIMIT);
        let r1 = reclaim::guarded(
            scenario(
                c.clone(),
                token.clone(),
                ledger.clone(),
                true,
                srv.clone(),
                plugin_bin.clone(),
                sock2.clone(),
            ),
            b1,
        )
        .await;
        let rr1 = reclaim::reclaim_restarting(
            &mut c,
            &ledger,
            &token,
            || lock_srv(&srv).guard.exited().is_some(),
            async || restart_plugin(&srv, &plugin_bin, &r1_sock).await,
        )
        .await;
        let rep1 = rr1.final_report();
        if let Some(line) = reclaim::left_line(TEST, rep1) {
            eprintln!("{line}");
        }
        match r1 {
            Err(reclaim::AttemptFailure::Panicked(p)) if reclaim::is_injected(TEST, p.as_ref()) => {
            }
            Err(reclaim::AttemptFailure::Panicked(p)) => std::panic::resume_unwind(p),
            Err(reclaim::AttemptFailure::Deadline) => {
                panic!("{TEST}: injected attempt exceeded its deadline")
            }
            Ok(()) => panic!("{TEST}: injected attempt did not fail"),
        }
        // 注入で plugin-cri が死んでいるので、起動し直して回収したことを具体値で照合する。
        assert!(rr1.restarted(), "{rr1:?}");
        assert!(reclaim::plugin_unreachable(&rr1.first), "{rr1:?}");
        assert_eq!(rep1.reclaimed_containers.len(), 1, "{rr1:?}");
        assert_eq!(rep1.reclaimed_sandboxes.len(), 1, "{rr1:?}");
        assert!(rep1.is_clean(), "{rr1:?}");
        let old_c = rep1.reclaimed_containers[0].clone();
        let old_s = rep1.reclaimed_sandboxes[0].clone();
        let st = call_with_deadline(
            c.container_status(cri::ContainerStatusRequest {
                container_id: old_c,
                verbose: false,
            }),
            RPC_DEADLINE,
        )
        .await
        .expect_err("reclaimed container must be gone");
        assert_eq!(st.code(), PluginErrorCode::NotFound);
        let st = call_with_deadline(
            c.pod_sandbox_status(cri::PodSandboxStatusRequest {
                pod_sandbox_id: old_s,
                verbose: false,
            }),
            RPC_DEADLINE,
        )
        .await
        .expect_err("reclaimed sandbox must be gone");
        assert_eq!(st.code(), PluginErrorCode::NotFound);
        let want =
            format!("{TEST}: plugin restarted for reclaim reclaimed containers=1 sandboxes=1");
        assert_eq!(
            reclaim::restart_reclaim_line(TEST, &rr1),
            Some(want.clone())
        );
        // `std::io::stderr()` への直接書き込みは libtest の出力捕捉（`print!` / `eprintln!` 系のみが対象）を受けないため、
        // `--nocapture` なしの CI でも `--require` で照合できる。
        {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "{want}");
        }
        eprintln!("{TEST}: injected failure reclaimed containers=1 sandboxes=1");

        // 試行 2（本番）: 同じトークン（同じ metadata）で最後まで通す。回収が効いていなければ ALREADY_EXISTS で落ちる。
        // 残りが試行 2 に足りなければ始めず、回収（予約済み）を先に走らせて期限超過で失敗させる。
        let r2 = match reclaim::attempt2_budget(started.elapsed(), WATCHDOG, STARTUP_DEADLINE) {
            Some(b2) => {
                reclaim::guarded(
                    scenario(
                        c.clone(),
                        token.clone(),
                        ledger.clone(),
                        false,
                        srv.clone(),
                        plugin_bin.clone(),
                        sock2.clone(),
                    ),
                    b2,
                )
                .await
            }
            None => Err(reclaim::AttemptFailure::Deadline),
        };
        // 失敗した回は、回収が plugin を差し替える前に、その終了状態と stderr の末尾を取っておく（#5223 の診断）。
        let r2_diag = r2.is_err().then(|| lock_srv(&srv).guard.diagnostics());
        // 段 4 の後は plugin-cri が再起動済みなので、回収は共有の入れ物の最新の接続で行う（死んでいれば起動し直す）。
        let mut c = RuntimeServiceClient::new(lock_srv(&srv).ch.clone());
        let rr2 = reclaim::reclaim_restarting(
            &mut c,
            &ledger,
            &token,
            || lock_srv(&srv).guard.exited().is_some(),
            async || restart_plugin(&srv, &plugin_bin, &r2_sock).await,
        )
        .await;
        let rep2 = rr2.final_report();
        if let Some(line) = reclaim::left_line(TEST, rep2) {
            eprintln!("{line}");
        }
        if let Some(diag) = r2_diag {
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "{TEST}: diag attempt 2 failed; reclaim restarted plugin={}\n{diag}",
                rr2.restarted()
            );
        }
        match r2 {
            // 成功時だけ「plugin が生きたまま」を確かめる。失敗・期限切れの回は起動し直しが正当なので、
            // 先に下の失敗の報告（deadline 等）を出す。
            Ok(()) => assert!(
                !rr2.restarted(),
                "plugin must be alive after scenario: {rr2:?}"
            ),
            Err(reclaim::AttemptFailure::Panicked(p)) => std::panic::resume_unwind(p),
            Err(reclaim::AttemptFailure::Deadline) => {
                panic!("{TEST}: scenario deadline exceeded")
            }
        }
        assert_eq!(
            *rep2,
            reclaim::ReclaimReport {
                token: token.clone(),
                ..reclaim::ReclaimReport::default()
            },
            "nothing may be left to reclaim"
        );
        drop((c, images, ch));
        assert!(
            lock_srv(&srv).guard.exited().is_none(),
            "server must still be running"
        );
    })
    .await
    .expect("watchdog");
}

// ---- 既定の集合で走る自己照合 ----

/// 前提欠如メッセージの形式と分類の自己照合（REPAIR-12）。
#[test]
fn repair12_precondition_self_check() {
    precondition::self_check();
}

/// 期待マスクのリテラルを core の `OCI_DEFAULT_CAPABILITIES` から導いた値と突き合わせる（リテラルの打ち間違いで
/// 試験が弱まるのを防ぐ。SEC-1）。
#[test]
fn sec1_3762_oci_default_mask_literal_matches_core() {
    use fandhe_container_core::capabilities::OCI_DEFAULT_CAPABILITIES;
    let derived = OCI_DEFAULT_CAPABILITIES
        .iter()
        .fold(0u64, |m, c| m | (1u64 << c.index()));
    assert_eq!(derived, OCI_DEFAULT_MASK, "derived {derived:#x}");
}

/// `/proc/<pid>/status` の解析が固定の入力から具体値を読めること（SEC-1）。
#[test]
fn sec1_3762_status_parser_reads_cap_and_seccomp() {
    let text = "Name:\tcat\nCapInh:\t0000000000000000\nCapPrm:\t00000000a80425fb\nCapEff:\t00000000a80425fb\nCapBnd:\t00000000a80425fb\nCapAmb:\t0000000000000000\nSeccomp:\t2\n";
    let m = parse_status(text);
    assert_eq!(m.get("Name").map(String::as_str), Some("cat"));
    assert_eq!(hex_field(&m, "CapEff"), 0xa804_25fb);
    assert_eq!(hex_field(&m, "CapInh"), 0);
    assert_eq!(m.get("Seccomp").map(String::as_str), Some("2"));
}

/// 段 P の command が固定リテラルとポート・ペイロードの定数だけから作られることを具体値で固定する（REPAIR-12）。
#[test]
fn repair12_4405_pod_net_commands_are_fixed() {
    assert_eq!(
        pod_net_server_script(),
        "while :; do /bin/nc -l -p 18181 -e /bin/cat; done"
    );
    assert_eq!(
        pod_net_client_script(),
        "printf 'fandhe-pod-net-4405\\n' | /bin/nc -w 2 127.0.0.1 18181"
    );
}

/// 包含判定が tty のエコー混じりの出力から結果だけを見分けること（REPAIR-12）。
#[test]
fn cri6_4417_contains_helper_matches_tty_output() {
    let echoed_and_result = b"echo ab$((1+2))cd\r\nab3cd\r\n/ # ";
    assert!(contains(echoed_and_result, b"ab3cd"));
    assert!(!contains(b"echo ab$((1+2))cd\r\n", b"ab3cd"));
    assert!(contains(b"stty size\r\n30 100\r\n", b"30 100"));
    assert!(!contains(b"", b"30 100"));
}

/// resize の JSON が kubelet の `TerminalSize` と同じキーで出ること（CRI-6）。
#[test]
fn cri6_4417_resize_json_literal() {
    assert_eq!(resize_json(100, 30), br#"{"Width":100,"Height":30}"#);
}

/// 段 F の command・期待文・成功行が固定リテラルで、実行時の値（`{}`）を含まないことを具体値で固定する（REPAIR-12）。
#[test]
fn repair12_4487_pod_forward_literals_are_fixed() {
    assert_eq!(
        pod_forward_server_script_b(),
        "while :; do /bin/nc -l -p 18182 -e /bin/cat; done"
    );
    assert_eq!(POD_FORWARD_PORT_B, 18182);
    for line in [
        PF_OK_POD_A,
        PF_OK_POD_B,
        PF_OK_A_TO_B,
        PF_OK_B_TO_A,
        PF_OK_HOST,
    ] {
        assert!(
            // 接頭辞の文字列リテラルは CI の導出が期待行として拾うため、定数の先頭 3 つの語で照合する
            // （check-success-lines.sh の導出対象にしない）。
            line.starts_with(&["production_binary_exec_real:", "port-forward", "ok:"].join(" ")),
            "{line}"
        );
        assert!(!line.contains('{') && !line.contains('}'), "{line}");
    }
    assert!(PF_OK_A_TO_B.ends_with("127.0.0.1:18182"));
    assert!(PF_OK_B_TO_A.ends_with("127.0.0.1:18181"));
}

/// 段 U の hostname・成功行が固定リテラルで、実行時の値（`{}`）を含まないことを具体値で固定する（REPAIR-12）。
#[test]
fn repair12_4612_pod_uts_literals_are_fixed() {
    assert_eq!(POD_UTS_HOST_P, "fandhe-pod-uts-4612-p");
    assert_eq!(POD_UTS_HOST_Q, "fandhe-pod-uts-4612-q");
    assert_eq!(POD_UTS_HOST_NODE_NET, "fandhe-pod-uts-4612-node");
    for line in [POD_UTS_OK_SHARED, POD_UTS_OK_ISOLATED, POD_UTS_OK_NODE_NET] {
        // 接頭辞の文字列リテラルは CI の導出が期待行として拾うため、先頭 3 つの語で照合する（段 F と同じ形）。
        assert!(
            line.starts_with(&["production_binary_exec_real:", "pod-uts", "ok:"].join(" ")),
            "{line}"
        );
        assert!(!line.contains('{') && !line.contains('}'), "{line}");
    }
}

/// 否定の期待文が cri の `error forwarding port {port}: connection failed` の書式と一致すること（CRI-6）。
#[test]
fn cri6_4487_pf_error_text_matches_cri_format() {
    let fmt = |port: u16| format!("error forwarding port {port}: connection failed");
    assert_eq!(PF_ERR_PORT_A, fmt(POD_NET_PORT));
    assert_eq!(PF_ERR_PORT_B, fmt(POD_FORWARD_PORT_B));
}

/// 段 M・termination-log の command・成功行が固定リテラルで、実行時の値（`{}`）を含まないことを具体値で固定する
/// （REPAIR-12）。
#[test]
fn repair12_4823_pod_shm_literals_are_fixed() {
    assert_eq!(
        pod_shm_write_script(POD_SHM_FILE_A, POD_SHM_PAYLOAD_A),
        "printf %s 'fandhe-pod-shm-4823-a' > /dev/shm/fandhe-pod-shm-4823-a"
    );
    assert_eq!(
        pod_shm_write_script(POD_SHM_FILE_B, POD_SHM_PAYLOAD_B),
        "printf %s 'fandhe-pod-shm-4823-b' > /dev/shm/fandhe-pod-shm-4823-b"
    );
    assert_eq!(TERMINATION_LOG_MESSAGE, "fandhe-termination-log-4823");
    for line in [POD_SHM_OK_SHARED, POD_SHM_OK_TMPFS, POD_SHM_OK_MOUNT] {
        // 接頭辞の文字列リテラルは CI の導出が期待行として拾うため、先頭 3 つの語で照合する（段 F と同じ形）。
        assert!(
            line.starts_with(&["production_binary_exec_real:", "pod-shm", "ok:"].join(" ")),
            "{line}"
        );
        assert!(!line.contains('{') && !line.contains('}'), "{line}");
    }
    assert!(
        TERMINATION_LOG_OK
            .starts_with(&["production_binary_exec_real:", "termination-log", "ok:"].join(" "))
    );
    assert!(!TERMINATION_LOG_OK.contains('{') && !TERMINATION_LOG_OK.contains('}'));
}

/// 段 L（#4652）の CRI ログ解析が、完結した行だけを読み、書きかけの末尾を無視することを具体値で固定する。
#[test]
fn cri2_4652_parse_cri_log_numbers() {
    let t = "2026-11-20T01:02:03.123456789Z stdout F line-4\n2026-11-20T01:02:03.323456789Z stdout F line-5\n2026-11-20T01:02:03.5";
    assert_eq!(parse_cri_log_numbers(t), vec![4, 5]);
    assert_eq!(parse_cri_log_numbers(""), Vec::<u64>::new());
}

/// stderr の末尾の読み取りが、上限を超えたら末尾 `max` バイトだけを、下回れば全体を返すことを具体値で固定する
/// （#5223 の診断・REPAIR-4・REPAIR-12）。
#[test]
fn repair4_5223_read_tail_keeps_last_bytes() {
    let dir = TempDir::new("read-tail");
    let path = dir.0.join("f");
    std::fs::write(&path, b"0123456789").expect("write");
    assert_eq!(read_tail(&path, 4).expect("over"), b"6789");
    assert_eq!(read_tail(&path, 10).expect("equal"), b"0123456789");
    assert_eq!(read_tail(&path, 16).expect("under"), b"0123456789");
    std::fs::write(&path, b"").expect("write empty");
    assert_eq!(read_tail(&path, 4).expect("empty"), b"");
    let missing = read_tail(&dir.0.join("missing"), 4).expect_err("missing");
    assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
}

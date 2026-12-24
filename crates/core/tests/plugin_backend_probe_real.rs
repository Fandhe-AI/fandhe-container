//! 入口 `open_backend_runtime` から `probe_backend_runtime` の最初の `ping` が、本物の plugin プロセスとの往復で
//! 通ることの結合試験（PLUG-11・PLUG-2・REPAIR-4・REPAIR-12・#4705）。往復の記録（`plugin.call_once`）が入口に渡した
//! 記録器へ入ることも照合する（#4690）。入口へ渡した起動引数（`BackendLaunchArgs::macos`）が plugin の argv に
//! そのまま届くことも照合する（MAC-4・#2281）。常駐の入口 `open_backend_resident` が同じ plugin を 1 回だけ起動し、
//! 2 往復の後の `shutdown` で子が終了コード 0 で終わることも照合する（MAC-4）。
//! 起動中の socket が、同じ場所を状態ルートとして使うストアの一覧・作成を妨げないことも照合する（OCI-5・PLUG-12・#5843）。
//!
//! runtime directory の基底を既定の macOS の `TMPDIR`（`/private/var/folders/xx/<22 文字>/T`。56 バイト）と同じ
//! 長さにする。都度起動の socket `<基底>/fandhe-container/@sock/oneshot-<pid>-<seq>.sock` は、その回の seq（最初は 0）
//! なら `sun_path`（macOS 104・Linux 108 バイト）に収まるため、入口も最初の往復も通らなければならない
//! （seq を u64 の最大桁にした架空の名前で先に断らない）。
//!
//! 入口は `XDG_DATA_HOME`・`PATH`・`XDG_RUNTIME_DIR` を読むため、親がこの試験バイナリ自身を環境を差し替えた子として
//! 起動し（`set_var` を使わない）、子の `RESULT` 行を照合する。plugin は本試験バイナリの複製で、`PLUGIN_SOCKET_ENV`
//! つきで起動されると、受けた argv と状態ストアの操作の結果をコンソールログの置き場所へ書き、`ping` に `pong` を返して終わる
//! （置き場所に `resident` があれば EOF まで `pong` を返し続ける）。
//! plugin は libtest の引数ではなく入口の起動引数で起動されるため libtest では動かせず、独自 `main`（`harness = false`）にする。Linux と macOS で実行し、Windows は適用外。

#[cfg(not(all(feature = "plugin", any(target_os = "linux", target_os = "macos"))))]
fn main() {
    println!(
        "plugin_backend_probe_real: Linux and macOS with the plugin feature only, not applicable"
    );
}

#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
fn main() {
    if let Some(sock) = std::env::var_os(fandhe_container_plugin::PLUGIN_SOCKET_ENV) {
        imp::plugin_child(sock.into());
    } else if std::env::var_os(imp::CHILD_ENV).is_some() {
        imp::open_child();
    } else {
        imp::run();
    }
}

/// 子の期限つき実行（REPAIR-5）。期限切れは子を kill・回収して `Err` にする共有補助。
#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
#[path = "support/reap.rs"]
mod reap;

#[cfg(all(feature = "plugin", any(target_os = "linux", target_os = "macos")))]
mod imp {
    use std::fs;
    use std::num::NonZeroU32;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
    use fandhe_container_core::observability::{OpName, OpRecorder};
    use fandhe_container_core::plugin_backend::{
        BACKEND_PROBE_OP_NAME, BackendKind, BackendLaunchArgs, BackendOpenOptions, PeerAuditTarget,
        open_backend_resident, open_backend_runtime, probe_backend_runtime,
    };
    use fandhe_container_core::plugin_discovery::DiscoveryOptions;
    use fandhe_container_core::plugin_trust::verify_plugin_dir;
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, ListStateRequest, StateStore as _,
        TraitError,
    };
    use fandhe_container_plugin::{
        ControlMessage, JsonLinesPeerAuthObserver, RpcTimeout, RuntimeRequest, RuntimeResponse,
        UdsStream, decode_message, encode_message,
    };
    use sha2::{Digest as _, Sha256};

    /// 入口と probe を行う子として起動されたことを示す環境変数。
    pub const CHILD_ENV: &str = "FANDHE_CONTAINER_TEST_PLUGIN_BACKEND_PROBE_REAL_CHILD";
    /// 起動引数の共有ルートと置き場所を作った親ディレクトリを子へ渡す環境変数。
    const ARGS_ROOT_ENV: &str = "FANDHE_CONTAINER_TEST_PLUGIN_BACKEND_PROBE_REAL_ARGS_ROOT";
    /// plugin の役が受けた argv を書くファイル名（コンソールログの置き場所の直下）。
    const ARGV_FILE: &str = "argv";
    /// plugin の役が状態ストアの操作の結果を書くファイル名（コンソールログの置き場所の直下）。
    const STATE_FILE: &str = "state";
    /// 置き場所にあれば plugin の役が EOF まで応答し続けるファイル名（常駐の試験）。
    const RESIDENT_FILE: &str = "resident";
    /// 既定の macOS の `TMPDIR` の正規化した長さ（`/private/var/folders/xx/<22 文字>/T`）。
    const DEFAULT_MACOS_TMPDIR_LEN: usize = 56;
    /// plugin の接続と読み書きの期限。
    const IO_WITHIN: Duration = Duration::from_secs(5);
    /// 子 1 回の期限（plugin の起動と 1 往復を含む。通常は 1 秒未満）。
    const CHILD_WITHIN: Duration = Duration::from_secs(60);
    /// 開くバックエンドのファイル名。
    const FILE: &str = "fandhe-container-plugin-macos";

    /// 監査の記録先（拒否は起きない前提のため件数を出すだけ）。
    struct CountSink(std::sync::atomic::AtomicUsize);

    impl AuditSink for CountSink {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }
    }

    /// plugin の役: argv を [`ARGV_FILE`] へ書き、`ping` の要求に同じ id の `pong` を返す。
    ///
    /// 置き場所に [`RESIDENT_FILE`] が無ければ 1 往復で、あれば読めなくなる（EOF）まで続けて終わる。
    pub fn plugin_child(sock: PathBuf) {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        let dir = argv
            .iter()
            .find_map(|a| a.strip_prefix("--console-log-dir="))
            .expect("console log dir argument");
        fs::write(Path::new(dir).join(ARGV_FILE), argv.join("\n") + "\n").expect("write argv");
        let resident = Path::new(dir).join(RESIDENT_FILE).exists();
        // 接続の前なので、親が bind した socket とロックファイルは必ず残っている。
        let id = if resident { "resident" } else { "oneshot" };
        fs::write(Path::new(dir).join(STATE_FILE), use_state_root(&sock, id)).expect("write state");
        let mut s = UdsStream::connect(&sock, IO_WITHIN, &mut JsonLinesPeerAuthObserver::new())
            .expect("connect");
        let t = RpcTimeout::new(IO_WITHIN).expect("timeout");
        while let Ok(req) = s.read_frame(t) {
            reply_pong(&mut s, &req, t);
            if !resident {
                return;
            }
        }
    }

    /// socket のある runtime directory を状態ルートとして開き、一覧と `id` の作成の結果を 1 行で返す（OCI-5・#5843）。
    fn use_state_root(sock: &Path, id: &str) -> String {
        let root = sock
            .ancestors()
            .find(|p| p.file_name().is_some_and(|n| n == "fandhe-container"))
            .expect("runtime directory");
        let store = StateRoot::resolve(Some(root.to_path_buf())).and_then(FileStateStore::open);
        let store = match store {
            Ok(s) => s,
            Err(e) => return format!("open err {e:?}"),
        };
        let list = store
            .list(&ListStateRequest::new(NonZeroU32::MIN).expect("list request"))
            .map(|l| l.records().len());
        let status = ContainerStatus::creating(ContainerId::new(id).expect("id"));
        let req = CreateStateRequest::new(status, PathBuf::from("/bundle")).expect("request");
        let create = store.create(&req).map(|_| ());
        format!("list {list:?} create {create:?}")
    }

    fn reply_pong(s: &mut UdsStream, req: &fandhe_container_plugin::Frame, t: RpcTimeout) {
        let Ok(ControlMessage::Request {
            id,
            body: RuntimeRequest::Ping,
        }) = decode_message::<RuntimeRequest>(req)
        else {
            panic!("expected a ping request");
        };
        let reply: ControlMessage<RuntimeResponse> = ControlMessage::Response {
            id,
            body: RuntimeResponse::Pong,
        };
        s.write_frame(&encode_message(&reply).expect("encode"), t)
            .expect("write response");
    }

    /// 常駐の子の本体: 常駐の入口で開き、`ping` を 2 回往復させてから閉じ、結果を `RESULT` 行で出す。
    fn resident_child(root: &Path) {
        let sink = CountSink(std::sync::atomic::AtomicUsize::new(0));
        let mut warnings = Vec::new();
        let launch_args =
            BackendLaunchArgs::macos(&root.join("share"), &root.join("logs")).expect("launch args");
        let opened = open_backend_resident(
            BackendKind::Macos,
            BackendOpenOptions {
                discovery: DiscoveryOptions::new(),
                warnings: &mut warnings,
                sink: &sink,
                peer_audit: PeerAuditTarget::Unavailable,
                recorder: Arc::new(OpRecorder::new()),
                launch_args,
            },
        );
        let runtime = match opened {
            Ok(r) => r,
            Err(e) => return println!("RESULT resident open err {:?}", e.kind()),
        };
        for _ in 0..2 {
            println!(
                "RESULT resident ping {:?}",
                runtime.ping().map_err(|e| e.code())
            );
        }
        println!(
            "RESULT resident shutdown {:?}",
            runtime
                .shutdown()
                .map(|s| s.map(|s| s.termination()))
                .map_err(|e| e.error().code())
        );
    }

    /// 子の本体: 入口と probe を 1 回ずつ呼び、結果と記録器の件数を `RESULT` 行で出す。
    pub fn open_child() {
        let root = PathBuf::from(std::env::var_os(ARGS_ROOT_ENV).expect("args root"));
        if std::env::var_os(CHILD_ENV).is_some_and(|v| v == "resident") {
            return resident_child(&root);
        }
        let sink = CountSink(std::sync::atomic::AtomicUsize::new(0));
        let recorder = Arc::new(OpRecorder::new());
        let mut warnings = Vec::new();
        let launch_args =
            BackendLaunchArgs::macos(&root.join("share"), &root.join("logs")).expect("launch args");
        let opened = open_backend_runtime(
            BackendKind::Macos,
            BackendOpenOptions {
                discovery: DiscoveryOptions::new(),
                warnings: &mut warnings,
                sink: &sink,
                peer_audit: PeerAuditTarget::Unavailable,
                recorder: Arc::clone(&recorder),
                launch_args,
            },
        );
        match opened {
            Err(e) => println!("RESULT open err {:?} {:?}", e.kind(), e.code()),
            Ok(runtime) => {
                println!("RESULT open ok");
                match probe_backend_runtime(&runtime, &recorder) {
                    Ok(()) => println!("RESULT probe ok"),
                    Err(e) => println!("RESULT probe err {:?} {:?}", e.kind(), e.code()),
                }
                let stats = recorder
                    .snapshot_op(&OpName::new(BACKEND_PROBE_OP_NAME).expect("name"))
                    .expect("recorded");
                println!(
                    "RESULT probe success={} failure={}",
                    stats.success(),
                    stats.failure()
                );
                // 入口が往復の記録先に同じ記録器を渡している（#4690）。
                let call = recorder
                    .snapshot_op(&OpName::new("plugin.call_once").expect("name"))
                    .expect("recorded");
                println!(
                    "RESULT call success={} failure={}",
                    call.success(),
                    call.failure()
                );
            }
        }
        println!(
            "RESULT audit {}",
            sink.0.load(std::sync::atomic::Ordering::SeqCst)
        );
    }

    /// 削除するディレクトリの組（drop で削除）。
    struct Cleanup(Vec<PathBuf>);

    impl Drop for Cleanup {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = fs::remove_dir_all(p);
            }
        }
    }

    fn mkdir(p: &Path, mode: u32) {
        fs::create_dir(p).expect("mkdir");
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).expect("chmod");
    }

    /// 信頼できる起点（Linux は `$HOME`、macOS は正規化した `temp_dir()`。#1865）。
    fn trusted_base() -> PathBuf {
        #[cfg(target_os = "linux")]
        let base = PathBuf::from(std::env::var_os("HOME").expect("HOME must be set"));
        #[cfg(target_os = "macos")]
        let base = fs::canonicalize(std::env::temp_dir()).expect("canonicalize temp_dir");
        if let Err(e) = verify_plugin_dir(&base) {
            panic!(
                "PRECONDITION FAILED: fixture base {} is not trusted: {:?}",
                base.display(),
                e.kind()
            );
        }
        base
    }

    /// 長さがちょうど [`DEFAULT_MACOS_TMPDIR_LEN`] バイトの 0700 の runtime directory の基底を作る。
    fn runtime_base() -> PathBuf {
        #[cfg(target_os = "linux")]
        let parent = trusted_base();
        #[cfg(target_os = "macos")]
        let parent = PathBuf::from("/private/tmp");
        let prefix = parent.join(format!("fc-ppr-{}-", std::process::id()));
        let len = prefix.as_os_str().len();
        assert!(
            len < DEFAULT_MACOS_TMPDIR_LEN,
            "PRECONDITION FAILED: runtime base prefix is {len} bytes, need < {DEFAULT_MACOS_TMPDIR_LEN}"
        );
        let mut s = prefix.into_os_string();
        s.push("r".repeat(DEFAULT_MACOS_TMPDIR_LEN - len));
        let run = PathBuf::from(s);
        let _ = fs::remove_dir_all(&run);
        mkdir(&run, 0o700);
        assert_eq!(run.as_os_str().len(), DEFAULT_MACOS_TMPDIR_LEN);
        run
    }

    /// PLUG-11・PLUG-2・REPAIR-4・#4705: 既定の macOS の `TMPDIR` と同じ長さの runtime directory で、入口が開き
    /// 最初の `ping` が本物の plugin との往復で `pong` になる。probe と往復（`plugin.call_once`）の記録は成功 1 件ずつ。
    /// plugin の argv は入口へ渡した 2 要素と一致する（MAC-4・#2281）。
    pub fn run() {
        let root = trusted_base().join(format!("fc-ppr-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let run = runtime_base();
        let _cleanup = Cleanup(vec![root.clone(), run.clone()]);
        let plugins = root.join("xdg/fandhe-container/plugins");
        for d in [
            root.clone(),
            root.join("xdg"),
            root.join("xdg/fandhe-container"),
            plugins.clone(),
            root.join("bin"),
            root.join("share"),
            root.join("logs"),
        ] {
            mkdir(&d, 0o755);
        }
        let exe = std::env::current_exe().expect("current_exe");
        let copy = plugins.join(FILE);
        fs::copy(&exe, &copy).expect("copy test binary");
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o755)).expect("chmod");
        let digest: String = Sha256::digest(fs::read(&copy).expect("read copy"))
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let list = plugins.join("allowed-sha256sums");
        fs::write(&list, format!("{digest}\n")).expect("write list");
        fs::set_permissions(&list, fs::Permissions::from_mode(0o644)).expect("chmod");

        let mut cmd = std::process::Command::new(&exe);
        cmd.env_clear()
            .env(CHILD_ENV, "1")
            .env("XDG_DATA_HOME", root.join("xdg"))
            .env("XDG_RUNTIME_DIR", &run)
            .env("PATH", root.join("bin"))
            .env(ARGS_ROOT_ENV, &root);
        let out = crate::reap::output_within(&mut cmd, CHILD_WITHIN)
            .unwrap_or_else(|e| panic!("child: {e}"));
        assert!(
            out.status.success(),
            "child failed: {:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<String> = String::from_utf8(out.stdout)
            .expect("utf8 stdout")
            .lines()
            .filter_map(|l| l.strip_prefix("RESULT ").map(str::to_owned))
            .collect();
        assert_eq!(
            lines,
            vec![
                "open ok".to_owned(),
                "probe ok".to_owned(),
                "probe success=1 failure=0".to_owned(),
                "call success=1 failure=0".to_owned(),
                "audit 0".to_owned(),
            ],
            "stderr={}",
            String::from_utf8_lossy(&out.stderr)
        );
        let r = root.to_str().expect("utf8 root");
        assert_eq!(
            fs::read_to_string(root.join("logs").join(ARGV_FILE)).expect("read argv"),
            format!("--share-root={r}/share\n--console-log-dir={r}/logs\n")
        );
        let state = || fs::read_to_string(root.join("logs").join(STATE_FILE)).expect("read state");
        assert_eq!(state(), "list Ok(0) create Ok(())");
        println!(
            "plugin_backend_probe_real: first ping over a {DEFAULT_MACOS_TMPDIR_LEN}-byte runtime base ok"
        );
        fs::write(root.join("logs").join(RESIDENT_FILE), "").expect("resident marker");
        cmd.env(CHILD_ENV, "resident");
        let out = crate::reap::output_within(&mut cmd, CHILD_WITHIN)
            .unwrap_or_else(|e| panic!("resident child: {e}"));
        let lines: Vec<String> = String::from_utf8(out.stdout)
            .expect("utf8 stdout")
            .lines()
            .filter_map(|l| l.strip_prefix("RESULT ").map(str::to_owned))
            .collect();
        assert_eq!(
            lines,
            vec![
                "resident ping Ok(())".to_owned(),
                "resident ping Ok(())".to_owned(),
                "resident shutdown Ok(Some(Exited { code: Some(0) }))".to_owned(),
            ],
            "status={:?} stderr={}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(state(), "list Ok(1) create Ok(())");
        println!("plugin_backend_probe_real: resident open, two pings and shutdown with exit 0 ok");
    }
}

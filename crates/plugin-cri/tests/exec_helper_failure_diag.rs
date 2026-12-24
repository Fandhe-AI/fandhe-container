//! 実 helper のコードで起動失敗を注入し、fd 2 の転送と秘密の非出力を照合する結合試験
//! （CRI-6・SUP-6・SEC-1・REPAIR-4・REPAIR-12。fd 2 の socketpair と読み手を前提にする）。
//!
//! 役割と呼び出し文脈: supervisor の bin の `main` は第 1 引数が `stream-exec` なら
//! `run_stream_exec_main` へ振り分ける。本試験の `main`（`harness = false`）は同じ分岐を持ち、自分自身を helper として
//! 再実行する。helper として動く経路（fd の整理・fd 0 の検査・引数の解釈・状態ストア・kind 6 の取得・`Result` の送信）は
//! supervisor の bin と同一で、偽の helper ではない。supervisor の実ファイルを使わないのは、
//! `cargo test -p fandhe-container-plugin-cri` が supervisor の bin を build せず位置も得られないため
//! （実ファイルを要求すると既定の集合で動かせない）。root も実コンテナも要らないので既定の集合に置く。
//!
//! 場面（具体値で固定する）:
//!
//! - A: fd 0 が socket でない helper（`InvalidArgument` になる stdio の注入）。fd 2 の診断を本番と同じ読み手
//!   （`diagnostics::spawn_reader`）が拾い、段名 `helper_channel`・errno `none` の 1 行が構造化ログへ出る。
//! - B: 存在しない pid のコンテナを本番の `SupervisorExecLauncher` で exec する。supervisor が不在なので
//!   `Unavailable` で失敗し、段名 `helper_pidfd_handover` と OS の errno（状態ディレクトリが無い `ENOENT`）の 1 行と、
//!   launcher の起動失敗の段 `started_result` の 1 行が出る（#5223）。
//! - C: 不正な引数（予約済みの stdio ビット）の helper。段名 `helper_args`・errno `none`。
//! - D: 記録の無いコンテナ ID。段名 `helper_state_get`・`NOT_FOUND`・errno `none`。
//! - E: コマンドを起動できなかった exec を本番の launcher へ返す。終了コード 127 のまま、段 `open_entrypoint` の
//!   `cri_exec_not_started` が 1 行出る。コマンド自身の 127 では 1 行も出ない。子の段の失敗は実コンテナが無いと
//!   起こせないので、この場面だけ `Result` を送る相手を試験のスレッドが演じる。
//!
//! errno は OS の errno があるときだけ数値で、状態ストア等の失敗は core の `TraitError` が errno を持たないため `none` になる
//! （残余。`docs/design/cri-streaming-server.md`）。`require_stdio_kinds`・mask の不一致の場面は kind 6 の成功（稼働中の
//! supervisor）が前提のため、ここでは起こせない（supervisor の `stream_exec_helper` が偽の取得元で段名を具体値で固定する）。
//!
//! 秘密の非出力（SEC-1）: 既知のコンテナ ID・argv・トークン風の引数・状態ルートの名前が、sink の全バイト列に
//! 部分文字列として現れないことを両場面で照合する。待ちはすべて上限つき（REPAIR-5）。Linux 以外は not applicable の 1 行を出して成功する。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("exec_helper_failure_diag: not applicable (linux only)");
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux::main()
}

// 残骸に強い 0700 の一時ディレクトリ作成（net の試験と共有。試験 crate 間でモジュールを共有できないため `#[path]`）。
#[cfg(target_os = "linux")]
#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::num::NonZeroU32;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::DirBuilderExt as _;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Command, ExitCode, Stdio};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use fandhe_container_core::exec::{ExecCgroupName, ExecChildStep};
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::ErrorCode;
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, StateStore, UpdateStateRequest,
    };
    use fandhe_container_cri::error::{CriError, CriErrorCode};
    use fandhe_container_cri::streaming::exec::{ExecLaunch, ExecStreamLauncher};
    use fandhe_container_plugin_cri::streaming::exec_launcher::diagnostics::{
        DiagTracker, spawn_reader,
    };
    use fandhe_container_plugin_cri::streaming::exec_launcher::{
        HelperCapabilities, HelperSpawner, SpawnedHelper, SupervisorExecLauncher,
        spawn_helper_command,
    };
    use fandhe_container_plugin_cri::telemetry::LineSink;
    use fandhe_container_supervisor::stream_exec::channel::{
        recv_stdio_handover, send_result, send_started,
    };
    use fandhe_container_supervisor::stream_exec::helper::{
        StreamExecArgs, is_stream_exec_invocation, run_stream_exec_main, stream_exec_command,
    };
    use fandhe_container_supervisor::stream_exec::wire::{
        ChildStatus, StdioMask, StreamExecOutcome,
    };

    use super::exclusive_dir;

    /// 既知の秘密（ログに出てはならない値。実トークンではないダミー）。
    const SENTINEL_ID: &str = "fcc4172sentinelid";
    const SENTINEL_ARGV0: &str = "/bin/fcc4172-sentinel-argv";
    const SENTINEL_TOKEN: &str = "tok4172AbCdEf0123456789";
    const SENTINEL_DIR: &str = "fcc4172-sentinel-dir";

    /// 子の終了待ちの上限。CI の試験バイナリ用 watchdog（既定 300 秒）より先に効く。
    const CHILD_WAIT: Duration = Duration::from_secs(10);
    const LAUNCH_WAIT: Duration = Duration::from_secs(30);
    const IDLE_WAIT: Duration = Duration::from_secs(10);

    struct Collect(Arc<Mutex<Vec<u8>>>);

    impl Write for Collect {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("collect lock").extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// 0700 の一時ディレクトリ（Drop で削除）。名前に既知の秘密を含め、ログへの漏れを検出できるようにする。
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            Self(exclusive_dir::create(SENTINEL_DIR).expect("create temp dir"))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn new_sink() -> (LineSink, Arc<Mutex<Vec<u8>>>) {
        let buf = Arc::new(Mutex::new(Vec::new()));
        (
            LineSink::spawn(Box::new(Collect(Arc::clone(&buf))), 256),
            buf,
        )
    }

    fn text_of(buf: &Mutex<Vec<u8>>) -> String {
        String::from_utf8(buf.lock().expect("buf lock").clone()).expect("sink output is utf8")
    }

    /// sink の全バイト列に既知の秘密が現れないことを照合する（見つかった値と全文を失敗に含める）。
    fn assert_no_secrets(scene: &str, text: &str) {
        for secret in [SENTINEL_ID, SENTINEL_ARGV0, SENTINEL_TOKEN, SENTINEL_DIR] {
            assert!(
                !text.contains(secret),
                "{scene}: secret {secret:?} leaked into the log: {text:?}"
            );
        }
    }

    fn wait_child(child: &mut std::process::Child) -> std::process::ExitStatus {
        let until = Instant::now() + CHILD_WAIT;
        loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                return status;
            }
            if Instant::now() >= until {
                let _ = child.kill();
                let _ = child.wait();
                panic!("helper did not exit within {CHILD_WAIT:?}");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// 回収済みの子の pid（存在しない pid として使う）。
    fn dead_pid() -> NonZeroU32 {
        let mut child = Command::new("/bin/true").spawn().expect("spawn /bin/true");
        let pid = child.id();
        let _ = wait_child(&mut child);
        NonZeroU32::new(pid).expect("pid is nonzero")
    }

    fn state_root(dir: &Path) -> PathBuf {
        let root = dir.join("state");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .expect("state root");
        root
    }

    fn sentinel_argv() -> Vec<String> {
        vec![SENTINEL_ARGV0.to_string(), SENTINEL_TOKEN.to_string()]
    }

    /// 場面 A: fd 0 が socket でない helper（`InvalidArgument` になる stdio）。
    fn scene_a_fd0_not_socket() -> Result<(), String> {
        let dir = TempDir::new();
        let args = StreamExecArgs::new(
            state_root(&dir.0),
            ContainerId::new(SENTINEL_ID).expect("id"),
            dead_pid(),
            Duration::from_secs(5),
            StdioMask::from_presence(false, false, false),
            sentinel_argv(),
        )
        .map_err(|e| format!("args: {e:?}"))?;
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let (diag_end, helper_err) = UnixStream::pair().map_err(|e| format!("pair: {e}"))?;
        let mut command = stream_exec_command(&exe, &args);
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(OwnedFd::from(helper_err)));
        let spawned = command.spawn();
        // 親に残る helper 側の端を閉じ、helper の終了で読み手が EOF を観測できるようにする。
        drop(command);
        let mut child = spawned.map_err(|e| format!("spawn: {e}"))?;

        let (sink, buf) = new_sink();
        let tracker = Arc::new(DiagTracker::default());
        spawn_reader(
            diag_end,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(30),
            sink.clone(),
            &tracker,
        )
        .map_err(|_| "reader did not start".to_string())?;

        let status = wait_child(&mut child);
        assert_eq!(status.code(), Some(1), "scene A: helper status {status:?}");
        assert_eq!(
            tracker.wait_idle(IDLE_WAIT),
            0,
            "scene A: reader must stop by EOF"
        );
        sink.wait_idle(IDLE_WAIT);
        let text = text_of(&buf);
        assert_eq!(
            text,
            "{\"event\":\"cri_exec_helper_diagnostic\",\"component\":\"supervisor.stream_exec\",\"code\":\"INVALID_ARGUMENT\",\"stage\":\"helper_channel\",\"errno\":\"none\"}\n",
            "scene A: sink output"
        );
        assert_no_secrets("scene A", &text);
        Ok(())
    }

    /// fd 0 に socketpair・fd 2 に診断の socketpair を渡して helper を起動し、診断の転送行を返す（場面 C・D 用）。
    /// `Result` frame は読まない（helper の終了コード 0 と、読み手の停止だけを照合する）。
    fn run_helper_with_socket(scene: &str, mut command: Command) -> Result<String, String> {
        let (plugin_end, helper_in) = UnixStream::pair().map_err(|e| format!("pair: {e}"))?;
        let (diag_end, helper_err) = UnixStream::pair().map_err(|e| format!("pair: {e}"))?;
        command
            .stdin(Stdio::from(OwnedFd::from(helper_in)))
            .stdout(Stdio::null())
            .stderr(Stdio::from(OwnedFd::from(helper_err)));
        let spawned = command.spawn();
        drop(command);
        let mut child = spawned.map_err(|e| format!("spawn: {e}"))?;
        let (sink, buf) = new_sink();
        let tracker = Arc::new(DiagTracker::default());
        spawn_reader(
            diag_end,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(30),
            sink.clone(),
            &tracker,
        )
        .map_err(|_| "reader did not start".to_string())?;
        let status = wait_child(&mut child);
        drop(plugin_end);
        assert_eq!(status.code(), Some(0), "{scene}: helper status {status:?}");
        assert_eq!(
            tracker.wait_idle(IDLE_WAIT),
            0,
            "{scene}: reader must stop by EOF"
        );
        sink.wait_idle(IDLE_WAIT);
        Ok(text_of(&buf))
    }

    /// 場面 C: 不正な引数（予約済みの stdio ビット）。helper は引数の解釈で失敗する。
    fn scene_c_invalid_args() -> Result<(), String> {
        let dir = TempDir::new();
        let args = StreamExecArgs::new(
            state_root(&dir.0),
            ContainerId::new(SENTINEL_ID).expect("id"),
            dead_pid(),
            Duration::from_secs(5),
            StdioMask::from_presence(false, false, false),
            sentinel_argv(),
        )
        .map_err(|e| format!("args: {e:?}"))?;
        // 正しい引数を生成してから `--stdio` の値だけを予約済みのビットへ差し替える。
        let mut raw = args.to_args();
        let idx = raw
            .iter()
            .position(|a| a == "--stdio")
            .ok_or("no --stdio")?;
        *raw.get_mut(idx + 1).ok_or("no stdio value")? = "8".into();
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let mut command = Command::new(&exe);
        command
            .arg("stream-exec")
            .args(raw)
            .env_clear()
            .current_dir("/");
        let text = run_helper_with_socket("scene C", command)?;
        assert_eq!(
            text,
            "{\"event\":\"cri_exec_helper_diagnostic\",\"component\":\"supervisor.stream_exec\",\"code\":\"INVALID_ARGUMENT\",\"stage\":\"helper_args\",\"errno\":\"none\"}\n",
            "scene C: sink output"
        );
        assert_no_secrets("scene C", &text);
        Ok(())
    }

    /// 場面 D: 記録の無いコンテナ ID（状態ストアは空）。helper は状態の取得で `NOT_FOUND` になる。
    fn scene_d_missing_record() -> Result<(), String> {
        let dir = TempDir::new();
        let args = StreamExecArgs::new(
            state_root(&dir.0),
            ContainerId::new(SENTINEL_ID).expect("id"),
            dead_pid(),
            Duration::from_secs(5),
            StdioMask::from_presence(false, false, false),
            sentinel_argv(),
        )
        .map_err(|e| format!("args: {e:?}"))?;
        let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let text = run_helper_with_socket("scene D", stream_exec_command(&exe, &args))?;
        assert_eq!(
            text,
            "{\"event\":\"cri_exec_helper_diagnostic\",\"component\":\"supervisor.stream_exec\",\"code\":\"NOT_FOUND\",\"stage\":\"helper_state_get\",\"errno\":\"none\"}\n",
            "scene D: sink output"
        );
        assert_no_secrets("scene D", &text);
        Ok(())
    }

    /// 本番の spawner と同じ結線で、自分自身を `stream-exec` helper として起動する。
    struct SelfSpawner;

    impl HelperSpawner for SelfSpawner {
        fn spawn(&self, args: &StreamExecArgs) -> Result<SpawnedHelper, CriError> {
            let exe = std::env::current_exe()
                .map_err(|_| CriError::failed_precondition("cannot resolve the test executable"))?;
            spawn_helper_command(stream_exec_command(&exe, args))
        }

        fn capabilities(&self) -> HelperCapabilities {
            HelperCapabilities { tty: false }
        }
    }

    /// `SENTINEL_ID` の稼働中の記録を作り、`spawner` を結線した本番の launcher と、記録の起動インスタンスを返す。
    fn launcher_with_record(
        dir: &Path,
        spawner: Arc<dyn HelperSpawner>,
        sink: &LineSink,
    ) -> Result<(SupervisorExecLauncher, Option<u64>), String> {
        let root = state_root(dir);
        let store: Arc<dyn StateStore> = Arc::new(
            FileStateStore::open(
                StateRoot::from_override(root.clone()).map_err(|e| format!("root: {e:?}"))?,
            )
            .map_err(|e| format!("open: {e:?}"))?,
        );
        let bundle = dir.join("bundle");
        std::fs::create_dir_all(bundle.join("rootfs")).map_err(|e| format!("bundle: {e}"))?;
        std::fs::write(bundle.join("config.json"), "{}").map_err(|e| format!("config: {e}"))?;
        let id = ContainerId::new(SENTINEL_ID).expect("id");
        let created = store
            .create(
                &CreateStateRequest::new(ContainerStatus::created(id.clone(), None), bundle)
                    .map_err(|e| format!("req: {e:?}"))?,
            )
            .map_err(|e| format!("create: {e:?}"))?;
        store
            .update(&UpdateStateRequest::new(
                ContainerStatus::running(id, Some(dead_pid())),
                created.revision(),
            ))
            .map_err(|e| format!("running: {e:?}"))?;

        let launcher =
            SupervisorExecLauncher::new(root, store, spawner).with_diagnostic_sink(sink.clone());
        Ok((launcher, created.instance().map(|i| i.value())))
    }

    /// 場面 B: 存在しない pid のコンテナを本番の launcher で exec する（supervisor 不在）。
    fn scene_b_dead_pid_via_launcher() -> Result<(), String> {
        let dir = TempDir::new();
        let (sink, buf) = new_sink();
        let (launcher, instance) = launcher_with_record(&dir.0, Arc::new(SelfSpawner), &sink)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("runtime: {e}"))?;
        let result = rt.block_on(async {
            tokio::time::timeout(
                LAUNCH_WAIT,
                launcher.launch(ExecLaunch {
                    container_id: SENTINEL_ID.to_string(),
                    cmd: sentinel_argv(),
                    tty: false,
                    stdin: true,
                    stdout: true,
                    stderr: true,
                    // 照合で先に拒否されると helper まで届かない（試験の意図が崩れる）ため、記録の値を渡す。
                    instance,
                }),
            )
            .await
        });
        let err = match result {
            Err(_) => return Err("scene B: launch timed out".to_string()),
            Ok(Ok(_)) => return Err("scene B: launch unexpectedly succeeded".to_string()),
            Ok(Err(e)) => e,
        };
        assert_eq!(err.code(), CriErrorCode::Unavailable, "scene B: {err:?}");
        assert_eq!(
            err.message(),
            "exec helper is unavailable",
            "scene B: message"
        );
        assert_eq!(
            launcher.wait_diagnostics_idle(IDLE_WAIT),
            0,
            "scene B: readers must stop"
        );
        assert_eq!(
            launcher.active_sessions(),
            0,
            "scene B: helper must be reclaimed"
        );
        sink.wait_idle(IDLE_WAIT);
        let text = text_of(&buf);
        let mut lines: Vec<&str> = text.lines().collect();
        // 2 行の順は読み手のスレッド次第なので並べ替えて比べる。
        lines.sort_unstable();
        // 状態ディレクトリが無く制御チャネルへ届かない: kind 6 の段の失敗が OS の errno（ENOENT = 2）つきで出る。
        // helper は `Started` より先に `Result` を返すので、launcher の段は `started_result`。
        assert_eq!(
            lines,
            [
                "{\"event\":\"cri_exec_helper_diagnostic\",\"component\":\"supervisor.stream_exec\",\"code\":\"UNAVAILABLE\",\"stage\":\"helper_pidfd_handover\",\"errno\":2}",
                "{\"event\":\"cri_exec_launch_failed\",\"stage\":\"started_result\",\"code\":\"UNAVAILABLE\"}",
            ],
            "scene B: sink lines"
        );
        assert_no_secrets("scene B", &text);
        // エラーメッセージにも秘密を含めない（CRI クライアントへ返る値）。
        assert_no_secrets("scene B error", err.message());
        Ok(())
    }

    /// `Started` の後に決まった `Result` を返す相手（helper のプロセスは回収の対象として置く `/bin/sleep`）。
    struct OutcomeSpawner(StreamExecOutcome);

    impl HelperSpawner for OutcomeSpawner {
        fn spawn(&self, args: &StreamExecArgs) -> Result<SpawnedHelper, CriError> {
            let (channel, helper_end) = UnixStream::pair().expect("pair");
            let child = Command::new("/bin/sleep")
                .arg("60")
                .stdin(Stdio::null())
                .spawn()
                .expect("spawn sleep");
            let (outcome, mask) = (self.0, args.stdio());
            std::thread::spawn(move || {
                let until = Instant::now() + CHILD_WAIT;
                let _stdio = recv_stdio_handover(&helper_end, mask, until).expect("handover");
                let cgroup = ExecCgroupName::new("exec-5875-0").expect("cgroup name");
                send_started(&helper_end, &cgroup, until).expect("started");
                send_result(&helper_end, &outcome, until).expect("result");
            });
            Ok(SpawnedHelper {
                child,
                channel,
                diagnostics: None,
            })
        }

        fn capabilities(&self) -> HelperCapabilities {
            HelperCapabilities { tty: false }
        }
    }

    /// 場面 E（REPAIR-4・SUP-6・#5875・#5879）: 段の行はコマンドを起動できなかった exec でだけ出て、終了コードは
    /// 変わらない。子が 0 で終わったときだけ 125 になり、コマンド自身の 0 は 0 のまま。
    fn scene_e_not_started_via_launcher() -> Result<(), String> {
        let not_started = StreamExecOutcome::NotStarted {
            exit: ChildStatus::Exited(127),
            step: Some(ExecChildStep::OpenEntrypoint),
            code: ErrorCode::NotFound,
        };
        let silent = StreamExecOutcome::NotStarted {
            exit: ChildStatus::Exited(0),
            step: None,
            code: ErrorCode::Internal,
        };
        for (outcome, code, want) in [
            (
                not_started,
                127,
                "{\"event\":\"cri_exec_not_started\",\"stage\":\"open_entrypoint\",\"code\":\"NOT_FOUND\",\"message\":\"the exec child could not open the entrypoint\"}\n",
            ),
            (
                silent,
                125,
                "{\"event\":\"cri_exec_not_started\",\"stage\":\"unknown\",\"code\":\"INTERNAL\",\"message\":\"the exec command did not start\"}\n",
            ),
            (StreamExecOutcome::Exited(127), 127, ""),
            (StreamExecOutcome::Exited(0), 0, ""),
        ] {
            let dir = TempDir::new();
            let (sink, buf) = new_sink();
            let (launcher, instance) =
                launcher_with_record(&dir.0, Arc::new(OutcomeSpawner(outcome)), &sink)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("runtime: {e}"))?;
            let exit = rt
                .block_on(async {
                    tokio::time::timeout(LAUNCH_WAIT, async {
                        let session = launcher
                            .launch(ExecLaunch {
                                container_id: SENTINEL_ID.to_string(),
                                cmd: sentinel_argv(),
                                tty: false,
                                stdin: false,
                                stdout: true,
                                stderr: true,
                                instance,
                            })
                            .await?;
                        session.exit.await
                    })
                    .await
                })
                .map_err(|_| "scene E: exec timed out".to_string())?;
            assert_eq!(exit.expect("exit code"), code, "scene E: {outcome:?}");
            sink.wait_idle(IDLE_WAIT);
            let text = text_of(&buf);
            assert_eq!(text, want, "scene E: {outcome:?}");
            assert_no_secrets("scene E", &text);
        }
        Ok(())
    }

    type Scene = fn() -> Result<(), String>;

    pub fn main() -> ExitCode {
        // supervisor の bin の `main` と同じ振り分け。helper として再実行されたときはここで終わる。
        let mut args = std::env::args_os().skip(1);
        let first = args.next();
        if is_stream_exec_invocation(first.as_deref()) {
            return run_stream_exec_main(args);
        }
        let mut failed = false;
        let scenes: [(&str, Scene); 5] = [
            ("fd0_not_socket", scene_a_fd0_not_socket),
            ("dead_pid_via_launcher", scene_b_dead_pid_via_launcher),
            ("invalid_args", scene_c_invalid_args),
            ("missing_record", scene_d_missing_record),
            ("not_started_via_launcher", scene_e_not_started_via_launcher),
        ];
        for (name, scene) in scenes {
            match std::panic::catch_unwind(scene) {
                Ok(Ok(())) => println!("exec_helper_failure_diag: {name} ok"),
                Ok(Err(e)) => {
                    eprintln!("exec_helper_failure_diag: {name} FAILED: {e}");
                    failed = true;
                }
                Err(_) => {
                    eprintln!("exec_helper_failure_diag: {name} FAILED: assertion panicked");
                    failed = true;
                }
            }
        }
        if failed {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        }
    }
}

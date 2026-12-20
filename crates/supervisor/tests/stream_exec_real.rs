//! stream-exec helper の本番の経路（制御チャネルの kind 6 / 7 → `run_command_with_pidfd_output_notify` → 実コマンド）を、
//! rootless の稼働中コンテナで通す実機前提の結合試験（SUP-6・SEC-1・REPAIR-5・REPAIR-12。#3760）。
//!
//! 試験プロセスが supervisor 役（`ControlServer` + `SignalSlot` + `ControlledProcess` + `StoreExecReclaimer`）と
//! plugin-cri 役（helper の起動・stdio の pipe・`send_stdio_handover`・`recv_from_helper`）を兼ねる。helper は
//! この試験バイナリ自身の再実行（第 1 引数 `stream-exec` を bin の `main` と同じ振り分けで受ける）。コンテナの起動は
//! core の `create` → `start`（`ProductionLauncher`）だけを通し、`exec-test-support` の試験専用入口は使わない。
//!
//! # 照合項目（具体値。シナリオごとの詳細は各シナリオ関数の doc）
//! - `echo`: `Started` の後に `Result(Exited(0))`。stdout は `se-stdout-line\n`、stderr は `se-stderr-line\n` と別々に一致する。
//! - `exit3`: `Result(Exited(3))`。
//! - `stdin`: 渡した stdin のバイト列（`se-stdin-payload\n`）がコマンドの stdout に戻る。
//! - `tty`（CRI-6・SUP-6・SEC-1・REPAIR-12・#4416）: `--tty` の helper の frame の順・master 経由の往復・制御端末・resize
//! - `mask_mismatch`（SUP-6・SEC-1・REPAIR-12・#4327）: helper の期待 mask と送る fd の組の食い違いが `InvalidArgument` で拒否される
//! - `stdio_kind`（同上）: fd が文字デバイス・通常ファイルのとき `helper_stdio_kind` の段で拒否される
//! - `disconnect`（接続断での停止。REPAIR-5）: `Started` の後に helper を SIGKILL すると、supervisor のガードが exec 子 cgroup
//!   を回収し、コマンドの心拍ファイルが増えなくなる。`Result` は届かず channel は EOF（`Closed`）になる。
//! - `descendant_reclaim`（子孫の回収。SUP-6・REPAIR-5・REPAIR-12・#3808）: helper の SIGKILL の後、ガードが子孫ごと回収する
//! - `signal_term`（SIGKILL 以外のシグナル。SUP-6・SEC-1・CRI-5・#4282）: `Signal(SIGTERM)` が届き `Result(Signaled(15))` が返る
//! - `requester_killed`（要求元の異常終了。SUP-6・SEC-1・REPAIR-5・#4167）: 要求元を SIGKILL すると helper が 2 秒以内に終わる
//! - `name`（SUP-6・CRI-6・SEC-1・#5215）: 名前の argv[0] `probe` はコンテナの `PATH=/` で `/probe` に解決される。ホストの
//!   `PATH` にだけある `true` と、rootfs の `/esc`（ホストの実行ファイルを指す symlink）は `NotStarted`（`open_entrypoint`・`NotFound`）
//! - `cgroup_first`（SUP-6・OCI-2・SEC-1・#5624）: worker はコンテナの cgroup に入ってから mount namespace へ入る
//! - `cgroup_removed`（同上）: 参加の準備の後に cgroup が消えていれば、参加は `FailedPrecondition` で失敗する
//! - `orphan`: supervisor（制御サーバー）が居ない状態では pidfd を受けられず `Failed(Unavailable)`。記録 pid からの縮退はしない。
//!
//! # 必要環境
//! 非 root・非特権 user namespace（AppArmor 緩和）・委譲 cgroup v2・Landlock ABI 6 以上（`healthcheck_exec_real` と同じ前提。
//! 範囲写像は使わない）。前提が欠けていれば `PRECONDITION FAILED` で終了コード 1（成功を装わない）。`harness = false` で
//! `-- --ignored` 指定時のみ動かす。各シナリオは `DelegatedCgroup::prepare` が自プロセスを退避リーフへ移すため、試験自身が
//! `systemd-run --user --scope -p Delegate=yes` の子プロセス（`--scenario`）で実行する（外側を包まない）。
//!
//! ```text
//! cargo test -p fandhe-container-supervisor --test stream_exec_real --no-run
//! <target/debug/deps/stream_exec_real-XXXX> --ignored
//! ```
//!
//! 成功時の最終行: `stream_exec_real: real stream-exec helper ran commands in a rootless container and reported exit codes, separate stdio, stdin, tty and the disconnect stop (root=false)`。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("stream_exec_real: Linux only, not applicable on this OS");
}

#[cfg(all(
    target_os = "linux",
    not(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
fn main() {
    println!("stream_exec_real: x86_64/aarch64 only, not applicable on this architecture");
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn main() -> std::process::ExitCode {
    use fandhe_container_supervisor::stream_exec::helper::{
        is_stream_exec_invocation, run_stream_exec_main,
    };
    let mut args = std::env::args_os();
    let _exe = args.next();
    let first = args.next();
    // helper はこの試験バイナリ自身の再実行として起動される。bin の main と同じ振り分け。
    if is_stream_exec_invocation(first.as_deref()) {
        return run_stream_exec_main(args);
    }
    let first = first.and_then(|a| a.into_string().ok());
    match first.as_deref() {
        Some("--container-probe") => linux::container_probe(),
        Some("--se-cmd") => {
            let mode = args.next().and_then(|a| a.into_string().ok());
            linux::se_cmd(mode.as_deref());
        }
        Some("--scenario") => {
            precondition::self_check();
            return linux::scenario_main();
        }
        Some("--ignored") => {
            precondition::self_check();
            return linux::run();
        }
        _ => {
            precondition::self_check();
            println!(
                "stream_exec_real: ignored (real-machine test; run with `-- --ignored`, see AGENTS.md)"
            );
        }
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "../../core/tests/support/reap.rs"]
mod reap;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "support/rootfs.rs"]
mod rootfs;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

/// 前提欠如（委譲 cgroup・Landlock）を `PRECONDITION FAILED` の 1 行目で報告する共有部品（REPAIR-12）。
#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "../../core/tests/support/precondition.rs"]
mod precondition;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod linux {
    use std::fs::File;
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, ExitCode, Stdio};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
    use fandhe_container_core::cgroups::CgroupLimitPlan;
    use fandhe_container_core::exec::{
        ChildSubreaper, ContainerChild, ExecCgroupJoin, ExecChildStep, IsolationPrivilege,
    };
    use fandhe_container_core::injected_files::InjectedFileSet;
    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::oci_runtime::{
        LaunchIpcMode, LaunchNetworkMode, LaunchOptions, LaunchedProcess, ProcessLauncher,
        ProductionLauncher, StartTimeouts, create, start,
    };
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::tmpfs::TmpfsMountSet;
    use fandhe_container_core::traits::{
        ContainerId, ContainerState, CreateRequest, ErrorCode, GetStateRequest, StartRequest,
        StateStore, TraitError,
    };
    use fandhe_container_supervisor::control::listener::{ControlListener, effective_uid};
    use fandhe_container_supervisor::control::observe::ControlObserver;
    use fandhe_container_supervisor::control::server::{ControlServer, ServeConfig};
    use fandhe_container_supervisor::control::target::{ControlledProcess, SignalSlot};
    use fandhe_container_supervisor::control::{
        ExecCgroupReclaimer, ExecGuardLimits, ExecGuardPool, StoreExecReclaimer,
    };
    use fandhe_container_supervisor::exec::{identify_pid1, join_cgroup, prepare_cgroup_join};
    use fandhe_container_supervisor::stream_exec::channel::{
        ChannelError, HelperMessage, StdioSend, recv_from_helper, send_signal, send_stdio_handover,
    };
    use fandhe_container_supervisor::stream_exec::helper::{StreamExecArgs, stream_exec_command};
    use fandhe_container_supervisor::stream_exec::wire::{
        ChildStatus, ExecSignal, ExitSignal, SignalAckCode, StdioMask, StreamExecOutcome,
    };

    use super::rootfs;

    /// コンテナ内の bind 先（ホストの `hostdata/` を `rw` で束ねる）。
    const DATA_DEST: &str = "/data";
    const READY_FILE: &str = "ready";
    const READY_CONTENT: &str = "READY";
    /// `beat` コマンドが追記する心拍ファイル名。
    const HEARTBEAT_FILE: &str = "se-heartbeat";
    /// `ready-sleep` コマンドが起動を知らせるファイル名（`requester_killed` 用）。
    const REQUESTER_READY_FILE: &str = "se-requester-ready";
    /// 要求元の消滅から helper の終了までの合格の上限（`docs/design/cri-streaming-server.md` の目標値。通知処理のない通常ケース）。
    const REQUESTER_KILL_BUDGET: Duration = Duration::from_secs(2);
    /// `mark` コマンドが書く証跡のファイル名（`mask_mismatch`・`stdio_kind` 用。exec が起きたかの判定）。
    const MARK_FILE: &str = "se-must-not-run";
    const MARK_CONTENT: &str = "MARK";
    /// fd 2 に出る診断行の期待値（`HelperFailure::diagnostic_line` + 改行。errno は OS 由来でないため `"none"`。#4284）。
    const DIAG_MASK_MISMATCH: &str = "{\"component\":\"supervisor.stream_exec\",\"stage\":\"helper_stdio_handover\",\"code\":\"INVALID_ARGUMENT\",\"errno\":\"none\"}\n";
    const DIAG_STDIO_KIND: &str = "{\"component\":\"supervisor.stream_exec\",\"stage\":\"helper_stdio_kind\",\"code\":\"INVALID_ARGUMENT\",\"errno\":\"none\"}\n";
    /// `spawn-descendant` が子孫の起動を知らせるファイル名（`descendant_reclaim` 用。#3808）。
    const DESCENDANT_READY_FILE: &str = "se-descendant-ready";
    /// helper を SIGKILL してから、子孫と exec 子 cgroup が消えるまでの合格の上限（#3808）。回収の待ち
    /// （本番の回収役の `RECLAIM_TIMEOUT` 2 秒）に余裕を足した値で、exec の期限（120 秒）・寿命（60 秒）より十分短い。
    const DESCENDANT_RECLAIM_BUDGET: Duration = Duration::from_secs(10);
    /// pid1 とコマンドの寿命の上限（取り残し防止。REPAIR-5）。
    const PROBE_LIFETIME: Duration = Duration::from_secs(60);

    /// 1 件の待ちの上限。`FANDHE_CONTAINER_TEST_TIMEOUT_SECS`（1..=295。未設定・不正値は 30 秒）。
    fn timeout() -> Duration {
        let secs = std::env::var("FANDHE_CONTAINER_TEST_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|s| *s >= 1)
            .map_or(30, |s| s.min(295));
        Duration::from_secs(secs)
    }

    fn timeouts() -> StartTimeouts {
        let t = timeout();
        StartTimeouts::new(t, t, t).expect("start timeouts")
    }

    // ----- コンテナ内の役 ----------------------------------------------------------------------------------

    /// pid1 の役。`/data/ready` へ `READY` を書き、親が terminate するまで待つ（寿命の上限つき）。
    pub fn container_probe() {
        let path = format!("{DATA_DEST}/{READY_FILE}");
        if std::fs::write(&path, READY_CONTENT).is_err() {
            std::process::exit(9);
        }
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
        let deadline = Instant::now() + PROBE_LIFETIME;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        std::process::exit(8);
    }

    /// exec されるコマンドの役（helper が exec する。コンテナ内で動く）。
    pub fn se_cmd(mode: Option<&str>) {
        match mode {
            Some("echo") => {
                let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
                let _ = out.write_all(b"se-stdout-line\n");
                let _ = out.flush();
                let _ = err.write_all(b"se-stderr-line\n");
                let _ = err.flush();
                std::process::exit(0);
            }
            Some("exit3") => std::process::exit(3),
            Some("mark") => {
                // exec が起きたことの証跡（stdio の種別に依らない）。拒否の場面ではこのファイルが現れないことを確かめる。
                let path = format!("{DATA_DEST}/{MARK_FILE}");
                if std::fs::write(&path, MARK_CONTENT).is_err() {
                    std::process::exit(9);
                }
                std::process::exit(0);
            }
            Some("cat") => {
                let mut data = Vec::new();
                if std::io::stdin().read_to_end(&mut data).is_err() {
                    std::process::exit(4);
                }
                let mut out = std::io::stdout();
                let _ = out.write_all(&data);
                let _ = out.flush();
                std::process::exit(0);
            }
            Some("beat") => {
                // 終わらないコマンド。止められるまで心拍を追記する（上限つき）。
                let path = format!("{DATA_DEST}/{HEARTBEAT_FILE}");
                let deadline = Instant::now() + PROBE_LIFETIME;
                while Instant::now() < deadline {
                    if let Ok(mut f) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&path)
                    {
                        let _ = f.write_all(b".");
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                std::process::exit(8);
            }
            Some("tty") => {
                // 制御端末つきの対話コマンド（tty の照合用。#4416）。stdin の行を読んで 1 行で応答する。
                use std::io::BufRead as _;
                use std::os::fd::AsFd as _;
                let stdin = std::io::stdin();
                let mut out = std::io::stdout();
                let deadline = Instant::now() + PROBE_LIFETIME;
                let mut line = String::new();
                while Instant::now() < deadline {
                    line.clear();
                    match stdin.lock().read_line(&mut line) {
                        Ok(0) | Err(_) => std::process::exit(5),
                        Ok(_) => {}
                    }
                    let reply = match line.trim_end() {
                        "ping" => "se-tty-pong".to_owned(),
                        "ident" => {
                            let fd0 = std::fs::read_link("/proc/self/fd/0")
                                .map(|p| p.display().to_string())
                                .unwrap_or_default();
                            // tty_nr は /proc/self/stat の第 7 欄（コマンド名の `)` の後の 5 番目）。
                            let tty_nr = std::fs::read_to_string("/proc/self/stat")
                                .ok()
                                .and_then(|t| {
                                    t.rsplit_once(')').and_then(|(_, rest)| {
                                        rest.split_whitespace().nth(4).map(str::to_owned)
                                    })
                                })
                                .unwrap_or_default();
                            format!("ident {fd0} tty_nr={tty_nr}")
                        }
                        "size" => {
                            match fandhe_container_core::exec::terminal_window_size_for_test(
                                stdin.as_fd(),
                            ) {
                                Ok(sz) => format!("{} {}", sz.rows(), sz.cols()),
                                Err(_) => std::process::exit(7),
                            }
                        }
                        "exit" => std::process::exit(0),
                        _ => std::process::exit(6),
                    };
                    let _ = writeln!(out, "{reply}");
                    let _ = out.flush();
                }
                std::process::exit(8);
            }
            Some("spawn-descendant") => {
                // 子孫を作って自分も終わらない（`descendant_reclaim` 用。#3808）。子孫は `PR_SET_PDEATHSIG` を継承しないため、
                // 直接のコマンドが死んでも自力では止まらない。止められるのは exec 子 cgroup の回収（`cgroup.kill`）だけである。
                // 直接のコマンドが先に終わると helper の通常の後始末が cgroup を消してしまい、ガードを試せない。
                let child = std::process::Command::new("/probe")
                    .args(["--se-cmd", "descendant-sleep"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn();
                if child.is_err() {
                    std::process::exit(10);
                }
                let path = format!("{DATA_DEST}/{DESCENDANT_READY_FILE}");
                if std::fs::write(&path, READY_CONTENT).is_err() {
                    std::process::exit(9);
                }
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644));
                let deadline = Instant::now() + PROBE_LIFETIME;
                while Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(100));
                }
                std::process::exit(8);
            }
            Some("descendant-sleep") => {
                let deadline = Instant::now() + PROBE_LIFETIME;
                while Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(100));
                }
                std::process::exit(8);
            }
            Some("ready-sleep") => {
                // 終わらないコマンド（要求元の消滅の照合用）。最初に 1 回だけ READY を書き、あとは静かに待つ。
                // 書き続けない理由: 目標の 2 秒は「消滅の時点で seccomp の通知を処理中でない」ことが条件のため。
                let path = format!("{DATA_DEST}/{REQUESTER_READY_FILE}");
                if std::fs::write(&path, READY_CONTENT).is_err() {
                    std::process::exit(9);
                }
                let deadline = Instant::now() + PROBE_LIFETIME;
                while Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(100));
                }
                std::process::exit(8);
            }
            _ => std::process::exit(2),
        }
    }

    // ----- 親側の準備 --------------------------------------------------------------------------------------

    /// 一時ディレクトリ（0700。`create_dir` で排他的に作り、drop で削除）。
    struct TempDir {
        dir: PathBuf,
    }

    impl TempDir {
        fn new() -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let dir = super::scratch_root::scratch_root("fandhe-sereal-scratch", timeout())
                .join(format!("fandhe-sereal-{}-{nanos}", std::process::id()));
            std::fs::create_dir(&dir).expect("exclusively create the work dir");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod work dir");
            Self { dir }
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// 監査レコードを捨てるだけの sink（launcher の構築に要る）。
    struct MemSink(Mutex<Vec<AuditRecord>>);

    impl AuditSink for MemSink {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(record.clone());
            Ok(())
        }
    }

    /// `cond` が真になるまで `timeout()` までポーリングする（固定 sleep に頼らない）。
    fn eventually(cond: impl Fn() -> bool) -> bool {
        let deadline = Instant::now() + timeout();
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        cond()
    }

    fn status_field(path: &str, key: &str) -> Option<String> {
        std::fs::read_to_string(path)
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_string()))
    }

    /// 呼び出しプロセスが単一スレッドに戻るのを待つ（fork の前提）。
    fn wait_single_thread() {
        assert!(
            eventually(|| status_field("/proc/self/status", "Threads:").as_deref() == Some("1")),
            "the test process must be single-threaded before a launch"
        );
    }

    fn own_euid() -> u32 {
        status_field("/proc/self/status", "Uid:")
            .and_then(|v| v.split_whitespace().nth(1).map(str::to_string))
            .and_then(|v| v.parse().ok())
            .expect("parse euid")
    }

    fn config_text(ld: &str, bind_src: &Path) -> String {
        let src = bind_src.to_str().expect("utf8 bind source");
        format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs","readonly":false}},"hostname":"fandhe-sereal",
"process":{{"user":{{"uid":0,"gid":0}},"args":["/probe","--container-probe"],
"env":["PATH=/","TERM=dumb","LD_LIBRARY_PATH={ld}"],"cwd":"/"}},
"mounts":[{{"destination":"{DATA_DEST}","type":"bind","source":"{src}","options":["bind","rw"]}}],
"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"uts"}},{{"type":"ipc"}},{{"type":"user"}}]}}}}"#
        )
    }

    // ----- シナリオ ----------------------------------------------------------------------------------------

    pub fn run() -> ExitCode {
        // 前提の確認（副作用の前に fail-closed）。
        if own_euid() == 0 {
            println!("stream_exec_real: FAILED: must run as non-root (rootless test)");
            return ExitCode::from(1);
        }
        let _landlock = crate::precondition::landlock_support();
        let _scratch_cleanup = super::scratch_root::ScratchRootCleanup;
        // `DelegatedCgroup::prepare` は自プロセスを退避リーフへ移すため、起動は専用の委譲スコープ内の子プロセスで行う。
        const SCENARIO_DEADLINE: Duration = Duration::from_secs(240);
        let exe = std::env::current_exe().expect("current exe");
        let mut child = std::process::Command::new("systemd-run")
            .args(["--user", "--scope", "--quiet", "-p", "Delegate=yes", "--"])
            .arg(&exe)
            .arg("--scenario")
            .spawn()
            .expect("spawn systemd-run for the scenario");
        let deadline = Instant::now() + SCENARIO_DEADLINE;
        let status = loop {
            if let Some(status) = child.try_wait().expect("wait scenario") {
                break status;
            }
            if Instant::now() >= deadline {
                crate::reap::reap_or_report(&mut child, crate::reap::reap_within());
                panic!("the scenario exceeded {SCENARIO_DEADLINE:?}");
            }
            std::thread::sleep(Duration::from_millis(100));
        };
        assert!(status.success(), "the scenario failed: {status}");
        println!(
            "stream_exec_real: real stream-exec helper ran commands in a rootless container and reported exit codes, separate stdio, stdin, tty and the disconnect stop (root=false)"
        );
        ExitCode::SUCCESS
    }

    /// 子プロセス（`--scenario`）の入口。専用の委譲スコープ内で実行する。
    pub fn scenario_main() -> ExitCode {
        let _landlock = crate::precondition::landlock_support();
        let delegated = crate::precondition::delegated_cgroup();
        scenario(&delegated);
        ExitCode::SUCCESS
    }

    fn scenario(delegated: &fandhe_container_core::cgroups::DelegatedCgroup) {
        let privilege = IsolationPrivilege::RootlessSingleId;
        let work = TempDir::new();
        let state_root = work.dir.join("state");
        let store = Arc::new(
            FileStateStore::open(StateRoot::from_override(state_root.clone()).expect("state root"))
                .expect("open state store"),
        );
        let id = ContainerId::new(format!("sereal{}", std::process::id())).expect("container id");

        let bundle_dir = work.dir.join("bundle");
        let hostdata = work.dir.join("hostdata");
        std::fs::create_dir(&bundle_dir).expect("create bundle");
        std::fs::create_dir(&hostdata).expect("create hostdata");
        std::fs::set_permissions(&hostdata, std::fs::Permissions::from_mode(0o700))
            .expect("chmod hostdata");
        let ld = rootfs::make_rootfs(&bundle_dir.join("rootfs"), rootfs::ProcDir::Create);
        // `name` のシナリオ用: rootfs の `/esc` はホストの実行ファイル（絶対パス）を指す。
        let host_exe = std::env::current_exe().expect("current exe");
        std::os::unix::fs::symlink(&host_exe, bundle_dir.join("rootfs").join("esc"))
            .expect("symlink /esc");
        std::fs::write(bundle_dir.join("config.json"), config_text(&ld, &hostdata))
            .expect("write config.json");

        let recorder = OpRecorder::new();
        let create_req =
            CreateRequest::new(id.clone(), bundle_dir.clone()).expect("absolute bundle");
        create(&*store, &recorder, &create_req).expect("create");

        // 本番と同じ cgroup の連鎖。配置が状態記録へ載らないと exec が拒否する。
        let observed = store
            .get(&GetStateRequest::new(id.clone()))
            .expect("get created state");
        let (container_cgroup, _first_join, _rec, _report) = delegated
            .record_scope(&*store, &observed)
            .and_then(|r| r.create_cgroup())
            .and_then(|p| p.apply_limits(&recorder, &CgroupLimitPlan::for_privilege(privilege)))
            .and_then(|l| l.into_join())
            .unwrap_or_else(|e| panic!("cgroup start chain failed: {e:?}"))
            .into_parts();
        let container_cgroup = Arc::new(container_cgroup);

        let launcher: Arc<dyn ProcessLauncher> = {
            let mut tmpfs = TmpfsMountSet::new();
            tmpfs.ensure_default_dev_shm().expect("default dev shm");
            let options = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
                .expect("launch options")
                .with_network(LaunchNetworkMode::Loopback);
            let cgroup = Arc::clone(&container_cgroup);
            Arc::new(
                ProductionLauncher::builder()
                    .privilege(privilege)
                    .audit_sink(Arc::new(MemSink(Mutex::new(Vec::new()))))
                    .cgroup_join_source(move || cgroup.join_hook())
                    .launch_options(options)
                    .build()
                    .expect("build launcher"),
            )
        };

        // 後始末は成否に関わらず行う（panic でも cgroup・一時領域を残さない）。
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            verify(&store, &recorder, &id, &launcher, &hostdata, &state_root)
        }));
        let removed = delegated.remove_child(&container_cgroup);
        let prepared = result.unwrap_or_else(|p| std::panic::resume_unwind(p));
        removed.expect("remove container cgroup");
        // cgroup_removed: 参加の準備の後に cgroup が消えたら、参加は失敗する（worker は namespace に入らず終わる）。
        let err = join_cgroup(prepared).expect_err("the container cgroup is gone");
        assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{err:?}");
        println!(
            "stream_exec_real: scenario=cgroup_removed joining the removed container cgroup was refused with FailedPrecondition"
        );
        drop(work);
    }

    /// helper を 1 回起動した結果（plugin-cri 役が持つ端）。
    struct Spawned {
        child: Child,
        plugin: UnixStream,
        stdout: File,
        stderr: File,
        /// helper 自身の fd 2（診断行）。`HelperStderr::Piped` のときだけ取り込む。
        helper_stderr: Option<File>,
    }

    /// helper 自身の fd 2 の扱い。
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum HelperStderr {
        Inherit,
        Piped,
        /// AF_UNIX の socketpair の片端。診断行（`emit_diagnostic_line_to`）は出力先が AF_UNIX の socket のときだけ書かれ、
        /// pipe では捨てられる（`NotUnixSocket`）ため、起動失敗の行を読むにはこれを使う。
        Socket,
    }

    /// 1 回の exec の結果。
    struct Finished {
        started: bool,
        /// `Result` より前に届いた `Spawned` の pid（#4316）。
        spawned: Option<u32>,
        outcome: StreamExecOutcome,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
    }

    /// 起動に必要な固定の文脈。
    #[derive(Clone)]
    struct Ctx {
        exe: PathBuf,
        state_root: PathBuf,
        id: ContainerId,
        pid: std::num::NonZeroU32,
        /// コマンドの argv[0]（既定は `/probe`）。
        argv0: &'static str,
    }

    /// helper を起動し、stdio の fd を渡す（`stdin` が `Some` なら、そのバイト列を書いて閉じた pipe の読み端を渡す）。
    fn spawn_exec(
        ctx: &Ctx,
        mode: &str,
        stdin: Option<&[u8]>,
        timeout_ms: u64,
        helper_stderr: HelperStderr,
    ) -> Spawned {
        let (stdout_r, stdout_w) = std::io::pipe().expect("stdout pipe");
        let (stderr_r, stderr_w) = std::io::pipe().expect("stderr pipe");
        let stdin_r = stdin.map(|data| {
            let (r, mut w) = std::io::pipe().expect("stdin pipe");
            w.write_all(data).expect("write stdin payload");
            drop(w);
            OwnedFd::from(r)
        });
        let (stdout_w, stderr_w) = (OwnedFd::from(stdout_w), OwnedFd::from(stderr_w));
        let mask = StdioMask::from_presence(stdin_r.is_some(), true, true);
        let raw = spawn_with(
            ctx,
            mode,
            timeout_ms,
            mask,
            &StdioSend {
                stdin: stdin_r.as_ref().map(AsFd::as_fd),
                stdout: Some(stdout_w.as_fd()),
                stderr: Some(stderr_w.as_fd()),
            },
            helper_stderr,
        );
        // 送り側の複製は閉じる（コマンドが持つ書き込み端だけが残り、終了で EOF になる）。
        drop((stdout_w, stderr_w, stdin_r));
        Spawned {
            child: raw.child,
            plugin: raw.plugin,
            stdout: File::from(OwnedFd::from(stdout_r)),
            stderr: File::from(OwnedFd::from(stderr_r)),
            helper_stderr: raw.helper_stderr,
        }
    }

    /// helper の起動と stdio の受け渡しだけの結果（fd の保持は呼び出し側）。
    struct RawSpawned {
        child: Child,
        plugin: UnixStream,
        helper_stderr: Option<File>,
    }

    /// helper を起動し、`send` の fd を渡す。helper へ引数で渡す期待 mask（`expected`）と `send` の mask を
    /// 別々に決められるので、mask 不一致・fd 種別の不正といった拒否の経路を作れる（SUP-6・REPAIR-12・#4327）。
    fn spawn_with(
        ctx: &Ctx,
        mode: &str,
        timeout_ms: u64,
        expected: StdioMask,
        send: &StdioSend<'_>,
        helper_stderr: HelperStderr,
    ) -> RawSpawned {
        let args = StreamExecArgs::new(
            ctx.state_root.clone(),
            ctx.id.clone(),
            ctx.pid,
            Duration::from_millis(timeout_ms),
            expected,
            vec![ctx.argv0.into(), "--se-cmd".into(), mode.into()],
        )
        .expect("stream-exec args");
        spawn_args(ctx, &args, send, helper_stderr)
    }

    /// 組み立て済みの引数で helper を起動し、`send` の fd を渡す（`spawn_with` と tty の試験の共通部）。
    fn spawn_args(
        ctx: &Ctx,
        args: &StreamExecArgs,
        send: &StdioSend<'_>,
        helper_stderr: HelperStderr,
    ) -> RawSpawned {
        let (plugin, helper_end) = UnixStream::pair().expect("socketpair");
        let mut command = stream_exec_command(&ctx.exe, args);
        let mut diag_parent: Option<UnixStream> = None;
        command
            .stdin(Stdio::from(OwnedFd::from(helper_end)))
            .stdout(Stdio::null());
        match helper_stderr {
            HelperStderr::Inherit => command.stderr(Stdio::inherit()),
            HelperStderr::Piped => command.stderr(Stdio::piped()),
            HelperStderr::Socket => {
                let (parent, child_end) = UnixStream::pair().expect("diagnostic socketpair");
                diag_parent = Some(parent);
                command.stderr(Stdio::from(OwnedFd::from(child_end)))
            }
        };
        let mut child = command.spawn().expect("spawn the stream-exec helper");
        // `command` が持つ子側の端は親に残さない（helper の終了で EOF になるように）。
        drop(command);
        let helper_stderr = child
            .stderr
            .take()
            .map(|e| File::from(OwnedFd::from(e)))
            .or_else(|| diag_parent.map(|s| File::from(OwnedFd::from(s))));
        send_stdio_handover(&plugin, send, Instant::now() + timeout())
            .expect("send the stdio handover");
        RawSpawned {
            child,
            plugin,
            helper_stderr,
        }
    }

    /// `Result` まで受け、helper の終了（コード 0）と出力を回収する。
    fn finish(mut sp: Spawned) -> Finished {
        let mut started = false;
        let mut spawned: Option<u32> = None;
        let outcome = loop {
            match recv_from_helper(&sp.plugin, Instant::now() + timeout()) {
                Ok(HelperMessage::Started(_)) => started = true,
                Ok(HelperMessage::Spawned { pid }) => {
                    assert!(started, "Spawned must follow Started");
                    assert!(spawned.replace(pid.get()).is_none(), "Spawned at most once");
                }
                Ok(HelperMessage::Result(o)) => break o,
                Ok(HelperMessage::PtyMaster(_)) => panic!("unexpected PtyMaster without a tty"),
                Ok(HelperMessage::SignalAck { .. }) => panic!("unexpected SignalAck"),
                Err(e) => panic!("channel failed before the result: {e:?}"),
            }
        };
        let status = wait_child(&mut sp.child);
        assert_eq!(status, Some(0), "the helper must exit with 0");
        // 子孫が書き込み端を持ち続けても無期限に EOF を待たない（REPAIR-5・#3760）。
        let deadline = Instant::now() + timeout();
        let stdout = read_to_end_bounded(sp.stdout.try_clone().expect("clone stdout"), deadline);
        let stderr = read_to_end_bounded(sp.stderr.try_clone().expect("clone stderr"), deadline);
        Finished {
            started,
            spawned,
            outcome,
            stdout,
            stderr,
        }
    }

    /// pipe の読み取りを別スレッドで行い、絶対期限までに EOF が来なければ panic する（REPAIR-5）。
    fn read_to_end_bounded(mut f: File, deadline: Instant) -> Vec<u8> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let r = f.read_to_end(&mut buf).map(|_| buf);
            let _ = tx.send(r);
        });
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(Ok(buf)) => buf,
            Ok(Err(e)) => panic!("read pipe failed: {e}"),
            Err(_) => panic!("pipe did not reach EOF before the deadline"),
        }
    }

    fn wait_child(child: &mut Child) -> Option<i32> {
        let deadline = Instant::now() + timeout();
        loop {
            if let Some(status) = child.try_wait().expect("wait helper") {
                return status.code();
            }
            if Instant::now() >= deadline {
                crate::reap::reap_or_report(child, crate::reap::reap_within());
                panic!("the helper did not exit in time");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn verify(
        store: &Arc<FileStateStore>,
        recorder: &OpRecorder,
        id: &ContainerId,
        launcher: &Arc<dyn ProcessLauncher>,
        hostdata: &Path,
        state_root: &Path,
    ) -> ExecCgroupJoin {
        wait_single_thread();
        let started = start(
            &**store,
            recorder,
            launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        assert_eq!(started.record().status().state(), ContainerState::Running);
        let (record, process) = started.into_parts();
        // コンテナが動いている間に参加の準備だけを済ませ、cgroup が消えた後の参加（`cgroup_removed`）に使う。
        let prepared = identify_pid1(&record)
            .and_then(|target| prepare_cgroup_join(&target))
            .expect("prepare the cgroup join");

        // supervisor 役: 制御チャネルのサーバーとガードを、起動後（単一スレッドの launch の後）に立てる。
        let slot = SignalSlot::new();
        let controlled = ControlledProcess::new(process, slot.clone());
        let listener = ControlListener::bind(state_root, id).expect("bind the control socket");
        let observer = Arc::new(ControlObserver::new(None, None));
        let dyn_store: Arc<dyn StateStore> = store.clone();
        let reclaimer: Arc<dyn ExecCgroupReclaimer> =
            Arc::new(StoreExecReclaimer::new(dyn_store, id.clone()));
        let pool = ExecGuardPool::new(reclaimer, Arc::clone(&observer), ExecGuardLimits::default());
        let server = ControlServer::spawn_with_exec_guard(
            listener.try_clone_listener().expect("clone the listener"),
            slot,
            effective_uid().expect("euid"),
            ServeConfig::default(),
            observer,
            Some(pool),
        )
        .expect("spawn the control server");

        let ctx = Ctx {
            exe: std::env::current_exe().expect("current exe"),
            state_root: state_root.to_path_buf(),
            id: id.clone(),
            pid,
            argv0: "/probe",
        };
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let ready = hostdata.join(READY_FILE);
            assert!(
                eventually(|| std::fs::read_to_string(&ready).is_ok_and(|s| s == READY_CONTENT)),
                "the container probe must report READY"
            );
            scenarios(&ctx, hostdata, server, listener);
        }));
        // helper を SIGKILL した disconnect の後、孤児化した exec worker とコマンドのゾンビは、この試験プロセス
        // （launch が立てた child subreaper）へ再親付けされる。回収しないと pid namespace の teardown が完了せず
        // pid1 の terminate が期限切れになるので、pid1 以外の子を先に回収する。
        reap_reparented_orphans(pid.get());
        let terminated = controlled.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "stream_exec_real: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{}", pid.get())).exists()),
            "/proc/{} must disappear after terminate",
            pid.get()
        );
        prepared
    }

    /// `/proc/<pid>/stat` の (状態, 開始時刻)。comm に `)` が入りうるため最後の `)` 以降を読む。外部入力なので失敗は `None`。
    fn proc_state_and_start(pid: u32) -> Option<(char, u64)> {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        let rest = stat.get(stat.rfind(')')? + 1..)?;
        let mut fields = rest.split_whitespace();
        let state = fields.next()?.chars().next()?;
        // rest の先頭は 3 番目のフィールド（state）。開始時刻は 22 番目なので state の後 19 個目。
        let start = fields.nth(18)?.parse::<u64>().ok()?;
        Some((state, start))
    }

    /// cmdline（NUL 区切り）が `argv` に完全一致し、ゾンビ・死亡でない生きたプロセスの (pid, 開始時刻)。
    fn live_pids_with_argv(argv: &[&str]) -> Vec<(u32, u64)> {
        let mut want = Vec::new();
        for a in argv {
            want.extend_from_slice(a.as_bytes());
            want.push(0);
        }
        let mut found = Vec::new();
        let Ok(dir) = std::fs::read_dir("/proc") else {
            return found;
        };
        for e in dir.flatten() {
            let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            let Ok(cmdline) = std::fs::read(format!("/proc/{pid}/cmdline")) else {
                continue;
            };
            if cmdline != want {
                continue;
            }
            if let Some((state, start)) = proc_state_and_start(pid)
                && state != 'Z'
                && state != 'X'
            {
                found.push((pid, start));
            }
        }
        found
    }

    /// 記録した (pid, 開始時刻) のプロセスが消えている（stat が無い・ゾンビ・死亡・開始時刻が違う＝pid の再利用）か。
    fn is_gone(pid: u32, starttime: u64) -> bool {
        match proc_state_and_start(pid) {
            None => true,
            Some((state, start)) => state == 'Z' || state == 'X' || start != starttime,
        }
    }

    /// 試験プロセス（child subreaper）へ再親付けされた pid1 以外の子（孤児化した exec worker・コマンド）を回収する。
    ///
    /// 本番では helper の孤児は plugin-cri 側（subreaper ではない）の外で init が回収するが、本試験は plugin-cri 役と
    /// supervisor 役を兼ねるため自分で回収する。pid 指定の `waitpid(WNOHANG)` だけを使い（core の `ContainerChild`）、
    /// 期限内に終わらない子は SIGKILL して回収する（REPAIR-5）。
    fn reap_reparented_orphans(pid1: u32) {
        let Ok(proof) = ChildSubreaper::enable() else {
            return;
        };
        let mut pids = Vec::new();
        if let Ok(tasks) = std::fs::read_dir("/proc/self/task") {
            for t in tasks.flatten() {
                if let Ok(s) = std::fs::read_to_string(t.path().join("children")) {
                    pids.extend(s.split_whitespace().filter_map(|v| v.parse::<u32>().ok()));
                }
            }
        }
        for pid in pids.into_iter().filter(|p| *p != pid1) {
            if let Some(nz) = std::num::NonZeroU32::new(pid) {
                let _ = ContainerChild::adopt_reparented(nz, &proof)
                    .wait_timeout(Duration::from_secs(5));
            }
        }
    }

    /// requester_killed: 要求元（channel の端を持つ偽のプロセス）を SIGKILL すると、helper が 2 秒以内に終わり
    /// コマンドも残らない（SUP-6・SEC-1・REPAIR-5・#4167）。exec の期限は 120 秒で、期限・`hold_grace` による終了とは区別される。
    ///
    /// 終わらないコマンド（`ready-sleep`）を実行し、要求元（channel の端を持つ偽の `/bin/sleep`）を SIGKILL してから helper が
    /// 終わるまでを測る。2 秒以内（設計 doc の目標値）・終了コード 1（`Result` を送る相手が居ない）・fd 2 の診断行・コマンドが
    /// `/proc` に残らないことを具体値で照合する。
    fn requester_killed(ctx: &Ctx, hostdata: &Path) {
        const HELPER_TIMEOUT_MS: u64 = 120_000;
        let sp = spawn_exec(
            ctx,
            "ready-sleep",
            None,
            HELPER_TIMEOUT_MS,
            HelperStderr::Piped,
        );
        let first = recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("started");
        assert!(matches!(first, HelperMessage::Started(_)), "{first:?}");
        let ready = hostdata.join(REQUESTER_READY_FILE);
        assert!(
            eventually(|| std::fs::read_to_string(&ready).is_ok_and(|s| s == READY_CONTENT)),
            "the ready-sleep command must have started"
        );
        // 偽の要求元は channel の端の複製を stdin に持つ。試験側の端を drop した後は、これが最後の端になる。
        // 試験側に端が 1 本でも残ると POLLHUP が立たず、期限（120 秒）の経路に落ちて検知を照合できない。
        let mut requester = {
            let held = sp.plugin.try_clone().expect("clone the channel end");
            let mut c = std::process::Command::new("/bin/sleep");
            c.arg("120")
                .stdin(Stdio::from(OwnedFd::from(held)))
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            c.spawn().expect("spawn the fake requester")
        };
        let Spawned {
            mut child,
            plugin,
            helper_stderr,
            ..
        } = sp;
        drop(plugin);
        // 誤検知しないこと: 要求元が生きている間は helper もコマンドも動き続ける。
        std::thread::sleep(Duration::from_millis(1000));
        assert!(
            child.try_wait().expect("poll helper").is_none(),
            "the helper must keep running while the requester is alive"
        );
        let argv = ["/probe", "--se-cmd", "ready-sleep"];
        let cmds = live_pids_with_argv(&argv);
        assert_eq!(
            cmds.len(),
            1,
            "exactly one live ready-sleep command: {cmds:?}"
        );
        let (cmd_pid, cmd_start) = cmds[0];

        let t0 = Instant::now();
        requester.kill().expect("kill the requester");
        let (elapsed, status) = loop {
            if let Some(status) = child.try_wait().expect("poll helper") {
                break (t0.elapsed(), status);
            }
            if t0.elapsed() >= Duration::from_secs(15) {
                crate::reap::reap_or_report(&mut child, crate::reap::reap_within());
                crate::reap::reap_or_report(&mut requester, crate::reap::reap_within());
                panic!("the helper did not exit within 15s after the requester was killed");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        crate::reap::reap_or_report(&mut requester, crate::reap::reap_within());
        assert!(
            elapsed <= REQUESTER_KILL_BUDGET,
            "the helper took {elapsed:?} to exit after the requester was killed (budget {REQUESTER_KILL_BUDGET:?})"
        );
        assert_eq!(
            status.code(),
            Some(1),
            "the helper exits 1 when the requester is gone"
        );
        // 診断行（期限切れの経路と区別する）。
        let diag = read_to_end_bounded(
            helper_stderr.expect("helper stderr was piped"),
            Instant::now() + timeout(),
        );
        let diag = String::from_utf8_lossy(&diag);
        assert!(
            diag.contains(
                r#"{"code":"unavailable","message":"stream-exec requester went away; exec cancelled"}"#
            ),
            "the cancel diagnostic line is missing: {diag}"
        );
        // helper は cgroup の回収を終えてから終わるため、終了の直後に 1 回だけ厳密に確かめる。
        assert!(
            is_gone(cmd_pid, cmd_start),
            "the exec command (pid {cmd_pid}) must be gone once the helper has exited"
        );
        assert_eq!(
            live_pids_with_argv(&argv),
            Vec::<(u32, u64)>::new(),
            "no ready-sleep command may remain"
        );
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        println!(
            "stream_exec_real: info requester_kill_elapsed_ms={} budget_ms={} helper_timeout_ms={HELPER_TIMEOUT_MS} kernel={kernel}",
            elapsed.as_millis(),
            REQUESTER_KILL_BUDGET.as_millis()
        );
        println!(
            "stream_exec_real: scenario=requester_killed helper exited within 2s after the requester was killed and no exec process remained"
        );
    }

    /// descendant_reclaim: コマンドが作った子孫（`PR_SET_PDEATHSIG` が届かない）を、helper の SIGKILL の後に生きている
    /// supervisor のガードが `exec-*` 子 cgroup ごと回収する（SUP-6・REPAIR-5・REPAIR-12・#3808）。
    /// `disconnect` は直接のコマンドの停止しか見ておらず、それは PDEATHSIG でも止まるため、ガードが効いた証拠にならない。
    /// 子孫の host pid・`exec-*` の実在と所属を確かめてから helper を殺し、期限内に子孫と cgroup が消えることを照合する。
    ///
    /// コマンド（`spawn-descendant`）が子孫（`descendant-sleep`。`PR_SET_PDEATHSIG` を継承しない）を作って終わらない状態で、
    /// `Started` の名前が `exec-<helper の pid>-0` で、コマンドと子孫が host の `/proc` で同じ `exec-*` 子 cgroup に居て
    /// `cgroup.procs` に両方が載り、子孫の `PPid` がコマンドであることを確かめる。helper を SIGKILL すると、10 秒以内に子孫・
    /// コマンドが消え（ゾンビ・開始時刻違いも「消えた」）`exec-*` ディレクトリも無くなる。経過 ms は情報行
    /// `descendant_reclaim_ms=` に出す。対象外: `fandhe-container exec` の実バイナリ（`systemd-run` での再実行と内側の CLI）を
    /// SIGKILL する通し（CLI と supervisor の実バイナリの組。人間担当）。
    fn descendant_reclaim(ctx: &Ctx, hostdata: &Path) {
        // 期限による回収・PDEATHSIG と区別するため、exec の期限は長めに取る。
        const HELPER_TIMEOUT_MS: u64 = 120_000;
        let mut sp = spawn_exec(
            ctx,
            "spawn-descendant",
            None,
            HELPER_TIMEOUT_MS,
            HelperStderr::Inherit,
        );
        let first = recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("started");
        let HelperMessage::Started(name) = first else {
            panic!("the first message must be Started: {first:?}");
        };
        // 名前は helper プロセス自身の pid と連番から作られる（所有の照合と同じ形式。#3808）。
        let want_name = format!("exec-{}-0", sp.child.id());
        assert_eq!(name.as_str(), want_name, "the exec cgroup name");
        let ready = hostdata.join(DESCENDANT_READY_FILE);
        assert!(
            eventually(|| std::fs::read_to_string(&ready).is_ok_and(|s| s == READY_CONTENT)),
            "the spawn-descendant command must have started its descendant"
        );
        let cmd_argv = ["/probe", "--se-cmd", "spawn-descendant"];
        let desc_argv = ["/probe", "--se-cmd", "descendant-sleep"];
        let cmds = live_pids_with_argv(&cmd_argv);
        assert_eq!(cmds.len(), 1, "exactly one live command: {cmds:?}");
        let descs = live_pids_with_argv(&desc_argv);
        assert_eq!(descs.len(), 1, "exactly one live descendant: {descs:?}");
        let (cmd_pid, cmd_start) = cmds[0];
        let (desc_pid, desc_start) = descs[0];
        // 子孫の親は直接のコマンド。
        assert_eq!(
            status_field(&format!("/proc/{desc_pid}/status"), "PPid:"),
            Some(cmd_pid.to_string()),
            "the descendant's parent must be the command"
        );
        // 両方が同じ `exec-*` 子 cgroup に居る（cgroup v2 の `0::<path>`。host の /proc は host の cgroup 名前空間で読む）。
        let cg_path = |pid: u32| -> String {
            let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap_or_default();
            text.lines()
                .find_map(|l| l.strip_prefix("0::"))
                .unwrap_or_default()
                .to_owned()
        };
        let cmd_cg = cg_path(cmd_pid);
        assert_eq!(
            cg_path(desc_pid),
            cmd_cg,
            "command and descendant share a cgroup"
        );
        assert_eq!(
            cmd_cg.rsplit('/').next(),
            Some(want_name.as_str()),
            "the cgroup leaf must be the notified exec child: {cmd_cg}"
        );
        let cg_dir = Path::new("/sys/fs/cgroup").join(cmd_cg.trim_start_matches('/'));
        let procs = std::fs::read_to_string(cg_dir.join("cgroup.procs")).unwrap_or_default();
        let members: Vec<u32> = procs
            .split_whitespace()
            .filter_map(|v| v.parse().ok())
            .collect();
        assert!(
            members.contains(&cmd_pid) && members.contains(&desc_pid),
            "cgroup.procs must list the command {cmd_pid} and the descendant {desc_pid}: {members:?}"
        );

        let t0 = Instant::now();
        sp.child.kill().expect("kill the helper");
        crate::reap::reap_or_report(&mut sp.child, crate::reap::reap_within());
        // 死ぬ前に送られた `Spawned` が残っていることがある。読み捨ててから EOF と結果が無いことを確かめる（#4316）。
        let err = loop {
            match recv_from_helper(&sp.plugin, Instant::now() + timeout()) {
                Ok(HelperMessage::Spawned { .. }) => {}
                Ok(other) => panic!("unexpected {other:?} after the helper died"),
                Err(e) => break e,
            }
        };
        assert_eq!(err, ChannelError::Closed, "no result after the helper died");
        // 子孫はコンテナの pid 1（子を回収しない）へ付け替わりゾンビで残りうるため、`/proc/<pid>` の消滅ではなく
        // 「stat が無い・開始時刻が違う・Z / X」で判定する（`is_gone`）。cgroup は削除までを見る。
        let done = loop {
            let gone =
                is_gone(cmd_pid, cmd_start) && is_gone(desc_pid, desc_start) && !cg_dir.exists();
            if gone {
                break t0.elapsed();
            }
            assert!(
                t0.elapsed() < DESCENDANT_RECLAIM_BUDGET,
                "the guard did not reclaim within {DESCENDANT_RECLAIM_BUDGET:?}: command gone={} descendant gone={} cgroup exists={}",
                is_gone(cmd_pid, cmd_start),
                is_gone(desc_pid, desc_start),
                cg_dir.exists()
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        println!(
            "stream_exec_real: info descendant_reclaim_ms={} budget_ms={}",
            done.as_millis(),
            DESCENDANT_RECLAIM_BUDGET.as_millis()
        );
        println!(
            "stream_exec_real: scenario=descendant_reclaim descendant and exec cgroup were gone after the helper was killed"
        );
    }

    /// signal_term: `Signal(SIGTERM)` がコマンド本体へ届き、`SignalAck(delivered)` の後に `Result(Signaled(15))` が返る
    /// （SUP-6・SEC-1・CRI-5・#4282）。コマンドは `/proc` に残らず、helper は終了コード 0 で終わる。
    ///
    /// 終わらないコマンド（`ready-sleep`）が起動した後に `Signal(SIGTERM)` を送ると、`SignalAck(delivered, 15)` の後に
    /// `Result(Signaled(15))` が返る。
    fn signal_term(ctx: &Ctx, hostdata: &Path) {
        let ready = hostdata.join(REQUESTER_READY_FILE);
        let _ = std::fs::remove_file(&ready);
        let mut sp = spawn_exec(ctx, "ready-sleep", None, 60_000, HelperStderr::Inherit);
        let first = recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("started");
        assert!(matches!(first, HelperMessage::Started(_)), "{first:?}");
        assert!(
            eventually(|| std::fs::read_to_string(&ready).is_ok_and(|s| s == READY_CONTENT)),
            "the ready-sleep command must have started"
        );
        let argv = ["/probe", "--se-cmd", "ready-sleep"];
        let cmds = live_pids_with_argv(&argv);
        assert_eq!(
            cmds.len(),
            1,
            "exactly one live ready-sleep command: {cmds:?}"
        );
        let (cmd_pid, cmd_start) = cmds[0];
        let term = ExecSignal::new(15).expect("SIGTERM is allowed");
        send_signal(&sp.plugin, term, Instant::now() + timeout()).expect("send the signal");
        // `Spawned`（コマンドのホスト側 pid）は `SignalAck` より前に 1 回だけ届き、`/proc` で特定した実コマンドの pid と一致する（#4316）。
        let mut spawned: Option<u32> = None;
        loop {
            match recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("signal ack") {
                HelperMessage::Spawned { pid } => {
                    assert!(spawned.replace(pid.get()).is_none(), "Spawned at most once");
                }
                HelperMessage::SignalAck { signal, code } => {
                    assert_eq!(signal.get(), 15);
                    assert_eq!(code, SignalAckCode::Delivered);
                    break;
                }
                other => panic!("expected Spawned or SignalAck, got {other:?}"),
            }
        }
        assert_eq!(
            spawned,
            Some(cmd_pid),
            "Spawned must carry the real command pid and precede the SignalAck"
        );
        match recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("result") {
            HelperMessage::Result(o) => assert_eq!(
                o,
                StreamExecOutcome::Signaled(ExitSignal::new(15).expect("15"))
            ),
            other => panic!("expected Result, got {other:?}"),
        }
        assert_eq!(wait_child(&mut sp.child), Some(0), "the helper must exit 0");
        assert!(
            is_gone(cmd_pid, cmd_start),
            "the exec command (pid {cmd_pid}) must be gone"
        );
        assert_eq!(
            live_pids_with_argv(&argv),
            Vec::<(u32, u64)>::new(),
            "no ready-sleep command may remain"
        );
        let _ = std::fs::remove_file(&ready);
        println!(
            "stream_exec_real: scenario=signal_term SIGTERM reached the command, spawned pid matched, acked delivered, and the result was signaled 15"
        );
    }

    /// master の複製を読み続け、読んだバイト列を共有バッファへ積む（別スレッド。slave が閉じれば `EIO` で終わる）。
    fn pump_master(master: &fandhe_container_core::exec::PtyMaster) -> Arc<Mutex<Vec<u8>>> {
        let dup = master.as_fd().try_clone_to_owned().expect("dup the master");
        let mut file = File::from(dup);
        let buf = Arc::new(Mutex::new(Vec::new()));
        let shared = Arc::clone(&buf);
        std::thread::spawn(move || {
            let mut chunk = [0u8; 512];
            while let Ok(n) = file.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend_from_slice(&chunk[..n]);
            }
        });
        buf
    }

    /// 共有バッファが `needle` を含むまで待つ（期限つき）。含んだ時点の全内容を返す。
    fn wait_for(buf: &Arc<Mutex<Vec<u8>>>, needle: &str) -> String {
        let deadline = Instant::now() + timeout();
        loop {
            let text = String::from_utf8_lossy(
                &buf.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner),
            )
            .into_owned();
            if text.contains(needle) {
                return text;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {needle:?}; got {text:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// tty: `--tty` の helper が `Started`・`PtyMaster`・`Spawned` の順に返し、master 経由の往復・制御端末・resize が効く
    /// （CRI-6・SUP-6・SEC-1・#4416）。
    ///
    /// 最初の 3 frame は `Started`・`PtyMaster`・`Spawned`（pid > 0）の順。受け取った master へ書いた行がコンテナ内のコマンドへ
    /// 届いて応答が返る（canonical モードの echo と `ONLCR` により `se-tty-pong\r\n`）。コマンドの fd 0 は `/dev/pts/N`（コンテナの
    /// devpts）で制御端末（`tty_nr` が 0 でない）を持つ。master を `TIOCSWINSZ` で 30 行 100 列に resize すると、コマンドの
    /// 端末サイズの読み取り（`stty size` と同じ形式 `<rows> <cols>`）が `30 100` になる。`stty size` の代わりにコマンド自身が
    /// `TIOCGWINSZ` を読む理由: 最小 rootfs に `stty` もシェルも無く、ホストの `stty`（uutils）は共有ライブラリを引くため
    /// コピーが不安定なため（試験専用入口 `terminal_window_size_for_test`）。終了は `exit` 行で `Result(Exited(0))`。
    fn tty(ctx: &Ctx) {
        use fandhe_container_core::exec::WindowSize;
        let args = StreamExecArgs::new(
            ctx.state_root.clone(),
            ctx.id.clone(),
            ctx.pid,
            Duration::from_millis(60_000),
            StdioMask::from_presence(false, false, false),
            vec!["/probe".into(), "--se-cmd".into(), "tty".into()],
        )
        .expect("stream-exec args")
        .with_tty()
        .expect("tty args");
        let mut sp = spawn_args(ctx, &args, &StdioSend::default(), HelperStderr::Inherit);
        let first = recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("started");
        assert!(matches!(first, HelperMessage::Started(_)), "{first:?}");
        let second = recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("pty master");
        let HelperMessage::PtyMaster(master) = second else {
            panic!("PtyMaster must follow Started, got {second:?}");
        };
        let third = recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("spawned");
        let HelperMessage::Spawned { pid } = third else {
            panic!("Spawned must follow PtyMaster, got {third:?}");
        };
        assert!(pid.get() > 0);
        let buf = pump_master(&master);
        let mut writer = File::from(master.as_fd().try_clone_to_owned().expect("dup master"));
        // 往復: canonical モードの echo と ONLCR で応答は `\r\n` で終わる。
        writer.write_all(b"ping\n").expect("write ping");
        wait_for(&buf, "se-tty-pong\r\n");
        // 制御端末: fd 0 はコンテナの devpts の slave で、tty_nr が 0 でない。
        writer.write_all(b"ident\n").expect("write ident");
        let text = wait_for(&buf, "tty_nr=");
        let line = text
            .lines()
            .find(|l| l.starts_with("ident "))
            .expect("ident line")
            .trim_end()
            .to_owned();
        let mut parts = line.split_whitespace();
        let (_, path, nr) = (
            parts.next(),
            parts.next().expect("path"),
            parts.next().expect("tty_nr"),
        );
        assert!(
            path.starts_with("/dev/pts/"),
            "fd 0 must be a container devpts slave: {line}"
        );
        assert!(
            nr.strip_prefix("tty_nr=")
                .is_some_and(|n| !n.is_empty() && n != "0"),
            "the command must have a controlling terminal: {line}"
        );
        // resize の反映: `stty size` 相当の出力が送った行・列と一致する。
        master.resize(WindowSize::new(30, 100)).expect("resize");
        writer.write_all(b"size\n").expect("write size");
        wait_for(&buf, "30 100\r\n");
        writer.write_all(b"exit\n").expect("write exit");
        match recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("result") {
            HelperMessage::Result(o) => assert_eq!(o, StreamExecOutcome::Exited(0)),
            other => panic!("expected Result, got {other:?}"),
        }
        assert_eq!(wait_child(&mut sp.child), Some(0), "the helper must exit 0");
        assert_eq!(
            live_pids_with_argv(&["/probe", "--se-cmd", "tty"]),
            Vec::<(u32, u64)>::new(),
            "no tty command may remain"
        );
        drop(master);
        println!(
            "stream_exec_real: scenario=tty frames were started, pty_master, spawned in order; the echo round trip, the controlling terminal on the container devpts and the stty-size output 30 100 after the resize matched"
        );
    }

    /// 拒否された起動の観測結果。
    struct Rejected {
        first: HelperMessage,
        exit: Option<i32>,
        /// helper の fd 2（socketpair）を EOF まで読んだ内容。
        diag: String,
    }

    /// 最初のメッセージ（`Result`）と helper の終了コード、fd 2 の診断行を期限つきで回収する（REPAIR-5）。
    fn finish_rejected(mut sp: RawSpawned) -> Rejected {
        let first = recv_from_helper(&sp.plugin, Instant::now() + timeout())
            .unwrap_or_else(|e| panic!("channel failed before the result: {e:?}"));
        let exit = wait_child(&mut sp.child);
        let diag = read_to_end_bounded(
            sp.helper_stderr.take().expect("helper stderr was a socket"),
            Instant::now() + timeout(),
        );
        Rejected {
            first,
            exit,
            diag: String::from_utf8_lossy(&diag).into_owned(),
        }
    }

    /// 拒否の共通の照合: `Result(Failed(InvalidArgument))` だけが届き、helper は 0 で終わり、診断行が期待と完全一致する。
    /// 診断行にコンテナ ID・状態ルート・argv を含まない（SEC-1）。
    fn assert_rejected(r: &Rejected, ctx: &Ctx, want_diag: &str, what: &str) {
        assert!(
            matches!(
                &r.first,
                HelperMessage::Result(StreamExecOutcome::Failed(ErrorCode::InvalidArgument))
            ),
            "{what}: the first message must be the failed result (no Started/Spawned): {:?}",
            r.first
        );
        assert_eq!(r.exit, Some(0), "{what}: the helper must exit 0");
        assert_eq!(r.diag, want_diag, "{what}: diagnostic line");
        let root = ctx.state_root.to_string_lossy();
        assert!(
            !r.diag.contains(ctx.id.as_str())
                && !r.diag.contains(root.as_ref())
                && !r.diag.contains("/probe"),
            "{what}: the diagnostic line must not leak the id, the state root or argv: {}",
            r.diag
        );
    }

    /// mask_mismatch: helper が期待する mask と plugin-cri 役が送る fd の組が食い違うと、`helper_stdio_handover` の段で
    /// `INVALID_ARGUMENT`（errno `none`）として拒否され、exec は起きない（SUP-6・SEC-1・REPAIR-12・#4327）。
    /// kind 6 の後の段のため、稼働中の supervisor（制御サーバー）が居る間に回す。
    ///
    /// 食い違いは余分な stdin・足りない stdin の 2 方向。最初のメッセージが `Result(Failed(InvalidArgument))`（`Started`・
    /// `Spawned` 無し）、helper は終了コード 0、fd 2（socketpair）の診断行が
    /// `{"component":"supervisor.stream_exec","stage":"helper_stdio_handover","code":"INVALID_ARGUMENT","errno":"none"}` に
    /// 完全一致し、コマンド（`mark`）が実行されない。陽性対照（一致する組なら `mark` の証跡が現れる）つき。診断行は AF_UNIX の
    /// socket にしか出ないため pipe は使わない。
    fn mask_mismatch(ctx: &Ctx, hostdata: &Path) {
        let mark = hostdata.join(MARK_FILE);
        let _ = std::fs::remove_file(&mark);

        // 陽性対照: 一致する組なら `mark` が実行され、証跡が現れる（後の「現れない」を空の主張にしない）。
        let f = finish(spawn_exec(ctx, "mark", None, 20_000, HelperStderr::Inherit));
        assert_eq!(f.outcome, StreamExecOutcome::Exited(0));
        assert_eq!(
            std::fs::read_to_string(&mark).as_deref().ok(),
            Some(MARK_CONTENT),
            "the positive control must leave the mark"
        );
        std::fs::remove_file(&mark).expect("remove the mark");

        // (a) 期待は stdout+stderr、送るのは stdin+stdout+stderr。
        let (so_r, so_w) = std::io::pipe().expect("stdout pipe");
        let (se_r, se_w) = std::io::pipe().expect("stderr pipe");
        let (si_r, si_w) = std::io::pipe().expect("stdin pipe");
        drop(si_w);
        let (so_w, se_w, si_r) = (
            OwnedFd::from(so_w),
            OwnedFd::from(se_w),
            OwnedFd::from(si_r),
        );
        let raw = spawn_with(
            ctx,
            "mark",
            20_000,
            StdioMask::from_presence(false, true, true),
            &StdioSend {
                stdin: Some(si_r.as_fd()),
                stdout: Some(so_w.as_fd()),
                stderr: Some(se_w.as_fd()),
            },
            HelperStderr::Socket,
        );
        drop((so_w, se_w, si_r));
        let r = finish_rejected(raw);
        assert_rejected(&r, ctx, DIAG_MASK_MISMATCH, "mask (a) extra stdin");
        assert!(!mark.exists(), "mask (a): the command must not run");
        assert_eq!(
            read_to_end_bounded(File::from(OwnedFd::from(so_r)), Instant::now() + timeout()),
            Vec::<u8>::new(),
            "mask (a): stdout must be empty and reach EOF"
        );
        drop(se_r);

        // (b) 期待は stdin+stdout+stderr、送るのは stdout+stderr だけ。
        let (so_r, so_w) = std::io::pipe().expect("stdout pipe");
        let (se_r, se_w) = std::io::pipe().expect("stderr pipe");
        let (so_w, se_w) = (OwnedFd::from(so_w), OwnedFd::from(se_w));
        let raw = spawn_with(
            ctx,
            "mark",
            20_000,
            StdioMask::from_presence(true, true, true),
            &StdioSend {
                stdin: None,
                stdout: Some(so_w.as_fd()),
                stderr: Some(se_w.as_fd()),
            },
            HelperStderr::Socket,
        );
        drop((so_w, se_w));
        let r = finish_rejected(raw);
        assert_rejected(&r, ctx, DIAG_MASK_MISMATCH, "mask (b) missing stdin");
        assert!(!mark.exists(), "mask (b): the command must not run");
        assert_eq!(
            read_to_end_bounded(File::from(OwnedFd::from(so_r)), Instant::now() + timeout()),
            Vec::<u8>::new(),
            "mask (b): stdout must be empty and reach EOF"
        );
        drop(se_r);
        println!(
            "stream_exec_real: scenario=mask_mismatch rejected the stdio handover before exec with stage helper_stdio_handover code INVALID_ARGUMENT errno none"
        );
    }

    /// stdio_kind: 期待 mask と送る fd の有無は一致しても、fd が socket でも FIFO でもない（文字デバイス・通常ファイル）と
    /// `helper_stdio_kind` の段で `INVALID_ARGUMENT`（errno `none`）として拒否され、exec は起きない。端末など
    /// ホスト側の fd を渡す経路（`TIOCSTI` 等）を fork の前に塞ぐ（SUP-6・SEC-1・REPAIR-12・#3761・#4327）。
    ///
    /// fd は文字デバイス（stdin の `/dev/null`）・通常ファイル（stdout。0 バイトのまま）の 2 件で、段が `helper_stdio_kind`、
    /// 他は `mask_mismatch` と同じ照合。対象外: `FdCountMismatch`（`StdioSend` は fd の有無から mask を導くため本数の不一致を
    /// 作れない）と、`require_stdio_kinds` の errno つき `Internal`（受け取った直後の dup・fstat の失敗は実環境で決定的に
    /// 起こせない）。どちらもユニット試験で担保する。
    fn stdio_kind(ctx: &Ctx, hostdata: &Path) {
        let mark = hostdata.join(MARK_FILE);
        let _ = std::fs::remove_file(&mark);

        // (a) 文字デバイス（/dev/null）を stdin に渡す。
        let (so_r, so_w) = std::io::pipe().expect("stdout pipe");
        let (se_r, se_w) = std::io::pipe().expect("stderr pipe");
        let (so_w, se_w) = (OwnedFd::from(so_w), OwnedFd::from(se_w));
        let null = OwnedFd::from(File::open("/dev/null").expect("open /dev/null"));
        let raw = spawn_with(
            ctx,
            "mark",
            20_000,
            StdioMask::from_presence(true, true, true),
            &StdioSend {
                stdin: Some(null.as_fd()),
                stdout: Some(so_w.as_fd()),
                stderr: Some(se_w.as_fd()),
            },
            HelperStderr::Socket,
        );
        drop((so_w, se_w, null));
        let r = finish_rejected(raw);
        assert_rejected(&r, ctx, DIAG_STDIO_KIND, "kind (a) char device");
        assert!(!mark.exists(), "kind (a): the command must not run");
        drop((so_r, se_r));

        // (b) 通常ファイルを stdout に渡す。
        let regular = hostdata.join("se-kind-regular");
        let file = OwnedFd::from(File::create(&regular).expect("create the regular file"));
        let (se_r, se_w) = std::io::pipe().expect("stderr pipe");
        let se_w = OwnedFd::from(se_w);
        let raw = spawn_with(
            ctx,
            "mark",
            20_000,
            StdioMask::from_presence(false, true, true),
            &StdioSend {
                stdin: None,
                stdout: Some(file.as_fd()),
                stderr: Some(se_w.as_fd()),
            },
            HelperStderr::Socket,
        );
        drop((file, se_w));
        let r = finish_rejected(raw);
        assert_rejected(&r, ctx, DIAG_STDIO_KIND, "kind (b) regular file");
        assert!(!mark.exists(), "kind (b): the command must not run");
        assert_eq!(
            std::fs::metadata(&regular)
                .expect("stat the regular file")
                .len(),
            0,
            "kind (b): nothing may be written to the regular file"
        );
        let _ = std::fs::remove_file(&regular);
        drop(se_r);
        println!(
            "stream_exec_real: scenario=stdio_kind rejected a char device and a regular file before exec with stage helper_stdio_kind code INVALID_ARGUMENT errno none"
        );
    }

    /// 名前の argv[0] はコンテナの `PATH` だけで探し、ホストの `PATH`・rootfs の外を見ない（SUP-6・CRI-6・SEC-1・#5215）。
    fn name(ctx: &Ctx) {
        let named = |argv0| Ctx {
            argv0,
            ..ctx.clone()
        };
        let f = finish(spawn_exec(
            &named("probe"),
            "echo",
            None,
            20_000,
            HelperStderr::Inherit,
        ));
        assert_eq!(f.outcome, StreamExecOutcome::Exited(0));
        assert_eq!(f.stdout, b"se-stdout-line\n".to_vec());
        for argv0 in ["true", "esc"] {
            let f = finish(spawn_exec(
                &named(argv0),
                "echo",
                None,
                20_000,
                HelperStderr::Inherit,
            ));
            assert_eq!(
                f.outcome,
                StreamExecOutcome::NotStarted {
                    exit: ChildStatus::Exited(127),
                    step: Some(ExecChildStep::OpenEntrypoint),
                    code: ErrorCode::NotFound,
                },
                "{argv0}"
            );
            assert_eq!(f.stdout, Vec::<u8>::new(), "{argv0}");
        }
        println!(
            "stream_exec_real: scenario=name resolved in the container PATH only, host PATH and an escaping symlink were not found"
        );
    }

    /// drop で必ず解凍する（失敗時もコンテナを止めたままにしない）。
    struct Frozen(PathBuf);

    impl Drop for Frozen {
        fn drop(&mut self) {
            let _ = std::fs::write(&self.0, "0");
        }
    }

    /// cgroup_first: exec の worker は、コンテナの cgroup に入った時点でまだ mount namespace に入っていない
    /// （SUP-6・OCI-2・SEC-1・#5624。順が逆だと、delete の空の確認が mount namespace に居る worker を見落とす）。
    ///
    /// 凍結した cgroup に入った worker はその場で止まるので、参加の直後の状態を待ち時間に頼らず観測できる。
    fn cgroup_first(ctx: &Ctx) {
        let cgroup = std::fs::read_to_string(format!("/proc/{}/cgroup", ctx.pid))
            .expect("read the container cgroup path");
        let rel = cgroup
            .lines()
            .find_map(|l| l.strip_prefix("0::/"))
            .expect("cgroup v2 line");
        let dir = Path::new("/sys/fs/cgroup").join(rel);
        let procs = || -> Vec<u32> {
            std::fs::read_to_string(dir.join("cgroup.procs"))
                .unwrap_or_default()
                .lines()
                .filter_map(|l| l.parse().ok())
                .collect()
        };
        let before = procs();
        assert!(before.contains(&ctx.pid.get()), "{before:?}");

        let frozen = Frozen(dir.join("cgroup.freeze"));
        std::fs::write(&frozen.0, "1").expect("freeze the container cgroup");
        let sp = spawn_exec(ctx, "echo", None, 60_000, HelperStderr::Inherit);
        let joined = || procs().into_iter().find(|p| !before.contains(p));
        assert!(
            eventually(|| joined().is_some()),
            "the exec worker must join the container cgroup"
        );
        let worker = joined().expect("the frozen worker stays in the cgroup");
        // worker は non-dumpable で `ns/mnt` を読めない。mount namespace へは user namespace に入ってからしか
        // 参加できず、入ると全 capability を得るので、`CapEff` が 0 なら、どちらにも入っていない。
        assert_eq!(
            status_field(&format!("/proc/{worker}/status"), "CapEff:").as_deref(),
            Some("0000000000000000"),
            "the worker must join the cgroup before the container namespaces"
        );
        drop(frozen);

        let f = finish(sp);
        assert_eq!(f.outcome, StreamExecOutcome::Exited(0));
        assert_eq!(f.stdout, b"se-stdout-line\n".to_vec());
        println!(
            "stream_exec_real: scenario=cgroup_first the worker joined the container cgroup before the mount namespace"
        );
    }

    fn scenarios(ctx: &Ctx, hostdata: &Path, server: ControlServer, listener: ControlListener) {
        // echo: stdout と stderr が別々の fd で返る。
        let sp = spawn_exec(ctx, "echo", None, 20_000, HelperStderr::Inherit);
        let f = finish(sp);
        assert!(f.started, "Started must precede the result");
        assert!(
            f.spawned.is_some_and(|p| p > 0),
            "Spawned must precede the result"
        );
        assert_eq!(f.outcome, StreamExecOutcome::Exited(0));
        assert_eq!(f.stdout, b"se-stdout-line\n".to_vec());
        assert_eq!(f.stderr, b"se-stderr-line\n".to_vec());
        println!("stream_exec_real: scenario=echo exit 0 with separate stdout and stderr");

        // exit3: 終了コード 3。
        let f = finish(spawn_exec(
            ctx,
            "exit3",
            None,
            20_000,
            HelperStderr::Inherit,
        ));
        assert!(f.started);
        assert!(f.spawned.is_some(), "Spawned must precede the result");
        assert_eq!(f.outcome, StreamExecOutcome::Exited(3));
        assert_eq!(f.stdout, Vec::<u8>::new());
        println!("stream_exec_real: scenario=exit3 exit code 3");

        // stdin: 渡したバイト列がコマンドの stdout に戻る。
        let f = finish(spawn_exec(
            ctx,
            "cat",
            Some(b"se-stdin-payload\n"),
            20_000,
            HelperStderr::Inherit,
        ));
        assert_eq!(f.outcome, StreamExecOutcome::Exited(0));
        assert!(f.spawned.is_some(), "Spawned must precede the result");
        assert_eq!(f.stdout, b"se-stdin-payload\n".to_vec());
        println!("stream_exec_real: scenario=stdin payload echoed back");

        tty(ctx);

        name(ctx);

        // 拒否の経路（kind 6 の後の段のため、supervisor が居る間に回す。orphan より前）。
        mask_mismatch(ctx, hostdata);
        stdio_kind(ctx, hostdata);

        // disconnect: Started の後に helper を SIGKILL すると、ガードが exec 子 cgroup を回収してコマンドが止まる。
        let mut sp = spawn_exec(ctx, "beat", None, 60_000, HelperStderr::Inherit);
        let first = recv_from_helper(&sp.plugin, Instant::now() + timeout()).expect("started");
        assert!(matches!(first, HelperMessage::Started(_)), "{first:?}");
        let beat = hostdata.join(HEARTBEAT_FILE);
        assert!(
            eventually(|| std::fs::metadata(&beat).is_ok_and(|m| m.len() > 0)),
            "the beat command must have started"
        );
        sp.child.kill().expect("kill the helper");
        crate::reap::reap_or_report(&mut sp.child, crate::reap::reap_within());
        // 死ぬ前に送られた `Spawned` が残っていることがある。読み捨ててから EOF と結果が無いことを確かめる（#4316）。
        let err = loop {
            match recv_from_helper(&sp.plugin, Instant::now() + timeout()) {
                Ok(HelperMessage::Spawned { .. }) => {}
                Ok(other) => panic!("unexpected {other:?} after the helper died"),
                Err(e) => break e,
            }
        };
        assert_eq!(err, ChannelError::Closed, "no result after the helper died");
        let stopped = eventually(|| {
            let a = std::fs::metadata(&beat).map_or(0, |m| m.len());
            std::thread::sleep(Duration::from_millis(400));
            let b = std::fs::metadata(&beat).map_or(0, |m| m.len());
            a == b
        });
        assert!(
            stopped,
            "the guard must stop the command after the helper died"
        );
        println!(
            "stream_exec_real: scenario=disconnect command stopped after the helper was killed"
        );

        descendant_reclaim(ctx, hostdata);

        signal_term(ctx, hostdata);

        requester_killed(ctx, hostdata);

        cgroup_first(ctx);

        // orphan: supervisor が居ない（制御サーバーも listener も無い）なら pidfd を受けられず、縮退せず失敗する。
        drop(server);
        drop(listener);
        let f = finish(spawn_exec(ctx, "echo", None, 20_000, HelperStderr::Inherit));
        assert!(
            !f.started,
            "the command must not start without a supervisor"
        );
        assert_eq!(f.outcome, StreamExecOutcome::Failed(ErrorCode::Unavailable));
        println!("stream_exec_real: scenario=orphan no pidfd without a supervisor, failed closed");
    }
}

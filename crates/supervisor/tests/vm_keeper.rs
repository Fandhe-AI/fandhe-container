//! macOS の VM 保持役の骨格（`vm_keeper`）の受け入れ試験（MAC-4・CORE-1・PLUG-12・REPAIR-5・REPAIR-12・#2278・#2279）。
//!
//! 保持役の本体は unix の共通実装で、PR の CI（ubuntu）でも回せるよう、試験バイナリ自身を `--vm-keeper-child` で再実行して
//! 子（保持役）の役にする（VM の起動・停止を印のファイルへ記録する偽の `VmLifecycle`。`<印>.nostart` があれば起動に、
//! `<印>.lose` があれば死活確認に、`<印>.stopfail` があれば停止に失敗する。`<印>.withlog` があれば子は本番と同じく
//! 回転ログを差し込んでから、`<印>.presink` があれば stderr の sink を使ってから `run` を呼ぶ。`<印>.single` があれば
//! 容量 1 で動く）。
//! macOS では main の `platform-ci` で回る。
//! 実機（macOS）での「CLI 終了後も保持役が生き続ける」確認は #2282（人間担当）。
//!
//! # シナリオ（各成功行は固定の文字列。`scripts/check-success-lines.sh` が本ファイルのリテラルから導出して照合する）
//! - A: 二重起動の拒否（後発は `already running` で非 0 終了し、先発が応答し続ける）
//! - B: 4 個の同時起動でちょうど 1 個だけが残る
//! - C: SIGKILL でロックが解放され、次の保持役が stale socket を置き換えて受け付ける
//! - D: ロックだけ握られ socket が無い状態で、取得と起動待ちの期限が守られ、起動役は負けた子の終了コード（`FAILED_PRECONDITION`）を返す
//! - E: 登録・解除・猶予内の再登録・猶予後の終了（VM 停止 1 回・socket 削除・ロック解放）
//! - F: 安全でない配置ディレクトリ（group/other 書き込み可・symlink）の拒否
//! - G: SIGKILL 後の保持役が前の VM のコンテナを `backend vm lost` で返し、上限に数え、delete で記録から外す。
//!   読めない所属記録では起動せず記録を残す（#2279）
//! - H: VM の起動に失敗した保持役は socket を作らずにロックを外して終わり、VM を止めない。起動後の bind の失敗では VM を
//!   止めてから終わる（#2281）
//! - I: VM の喪失で保持役が `backend vm lost` で終わり、VM の停止を 1 回通し、次の保持役でそのコンテナが VM 喪失になる（#2281）
//! - J: 回転ログを差し込んだ保持役が起動でき（差し込みはスレッドを作らない）、猶予後の VM の停止の失敗では socket を消して
//!   非 0 で終わり（ロックも外れている）、失敗を回転ログに残す（#2281）
//! - K: 起動前に stderr の sink（スレッドを作る）を使った保持役は VM を起動せず `FAILED_PRECONDITION` で終わる（#2281）
//! - L: 中継（relay）が要求を VM へ渡し、応答とエラー（コードと文言）をそのまま返し、登録簿に触れず、ログに要求の中身を
//!   写さない。登録の無い ID の delete も VM へ渡し、未登録の create は渡さずに断る（#2281・#5414）
//! - M: 中継の実行中も受付が status に応え、待ち行列の満杯は実行せず `RESOURCE_EXHAUSTED` を返し、実行の前に切断した
//!   起動役の要求は実行しない（`abandoned`。#2281・#5345）
//! - N: 中継の実行中に猶予が過ぎると、待ち行列の中継は実行せず `UNAVAILABLE` を返し、実行中の 1 件が終わってから VM を
//!   止める（#2281）
//! - O: 容量 1 の保持役が 2 個目の登録を `CapacityExceeded` で断り、最後の解除で猶予を待たずに VM を 1 回止めて終わる
//!   （socket 削除・ロック解放。#5437）
//! - P: 本番の `PluginVm` と偽の plugin（試験バイナリの複製）で、死活確認の失敗の後に `vm_keeper_backend_exit` が 1 行だけ
//!   残る。応答せずに終了コード 7 で終わった plugin と、生きたまま接続だけを閉じた plugin と、id の違う応答（違反）を
//!   返して生き続ける plugin の 3 つ。stderr の本文は出ず、もう一度止めても行は増えない（#5340・#5639）
//! - Q: 残骸の掃除に失敗する置き場で、stderr が満杯でも保持役が VM を起動でき、掃除の失敗の行が後で 1 行だけ出る。
//!   VM を起動できない道・本番の入口（`<印>.main` で `run_main`）・ログを差し込めない道でも 1 行だけ残る（REPAIR-4・#6108）
//!
//! 全体の watchdog（別スレッド）が期限を超えたら `WATCHDOG EXPIRED` と終了コード 124 で失敗する。

#[cfg(not(unix))]
fn main() {
    println!("vm_keeper: unix only, not applicable on this OS");
}

#[cfg(unix)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

#[cfg(unix)]
fn main() -> std::process::ExitCode {
    if let Some(sock) = std::env::var_os(fandhe_container_plugin::PLUGIN_SOCKET_ENV) {
        return unix::plugin_main(sock.as_ref());
    }
    unix::main()
}

#[cfg(unix)]
mod unix {
    use std::fs::File;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::UnixStream;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitCode, ExitStatus, Stdio};
    use std::time::{Duration, Instant};

    use fandhe_container_core::oci_runtime::exit_code_for;
    use fandhe_container_core::plugin_trust::verify_plugin_dir;
    use fandhe_container_core::traits::{ContainerId, ErrorCode, TraitError};
    use fandhe_container_plugin::runtime_rpc::{
        CreateBody, DeleteBody, RuntimeAnnotations, RuntimeBundle,
    };
    use fandhe_container_plugin::{
        Frame, IdBody, JsonLinesPeerAuthObserver, MessageId, RpcTimeout, RuntimeDir, RuntimeId,
        RuntimeRequest, RuntimeResponse, RuntimeState, StatusBody, UdsStream,
    };
    use fandhe_container_supervisor::stderr_sink;
    use fandhe_container_supervisor::vm_keeper::client::{KeeperClient, RelayError};
    use fandhe_container_supervisor::vm_keeper::lock::KeeperLock;
    use fandhe_container_supervisor::vm_keeper::protocol::{
        MSG_CREATE_NOT_REGISTERED, Reason, Relay, Request, decode_relay_reply,
    };
    use fandhe_container_supervisor::vm_keeper::{
        KeeperConfig, PluginVm, RELAY_QUEUE_CAP, VmLifecycle, VmStopOutcome, install_keeper_log,
        run, run_main,
    };

    use super::test_root::{TestRoot, test_root_at};

    const SOCKET_FILE: &str = "vm-keeper-default.sock";
    const MEMBERS_FILE: &str = "vm-keeper-default.members";
    const WATCHDOG: Duration = Duration::from_secs(180);
    const DEFAULT_GRACE_MS: u64 = 20_000;
    /// 偽の plugin が stderr へ書く文字列。保持役のログに出てはならない（SEC-1）。
    const PLUGIN_STDERR_CANARY: &str = "fcvk-plugin-stderr-canary";
    /// 偽の plugin が stderr へ書く量。[`HANG_STDERR_BYTES`] だけが保持の上限（64 KiB）を超える。
    const DIE_STDERR_BYTES: usize = 1_000;
    const HANG_STDERR_BYTES: usize = 70_000;

    type Res<T = ()> = Result<T, String>;
    type Scenario = fn() -> Res;

    fn check(cond: bool, msg: impl FnOnce() -> String) -> Res {
        if cond { Ok(()) } else { Err(msg()) }
    }

    fn te(e: TraitError) -> String {
        format!("{e}")
    }

    /// 子（保持役）の役: 偽の VM は起動・停止のたびに印を 1 行足す。
    struct RecordingVm(PathBuf);

    impl RecordingVm {
        fn mark(&self, line: &[u8]) -> Result<(), TraitError> {
            use std::io::Write as _;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.0)
                .map_err(|_| TraitError::new(ErrorCode::Internal, "marker open failed"))?;
            f.write_all(line)
                .map_err(|_| TraitError::new(ErrorCode::Internal, "marker write failed"))
        }

        fn flag(&self, ext: &str) -> bool {
            self.0.with_extension(ext).exists()
        }
    }

    impl VmLifecycle for RecordingVm {
        fn start(&mut self) -> Result<(), TraitError> {
            // 本番の起動は fork する。Linux では起動時に単一スレッドであることも確かめる（macOS は `run` の検査と core の fork の拒否）。
            #[cfg(target_os = "linux")]
            if !std::fs::read_to_string("/proc/self/status").is_ok_and(|t| {
                t.lines()
                    .any(|l| l.split_whitespace().eq(["Threads:", "1"]))
            }) {
                return Err(TraitError::new(
                    ErrorCode::Internal,
                    "fake vm start saw other threads",
                ));
            }
            if self.flag("nostart") {
                return Err(TraitError::new(
                    ErrorCode::Unavailable,
                    "fake vm start failed",
                ));
            }
            self.mark(b"start\n")
        }

        fn check(&mut self) -> Result<(), TraitError> {
            if self.flag("lose") {
                return Err(TraitError::new(ErrorCode::Unavailable, "fake vm lost"));
            }
            Ok(())
        }

        fn stop(&mut self, _deadline: Duration) -> Result<VmStopOutcome, TraitError> {
            self.mark(b"stop\n")?;
            if self.flag("stopfail") {
                return Err(TraitError::new(ErrorCode::Internal, "fake vm stop failed"));
            }
            Ok(VmStopOutcome::Stopped)
        }

        /// ping は pong、`missing` の state は `NOT_FOUND`、ほかの state は固定の状態を返す。それ以外は拒否する。
        /// `block` の state は `<印>.relaying` を作り、`<印>.release` ができるまで（上限 20 秒）返さない。
        fn relay(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, TraitError> {
            self.mark(b"relay\n")?;
            if matches!(&request, RuntimeRequest::State(IdBody { id }) if id.as_str() == "block") {
                File::create(self.0.with_extension("relaying"))
                    .map_err(|_| TraitError::new(ErrorCode::Internal, "relaying mark failed"))?;
                let until = Instant::now() + Duration::from_secs(20);
                while !self.flag("release") && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            match request {
                RuntimeRequest::Ping => Ok(RuntimeResponse::Pong),
                RuntimeRequest::State(IdBody { id }) if id.as_str() == "missing" => Err(
                    TraitError::new(ErrorCode::NotFound, "fake container not found"),
                ),
                RuntimeRequest::State(IdBody { id }) => Ok(RuntimeResponse::Status(StatusBody {
                    id,
                    state: RuntimeState::Running,
                    pid: std::num::NonZeroU32::new(42),
                    exit_code: None,
                    instance: Some(7),
                })),
                _ => Err(TraitError::new(
                    ErrorCode::InvalidArgument,
                    "fake relay accepts only ping and state",
                )),
            }
        }
    }

    /// 本番の [`PluginVm`] へ渡し、死活確認の失敗のコードと文言を stderr へ写す。
    struct ObservedPluginVm(PluginVm);

    impl VmLifecycle for ObservedPluginVm {
        fn start(&mut self) -> Result<(), TraitError> {
            self.0.start()
        }

        fn check(&mut self) -> Result<(), TraitError> {
            self.0
                .check()
                .inspect_err(|e| eprintln!("vm_keeper child: check failed: {e}"))
        }

        fn stop(&mut self, deadline: Duration) -> Result<VmStopOutcome, TraitError> {
            self.0.stop(deadline)
        }

        fn relay(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, TraitError> {
            self.0.relay(request)
        }
    }

    /// 偽の plugin: 最初の要求を受けたら stderr へ書き、応答せずに終了コード 7 で終わる。配置ディレクトリに
    /// `plugin-hang` があれば、終わらずに接続だけを閉じて kill を待つ。`plugin-bad-reply` があれば、id の違う
    /// 応答を返して kill を待つ。
    pub(super) fn plugin_main(sock: &Path) -> ExitCode {
        use fandhe_container_plugin::{ControlMessage, encode_message};
        use std::io::Write as _;
        let dir =
            std::env::args().find_map(|a| a.strip_prefix("--console-log-dir=").map(PathBuf::from));
        let flag = |name| {
            dir.as_ref()
                .is_some_and(|d| d.with_file_name(name).exists())
        };
        let (hang, bad_reply) = (flag("plugin-hang"), flag("plugin-bad-reply"));
        let within = Duration::from_secs(10);
        let received = RpcTimeout::new(within).and_then(|t| {
            let mut s = UdsStream::connect(sock, within, &mut JsonLinesPeerAuthObserver::new())?;
            s.read_frame(t).map(|_| s)
        });
        let Ok(mut stream) = received else {
            return ExitCode::from(3);
        };
        let total = if hang {
            HANG_STDERR_BYTES
        } else {
            DIE_STDERR_BYTES
        };
        let mut text = PLUGIN_STDERR_CANARY.repeat(total / PLUGIN_STDERR_CANARY.len() + 1);
        text.truncate(total);
        if io::stderr().write_all(text.as_bytes()).is_err() {
            return ExitCode::from(4);
        }
        if bad_reply {
            let id = MessageId::new(999);
            let reply = ControlMessage::Response {
                id,
                body: RuntimeResponse::Pong,
            };
            let sent = encode_message(&reply)
                .and_then(|f| RpcTimeout::new(within).and_then(|t| stream.write_frame(&f, t)));
            if sent.is_err() {
                return ExitCode::from(5);
            }
        }
        if hang || bad_reply {
            drop(stream);
            // 保持役に kill される。上限は試験が先に落ちたときに残らないためで、判定には使わない。
            std::thread::sleep(WATCHDOG);
        }
        ExitCode::from(7)
    }

    fn exit_of(code: ErrorCode) -> Option<i32> {
        Some(i32::from(exit_code_for(code).get()))
    }

    fn child_main(args: &[String]) -> ExitCode {
        let (Some(base), Some(grace_ms), Some(marker)) = (args.get(2), args.get(3), args.get(4))
        else {
            eprintln!("vm_keeper child: bad arguments");
            return ExitCode::from(2);
        };
        let Some(grace) = grace_ms.parse::<u64>().ok().map(Duration::from_millis) else {
            return ExitCode::from(2);
        };
        let single = Path::new(marker).with_extension("single").exists();
        let config = match KeeperConfig::new(grace)
            .and_then(|c| if single { c.with_capacity(1) } else { Ok(c) })
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("vm_keeper child: {e}");
                return ExitCode::from(2);
            }
        };
        let mut vm = RecordingVm(PathBuf::from(marker));
        if vm.flag("presink") {
            let _ =
                stderr_sink::stderr().emit(b"vm_keeper child: sink used before start\n".to_vec());
        }
        if vm.flag("main") {
            return run_main(["--base".into(), base.into()].into_iter());
        }
        if vm.flag("plugin") {
            return plugin_vm_child(&config, Path::new(base));
        }
        if vm.flag("withlog") {
            let installed = RuntimeDir::ensure_under(Path::new(base))
                .map_err(|e| e.to_string())
                .and_then(|d| install_keeper_log(d.path()).map_err(|e| e.to_string()));
            if let Err(e) = installed {
                eprintln!("vm_keeper child: install log: {e}");
                return ExitCode::from(2);
            }
        }
        let code = match run(&config, Path::new(base), &mut vm) {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("vm_keeper child error: {e}");
                // 本番の入口（`run_main`）と同じ写像で終わる（起動役は終了コードで応答前の失敗を見分ける）。
                ExitCode::from(exit_code_for(e.code()).get())
            }
        };
        let _ = stderr_sink::flush_stderr(Duration::from_secs(1));
        code
    }

    /// 本番の [`PluginVm`] を持つ保持役。終わった後にもう一度止め、その結果を stderr へ書く。
    fn plugin_vm_child(config: &KeeperConfig, base: &Path) -> ExitCode {
        let dir = match RuntimeDir::ensure_under(base) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("vm_keeper child: {e}");
                return ExitCode::from(2);
            }
        };
        let mut vm = ObservedPluginVm(PluginVm::new(dir.path()));
        let code = match run(config, base, &mut vm) {
            Ok(_) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("vm_keeper child error: {e}");
                ExitCode::from(exit_code_for(e.code()).get())
            }
        };
        let again = vm.stop(Duration::from_secs(1));
        let _ = stderr_sink::flush_stderr(Duration::from_secs(1));
        eprintln!("vm_keeper child: second stop {again:?}");
        code
    }

    struct Keeper {
        child: Child,
        stderr: PathBuf,
    }

    impl Drop for Keeper {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    impl Keeper {
        fn stderr_text(&self) -> String {
            std::fs::read_to_string(&self.stderr).unwrap_or_default()
        }
    }

    fn spawn_keeper(
        scratch: &Path,
        base: &Path,
        grace_ms: u64,
        marker: &Path,
        tag: &str,
    ) -> Res<Keeper> {
        let stderr = scratch.join(format!("{tag}.stderr"));
        let child =
            spawn_raw(&stderr, base, grace_ms, marker).map_err(|e| format!("spawn keeper: {e}"))?;
        Ok(Keeper { child, stderr })
    }

    fn spawn_raw(stderr: &Path, base: &Path, grace_ms: u64, marker: &Path) -> io::Result<Child> {
        spawn_with(File::create(stderr)?.into(), base, grace_ms, marker)
    }

    fn spawn_with(stderr: Stdio, base: &Path, grace_ms: u64, marker: &Path) -> io::Result<Child> {
        let exe = std::env::current_exe()?;
        let mut cmd = Command::new(exe);
        // `<印>.plugin` は plugin の発見の起点（`XDG_DATA_HOME`）を中身に持つ（シナリオ P）。
        if let Ok(data_home) = std::fs::read_to_string(marker.with_extension("plugin")) {
            cmd.env("XDG_DATA_HOME", data_home)
                .env("XDG_RUNTIME_DIR", base);
        }
        cmd.arg("--vm-keeper-child")
            .arg(base)
            .arg(grace_ms.to_string())
            .arg(marker)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
    }

    fn wait_exit(child: &mut Child, within: Duration) -> Res<ExitStatus> {
        let until = Instant::now() + within;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => return Ok(st),
                Ok(None) => {}
                Err(e) => return Err(format!("try_wait: {e}")),
            }
            if Instant::now() >= until {
                return Err(format!(
                    "child {} did not exit within {within:?}",
                    child.id()
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_ready(client: &KeeperClient, within: Duration) -> Res<u32> {
        let until = Instant::now() + within;
        loop {
            match client.status() {
                Ok(r) => return Ok(r.keeper_pid),
                Err(_) if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => return Err(format!("keeper not ready: {e}")),
            }
        }
    }

    /// socket を置く短いパスの試験用ディレクトリ（MAC-4・REPAIR-12）。
    /// macOS の `$TMPDIR` は長く、配下の socket が sun_path の上限（104 バイト）を超えるため、
    /// `/tmp` 直下を第 1 候補に共有の `test_root_at` で排他作成する（衝突時は別名で作り直し、Drop で消える）。
    fn scratch(tag: &str) -> TestRoot {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        test_root_at(PathBuf::from(format!(
            "/tmp/fcvk-{tag}-{}-{nanos:x}",
            std::process::id()
        )))
    }

    fn runtime_dir(base: &Path) -> Res<PathBuf> {
        RuntimeDir::ensure_under(base)
            .map(|d| d.path().to_path_buf())
            .map_err(|e| format!("runtime dir: {e}"))
    }

    fn id(s: &str) -> Res<ContainerId> {
        ContainerId::new(s).map_err(te)
    }

    fn scenario_a() -> Res {
        let s = scratch("a");
        let marker = s.join("marker");
        let k1 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k1")?;
        let client = KeeperClient::new(&s).map_err(te)?;
        let pid1 = wait_ready(&client, Duration::from_secs(10))?;
        check(pid1 == k1.child.id(), || {
            format!("pid {pid1} != first keeper")
        })?;
        let mut k2 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k2")?;
        let st = wait_exit(&mut k2.child, Duration::from_secs(10))?;
        check(st.code() == exit_of(ErrorCode::FailedPrecondition), || {
            format!("second keeper status {st:?}")
        })?;
        check(
            k2.stderr_text().contains("vm keeper is already running"),
            || format!("stderr was {:?}", k2.stderr_text()),
        )?;
        let after = client.status().map_err(te)?.keeper_pid;
        check(after == pid1, || format!("pid changed {pid1} -> {after}"))?;
        println!("vm_keeper: double start rejected");
        Ok(())
    }

    fn scenario_b() -> Res {
        let s = scratch("b");
        let marker = s.join("marker");
        let mut keepers = Vec::new();
        for i in 0..4 {
            keepers.push(spawn_keeper(
                &s,
                &s,
                DEFAULT_GRACE_MS,
                &marker,
                &format!("k{i}"),
            )?);
        }
        let until = Instant::now() + Duration::from_secs(20);
        loop {
            let exited = keepers
                .iter_mut()
                .filter_map(|k| k.child.try_wait().ok().flatten())
                .count();
            if exited == 3 {
                break;
            }
            check(exited < 4, || "all keepers exited".to_string())?;
            check(Instant::now() < until, || {
                format!("only {exited} of 3 losers exited")
            })?;
            std::thread::sleep(Duration::from_millis(20));
        }
        let client = KeeperClient::new(&s).map_err(te)?;
        let pid = wait_ready(&client, Duration::from_secs(10))?;
        let mut alive = 0;
        for k in &mut keepers {
            match k.child.try_wait().map_err(|e| e.to_string())? {
                None => {
                    alive += 1;
                    check(k.child.id() == pid, || {
                        "survivor is not the responder".into()
                    })?;
                }
                Some(st) => {
                    check(st.code() == exit_of(ErrorCode::FailedPrecondition), || {
                        format!("loser status {st:?}")
                    })?;
                    check(
                        k.stderr_text().contains("vm keeper is already running"),
                        || format!("loser stderr {:?}", k.stderr_text()),
                    )?;
                }
            }
        }
        check(alive == 1, || format!("{alive} keepers alive"))?;
        println!("vm_keeper: concurrent starts leave exactly one keeper");
        Ok(())
    }

    fn scenario_c() -> Res {
        let s = scratch("c");
        let marker = s.join("marker");
        let dir = runtime_dir(&s)?;
        let mut k1 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k1")?;
        let client = KeeperClient::new(&s).map_err(te)?;
        wait_ready(&client, Duration::from_secs(10))?;
        check(
            KeeperLock::try_acquire(&dir)
                .err()
                .is_some_and(|e| e.code() == ErrorCode::FailedPrecondition),
            || "lock must be held while the keeper lives".into(),
        )?;
        k1.child.kill().map_err(|e| format!("kill: {e}"))?;
        wait_exit(&mut k1.child, Duration::from_secs(10))?;
        // 死亡でカーネルがロックを外す。取れるまでを 1 秒に限る。
        let t0 = Instant::now();
        let lock = KeeperLock::acquire_within(&dir, Duration::from_secs(1)).map_err(te)?;
        check(t0.elapsed() < Duration::from_secs(1), || {
            "lock release too slow".into()
        })?;
        check(dir.join(SOCKET_FILE).exists(), || {
            "the killed keeper must leave a stale socket".into()
        })?;
        drop(lock);
        let k3 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k3")?;
        let pid3 = wait_ready(&client, Duration::from_secs(10))?;
        check(pid3 == k3.child.id(), || {
            format!("responder {pid3} is not the new keeper")
        })?;
        println!("vm_keeper: lock released on SIGKILL and stale socket replaced");
        Ok(())
    }

    fn scenario_d() -> Res {
        let s = scratch("d");
        let marker = s.join("marker");
        let dir = runtime_dir(&s)?;
        let held = KeeperLock::try_acquire(&dir).map_err(te)?;
        let t0 = Instant::now();
        let e = KeeperLock::acquire_within(&dir, Duration::from_millis(300))
            .err()
            .ok_or("acquire_within must time out")?;
        let el = t0.elapsed();
        check(e.code() == ErrorCode::Timeout, || {
            format!("code {:?}", e.code())
        })?;
        check(
            el >= Duration::from_millis(300) && el < Duration::from_millis(2300),
            || format!("acquire elapsed {el:?}"),
        )?;
        // ロックだけ握られ socket が無い: 起動した子は already running（FAILED_PRECONDITION）で終わり、起動役は勝った側を
        // 期限まで待ってから、その終了コードの写すエラーを返す（成功にも `Timeout` にもしない）。
        let client = KeeperClient::new(&s).map_err(te)?;
        let t1 = Instant::now();
        let stderr = s.join("kd.stderr");
        let r = client.ensure_running(
            || spawn_raw(&stderr, &s, DEFAULT_GRACE_MS, &marker),
            Duration::from_millis(300),
        );
        let el = t1.elapsed();
        let e = r.err().ok_or("ensure_running must fail")?;
        check(
            e.code() == ErrorCode::FailedPrecondition
                && e.message()
                    .starts_with("the vm keeper exited before becoming ready ("),
            || format!("code {:?}: {}", e.code(), e.message()),
        )?;
        check(
            el >= Duration::from_millis(300) && el < Duration::from_millis(2300),
            || format!("ensure elapsed {el:?}"),
        )?;
        drop(held);
        println!("vm_keeper: lock wait deadline enforced");
        Ok(())
    }

    fn scenario_e() -> Res {
        let s = scratch("e");
        let marker = s.join("marker");
        let dir = runtime_dir(&s)?;
        let grace = Duration::from_millis(2500);
        let mut k = spawn_keeper(&s, &s, 2500, &marker, "k")?;
        let client = KeeperClient::new(&s).map_err(te)?;
        let pid = wait_ready(&client, Duration::from_secs(10))?;
        let r = client.register(&id("c1")?).map_err(te)?;
        check(
            (r.reason, r.refcount, r.keeper_pid) == (Reason::Ok, 1, pid),
            || format!("register c1 -> {r:?}"),
        )?;
        let r = client.register(&id("c1")?).map_err(te)?;
        check(
            r.reason == Reason::AlreadyRegistered && r.refcount == 1,
            || format!("duplicate register -> {r:?}"),
        )?;
        let r = client.unregister(&id("c1")?).map_err(te)?;
        check((r.reason, r.refcount) == (Reason::Ok, 0), || {
            format!("unregister -> {r:?}")
        })?;
        // 猶予内の再登録は終了を取り消す: 猶予の 2 倍を過ぎても生きている。
        let r = client.register(&id("c2")?).map_err(te)?;
        check((r.reason, r.refcount) == (Reason::Ok, 1), || {
            format!("register c2 -> {r:?}")
        })?;
        std::thread::sleep(grace * 2);
        check(matches!(k.child.try_wait(), Ok(None)), || {
            "keeper exited while a container was registered".into()
        })?;
        let r = client.unregister(&id("zzz")?).map_err(te)?;
        check(r.reason == Reason::NotRegistered, || {
            format!("unknown unregister -> {r:?}")
        })?;
        // 最後の解除から猶予 + 余裕で、終了コード 0 で終わる。
        let t0 = Instant::now();
        let r = client.unregister(&id("c2")?).map_err(te)?;
        check((r.reason, r.refcount) == (Reason::Ok, 0), || {
            format!("unregister c2 -> {r:?}")
        })?;
        let st = wait_exit(&mut k.child, grace + Duration::from_secs(5))?;
        let el = t0.elapsed();
        check(st.code() == Some(0), || {
            format!("exit {st:?}, stderr {:?}", k.stderr_text())
        })?;
        check(el >= grace, || format!("exited before the grace: {el:?}"))?;
        check(!dir.join(SOCKET_FILE).exists(), || {
            "socket must be removed".into()
        })?;
        KeeperLock::try_acquire(&dir).map_err(te)?;
        let stops = std::fs::read_to_string(&marker).map_err(|e| format!("marker: {e}"))?;
        check(stops == "start\nstop\n", || format!("vm marker {stops:?}"))?;
        println!("vm_keeper: idle grace exit stops vm once and releases socket and lock");
        Ok(())
    }

    fn scenario_o() -> Res {
        let s = scratch("o");
        let marker = s.join("marker");
        File::create(marker.with_extension("single")).map_err(|e| e.to_string())?;
        let dir = runtime_dir(&s)?;
        let mut k = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k")?;
        let client = KeeperClient::new(&s).map_err(te)?;
        let pid = wait_ready(&client, Duration::from_secs(10))?;
        let r = client.register(&id("c1")?).map_err(te)?;
        check(
            (r.reason, r.refcount, r.keeper_pid) == (Reason::Ok, 1, pid),
            || format!("register c1 -> {r:?}"),
        )?;
        let r = client.register(&id("c2")?).map_err(te)?;
        check(
            (r.reason, r.refcount) == (Reason::CapacityExceeded, 1),
            || format!("second register -> {r:?}"),
        )?;
        let r = client.unregister(&id("c1")?).map_err(te)?;
        check((r.reason, r.refcount) == (Reason::Ok, 0), || {
            format!("unregister c1 -> {r:?}")
        })?;
        // 猶予（20 秒）の半分より前に終わる。
        let st = wait_exit(&mut k.child, Duration::from_millis(DEFAULT_GRACE_MS / 2))?;
        check(st.code() == Some(0), || {
            format!("exit {st:?}, stderr {:?}", k.stderr_text())
        })?;
        check(!dir.join(SOCKET_FILE).exists(), || {
            "socket must be removed".into()
        })?;
        KeeperLock::try_acquire(&dir).map_err(te)?;
        let stops = std::fs::read_to_string(&marker).map_err(|e| format!("marker: {e}"))?;
        check(stops == "start\nstop\n", || format!("vm marker {stops:?}"))?;
        println!("vm_keeper: capacity one keeper stops vm on last unregister without grace");
        Ok(())
    }

    fn scenario_f() -> Res {
        let s = scratch("f");
        let marker = s.join("marker");
        let config = KeeperConfig::default();
        let mut vm = RecordingVm(marker.clone());

        let wide = s.join("wide");
        std::fs::create_dir(&wide).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o777))
            .map_err(|e| e.to_string())?;
        let e = run(&config, &wide, &mut vm)
            .err()
            .ok_or("0777 base must be rejected")?;
        check(e.code() == ErrorCode::PermissionDenied, || {
            format!("0777 -> {:?}", e.code())
        })?;

        let real = s.join("real");
        std::fs::create_dir(&real).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let link = s.join("link");
        std::os::unix::fs::symlink(&real, &link).map_err(|e| e.to_string())?;
        let e = run(&config, &link, &mut vm)
            .err()
            .ok_or("symlink base must be rejected")?;
        check(e.code() == ErrorCode::PermissionDenied, || {
            format!("symlink -> {:?}", e.code())
        })?;
        check(!marker.exists(), || {
            "no vm stop must happen on a rejected start".into()
        })?;
        println!("vm_keeper: unsafe directory rejected");
        Ok(())
    }

    fn member_ids(dir: &Path) -> Res<Vec<String>> {
        let text = std::fs::read_to_string(dir.join(MEMBERS_FILE))
            .map_err(|e| format!("read members: {e}"))?;
        let mut ids: Vec<String> = text
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(' ').map(|(_, id)| id.to_string()))
            .collect();
        ids.sort();
        Ok(ids)
    }

    fn scenario_g() -> Res {
        let s = scratch("g");
        let marker = s.join("marker");
        let dir = runtime_dir(&s)?;
        let client = KeeperClient::new(&s).map_err(te)?;
        let mut k1 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k1")?;
        wait_ready(&client, Duration::from_secs(10))?;
        let (c1, c2) = (id("c1")?, id("c2")?);
        for c in [&c1, &c2] {
            client.register(c).map_err(te)?.into_result().map_err(te)?;
        }
        check(member_ids(&dir)? == ["c1", "c2"], || {
            "record must list c1 and c2".into()
        })?;
        k1.child.kill().map_err(|e| format!("kill: {e}"))?;
        wait_exit(&mut k1.child, Duration::from_secs(10))?;

        let k2 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k2")?;
        let pid2 = wait_ready(&client, Duration::from_secs(10))?;
        check(pid2 == k2.child.id(), || {
            "responder is not the new keeper".into()
        })?;
        let lost = client.state(&c1).map_err(te)?;
        check(lost.reason == Reason::VmLost && lost.refcount == 0, || {
            format!("state c1 {lost:?}")
        })?;
        let e = lost
            .into_result()
            .err()
            .ok_or("state of a lost container must fail")?;
        check(
            e.code() == ErrorCode::Unavailable && e.message() == "backend vm lost",
            || format!("lost error {e}"),
        )?;
        let again = client.register(&c1).map_err(te)?.reason;
        check(again == Reason::AlreadyRegistered, || {
            format!("re-register c1 {again:?}")
        })?;
        // 失われた 2 件も上限 64 に数える。
        for i in 0..62 {
            let r = client.register(&id(&format!("n{i}"))?).map_err(te)?;
            check(r.reason == Reason::Ok, || format!("register n{i} {r:?}"))?;
        }
        let over = client.register(&id("over")?).map_err(te)?;
        check(over.refcount == 62, || {
            format!("refcount {}", over.refcount)
        })?;
        let e = over
            .into_result()
            .err()
            .ok_or("register over the limit must fail")?;
        check(e.code() == ErrorCode::ResourceExhausted, || {
            format!("over error {e}")
        })?;
        // delete は記録から外して成功し、枠が空く。
        client
            .unregister(&c1)
            .map_err(te)?
            .into_result()
            .map_err(te)?;
        check(
            client.state(&c1).map_err(te)?.reason == Reason::NotRegistered,
            || "c1 must be gone after delete".into(),
        )?;
        check(!member_ids(&dir)?.contains(&"c1".to_string()), || {
            "c1 still in record".into()
        })?;
        client
            .register(&id("over")?)
            .map_err(te)?
            .into_result()
            .map_err(te)?;
        drop(k2);

        // 読めない記録では起動しない。記録はそのまま残る。
        let bad = b"not a members record\n";
        std::fs::write(dir.join(MEMBERS_FILE), bad).map_err(|e| format!("write bad: {e}"))?;
        std::fs::set_permissions(
            dir.join(MEMBERS_FILE),
            std::fs::Permissions::from_mode(0o600),
        )
        .map_err(|e| format!("chmod bad: {e}"))?;
        let mut k3 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k3")?;
        let st = wait_exit(&mut k3.child, Duration::from_secs(10))?;
        check(st.code() == exit_of(ErrorCode::FailedPrecondition), || {
            format!("keeper with a bad record {st:?}")
        })?;
        check(
            k3.stderr_text()
                .contains("the vm keeper membership record is unreadable"),
            || format!("stderr was {:?}", k3.stderr_text()),
        )?;
        let kept = std::fs::read(dir.join(MEMBERS_FILE)).map_err(|e| format!("reread: {e}"))?;
        check(kept == bad, || "a bad record must be left untouched".into())?;
        println!("vm_keeper: lost vm containers answer unavailable and count toward the limit");
        Ok(())
    }

    fn scenario_h() -> Res {
        let s = scratch("h");
        let marker = s.join("marker");
        let dir = runtime_dir(&s)?;
        File::create(marker.with_extension("nostart")).map_err(|e| format!("flag: {e}"))?;
        let mut k = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k")?;
        let st = wait_exit(&mut k.child, Duration::from_secs(10))?;
        check(st.code() == exit_of(ErrorCode::Unavailable), || {
            format!("exit {st:?}")
        })?;
        check(k.stderr_text().contains("fake vm start failed"), || {
            format!("stderr was {:?}", k.stderr_text())
        })?;
        check(!dir.join(SOCKET_FILE).exists(), || {
            "no socket must be bound when the vm does not start".into()
        })?;
        KeeperLock::try_acquire(&dir).map_err(te)?;
        check(!marker.exists(), || {
            "a vm that did not start must not be stopped".into()
        })?;
        // 起動した後に bind が失敗したら、VM を止めてから終わる（socket の位置にディレクトリを置く）。
        std::fs::remove_file(marker.with_extension("nostart")).map_err(|e| format!("flag: {e}"))?;
        std::fs::create_dir(dir.join(SOCKET_FILE)).map_err(|e| format!("block: {e}"))?;
        let mut k2 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k2")?;
        let st = wait_exit(&mut k2.child, Duration::from_secs(10))?;
        check(st.code().is_some_and(|c| c != 0), || format!("exit {st:?}"))?;
        let marks = std::fs::read_to_string(&marker).map_err(|e| format!("marker: {e}"))?;
        check(marks == "start\nstop\n", || format!("vm marker {marks:?}"))?;
        KeeperLock::try_acquire(&dir).map_err(te)?;
        println!(
            "vm_keeper: backend vm start failure leaves no socket and releases the lock, and a bind failure stops the started vm"
        );
        Ok(())
    }

    fn scenario_i() -> Res {
        let s = scratch("i");
        let marker = s.join("marker");
        let dir = runtime_dir(&s)?;
        let client = KeeperClient::new(&s).map_err(te)?;
        let mut k1 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k1")?;
        wait_ready(&client, Duration::from_secs(10))?;
        let c1 = id("c1")?;
        client
            .register(&c1)
            .map_err(te)?
            .into_result()
            .map_err(te)?;
        let lose = marker.with_extension("lose");
        File::create(&lose).map_err(|e| format!("flag: {e}"))?;
        // 次の要求で保持役が目覚めて喪失を見つける。要求は答えられずに閉じられる。
        check(client.status().is_err(), || {
            "a keeper with a lost vm must not answer".into()
        })?;
        let st = wait_exit(&mut k1.child, Duration::from_secs(10))?;
        check(st.code() == exit_of(ErrorCode::Unavailable), || {
            format!("exit {st:?}")
        })?;
        check(k1.stderr_text().contains("backend vm lost"), || {
            format!("stderr was {:?}", k1.stderr_text())
        })?;
        check(!dir.join(SOCKET_FILE).exists(), || {
            "socket must be removed".into()
        })?;
        let marks = std::fs::read_to_string(&marker).map_err(|e| format!("marker: {e}"))?;
        check(marks == "start\nstop\n", || format!("vm marker {marks:?}"))?;
        std::fs::remove_file(&lose).map_err(|e| format!("unflag: {e}"))?;
        let _k2 = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k2")?;
        wait_ready(&client, Duration::from_secs(10))?;
        let r = client.state(&c1).map_err(te)?;
        check(r.reason == Reason::VmLost, || format!("state c1 {r:?}"))?;
        println!("vm_keeper: lost backend vm stops the keeper and its containers answer vm lost");
        Ok(())
    }

    fn scenario_j() -> Res {
        let s = scratch("j");
        let marker = s.join("marker");
        let dir = runtime_dir(&s)?;
        for ext in ["withlog", "stopfail"] {
            File::create(marker.with_extension(ext)).map_err(|e| format!("flag: {e}"))?;
        }
        let mut k = spawn_keeper(&s, &s, 300, &marker, "k")?;
        let st = wait_exit(&mut k.child, Duration::from_secs(10))?;
        check(st.code() == exit_of(ErrorCode::Internal), || {
            format!("exit {st:?}, stderr {:?}", k.stderr_text())
        })?;
        check(k.stderr_text().contains("fake vm stop failed"), || {
            format!("stderr was {:?}", k.stderr_text())
        })?;
        check(!dir.join(SOCKET_FILE).exists(), || {
            "socket must be removed".into()
        })?;
        KeeperLock::try_acquire(&dir).map_err(te)?;
        let marks = std::fs::read_to_string(&marker).map_err(|e| format!("marker: {e}"))?;
        check(marks == "start\nstop\n", || format!("vm marker {marks:?}"))?;
        let log = std::fs::read_to_string(dir.join("vm-keeper-events.log"))
            .map_err(|e| format!("rotating log: {e}"))?;
        check(log.contains("vm keeper failed to stop the vm"), || {
            format!("rotating log was {log:?}")
        })?;
        println!(
            "vm_keeper: vm stop failure exits non-zero after removing the socket and releasing the lock"
        );
        Ok(())
    }

    fn scenario_k() -> Res {
        let s = scratch("k");
        let marker = s.join("marker");
        let dir = runtime_dir(&s)?;
        File::create(marker.with_extension("presink")).map_err(|e| format!("flag: {e}"))?;
        let mut k = spawn_keeper(&s, &s, 300, &marker, "k")?;
        let st = wait_exit(&mut k.child, Duration::from_secs(10))?;
        check(st.code() == exit_of(ErrorCode::FailedPrecondition), || {
            format!("exit {st:?}")
        })?;
        check(
            k.stderr_text()
                .contains("vm keeper must start the vm before creating threads"),
            || format!("stderr was {:?}", k.stderr_text()),
        )?;
        check(!marker.exists(), || "the vm must not start".into())?;
        check(!dir.join(SOCKET_FILE).exists(), || {
            "no socket must be bound".into()
        })?;
        KeeperLock::try_acquire(&dir).map_err(te)?;
        println!("vm_keeper: a keeper that created threads before the vm start refuses to start");
        Ok(())
    }

    fn wait_stderr(k: &Keeper, within: Duration, done: impl Fn(&str) -> bool) -> Res<String> {
        let until = Instant::now() + within;
        loop {
            let text = k.stderr_text();
            if done(&text) {
                return Ok(text);
            }
            if Instant::now() >= until {
                return Err(format!("stderr was {text:?}"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn scenario_l() -> Res {
        let s = scratch("l");
        let marker = s.join("marker");
        let k = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k")?;
        let client = KeeperClient::new(&s).map_err(te)?;
        wait_ready(&client, Duration::from_secs(10))?;
        let rid = |v: &str| RuntimeId::new(v).map_err(|e| format!("{e}"));

        let re = |e: RelayError| format!("{e:?}");
        let r = client.relay(&RuntimeRequest::Ping).map_err(re)?;
        check(r == RuntimeResponse::Pong, || format!("ping -> {r:?}"))?;
        let r = client
            .relay(&RuntimeRequest::State(IdBody {
                id: rid("c-relay")?,
            }))
            .map_err(re)?;
        let want = RuntimeResponse::Status(StatusBody {
            id: rid("c-relay")?,
            state: RuntimeState::Running,
            pid: std::num::NonZeroU32::new(42),
            exit_code: None,
            instance: Some(7),
        });
        check(r == want, || format!("state -> {r:?}"))?;
        // plugin の失敗は成功にも「未実行」にもせず、`Replied` で code と文言を保つ。
        let r = client.relay(&RuntimeRequest::State(IdBody {
            id: rid("missing")?,
        }));
        let Err(RelayError::Replied(e)) = &r else {
            return Err(format!("missing -> {r:?}"));
        };
        check(
            (e.code(), e.message()) == (ErrorCode::NotFound, "fake container not found"),
            || format!("missing -> {e:?}"),
        )?;
        // 登録を外した直後の ID の delete も保持役は断らず、VM の答えが返る。未登録の create だけを VM へ渡さずに断る
        // （保持役自身は `NOT_FOUND` を答えない。CLI の delete の片付けの前提）。
        let gone = ContainerId::new("c-gone").map_err(te)?;
        for r in [client.register(&gone), client.unregister(&gone)] {
            r.and_then(|r| r.into_result()).map_err(te)?;
        }
        let create = RuntimeRequest::Create(CreateBody {
            id: rid("c-gone")?,
            bundle: RuntimeBundle::new("/b").map_err(|e| format!("{e}"))?,
            annotations: RuntimeAnnotations::new([]).map_err(|e| format!("{e}"))?,
            instance: None,
        });
        for (request, want) in [
            (
                RuntimeRequest::Delete(DeleteBody {
                    id: rid("c-gone")?,
                    force: false,
                }),
                (
                    ErrorCode::InvalidArgument,
                    "fake relay accepts only ping and state",
                ),
            ),
            (
                create,
                (ErrorCode::FailedPrecondition, MSG_CREATE_NOT_REGISTERED),
            ),
        ] {
            let r = client.relay(&request);
            let Err(RelayError::Replied(e)) = &r else {
                return Err(format!("unregistered -> {r:?}"));
            };
            check((e.code(), e.message()) == want, || {
                format!("unregistered -> {e:?}")
            })?;
        }
        // 中継は登録簿に触れない。
        let st = client.status().map_err(te)?;
        check(st.refcount == 0, || format!("status -> {st:?}"))?;
        let text = wait_stderr(&k, Duration::from_secs(5), |t| {
            t.contains("\"op\":\"relay\",\"kind\":\"ping\",\"result\":\"ok\"")
                && t.contains(
                    "\"op\":\"relay\",\"kind\":\"state\",\"result\":\"error\",\"code\":\"NOT_FOUND\"",
                )
        })?;
        check(
            ["c-relay", "missing", "c-gone"]
                .iter()
                .all(|id| !text.contains(id)),
            || format!("the log must not reflect request bodies: {text:?}"),
        )?;
        // ping・state 2 件・delete の 4 件。create は届かない。
        let marks = std::fs::read_to_string(&marker).map_err(|e| format!("marker: {e}"))?;
        check(marks == "start\nrelay\nrelay\nrelay\nrelay\n", || {
            format!("vm marker {marks:?}")
        })?;
        println!("vm_keeper: relay passes requests to the vm and returns its responses and errors");
        Ok(())
    }

    /// 中継の要求 1 件を書いた生の接続（応答を読むまで閉じない）。
    fn raw_relay(socket: &Path, id: u64) -> Res<UdsStream> {
        let mut stream = UdsStream::connect(
            socket,
            Duration::from_secs(2),
            &mut JsonLinesPeerAuthObserver::new(),
        )
        .map_err(|e| format!("connect: {e}"))?;
        let body = Request::Relay(Relay {
            id: MessageId::new(id),
            request: RuntimeRequest::Ping,
        })
        .encode()
        .map_err(te)?;
        let frame = Frame::new(body).map_err(|e| format!("frame: {e}"))?;
        let timeout = RpcTimeout::new(Duration::from_secs(2)).map_err(|e| format!("{e}"))?;
        stream
            .write_frame(&frame, timeout)
            .map_err(|e| format!("write: {e}"))?;
        Ok(stream)
    }

    fn wait_file(path: &Path, within: Duration) -> Res {
        let until = Instant::now() + within;
        while !path.exists() {
            if Instant::now() >= until {
                return Err(format!(
                    "{} did not appear within {within:?}",
                    path.display()
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }

    fn scenario_m() -> Res {
        let s = scratch("m");
        let marker = s.join("marker");
        let k = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k")?;
        let client = KeeperClient::new(&s).map_err(te)?;
        wait_ready(&client, Duration::from_secs(10))?;
        let socket = runtime_dir(&s)?.join(SOCKET_FILE);
        let block = RuntimeId::new("block").map_err(|e| format!("{e}"))?;
        std::thread::scope(|sc| -> Res {
            let blocked =
                sc.spawn(|| client.relay(&RuntimeRequest::State(IdBody { id: block.clone() })));
            wait_file(&marker.with_extension("relaying"), Duration::from_secs(5))?;
            // 中継の実行中も受付は止まらない（status の総予算 5 秒の内に応える）。
            let st = client.status().map_err(te)?;
            check(st.refcount == 0, || format!("status -> {st:?}"))?;
            // 先頭は送ってすぐ閉じる（実行の前に去った起動役）。残りは応答を待つ。
            drop(raw_relay(&socket, 100)?);
            let mut waiting = Vec::new();
            for n in 1..RELAY_QUEUE_CAP {
                waiting.push((raw_relay(&socket, 100 + n as u64)?, 100 + n as u64));
            }
            let r = client.relay(&RuntimeRequest::Ping);
            let Err(RelayError::Replied(e)) = &r else {
                return Err(format!("relay over the queue -> {r:?}"));
            };
            check(
                (e.code(), e.message())
                    == (
                        ErrorCode::ResourceExhausted,
                        "vm keeper relay queue is full",
                    ),
                || format!("relay over the queue -> {e:?}"),
            )?;
            File::create(marker.with_extension("release")).map_err(|e| format!("release: {e}"))?;
            let r = blocked
                .join()
                .map_err(|_| "blocked relay panicked".to_string())?;
            check(
                matches!(&r, Ok(RuntimeResponse::Status(b)) if b.id == block),
                || format!("blocked relay -> {r:?}"),
            )?;
            let timeout = RpcTimeout::new(Duration::from_secs(5)).map_err(|e| format!("{e}"))?;
            for (mut stream, id) in waiting {
                let frame = stream
                    .read_frame(timeout)
                    .map_err(|e| format!("read: {e}"))?;
                let r = decode_relay_reply(frame.payload(), MessageId::new(id)).map_err(te)?;
                check(matches!(r, Ok(RuntimeResponse::Pong)), || {
                    format!("queued {id} -> {r:?}")
                })?;
            }
            Ok(())
        })?;
        wait_stderr(&k, Duration::from_secs(5), |t| {
            t.contains("\"op\":\"relay\",\"kind\":\"ping\",\"result\":\"abandoned\"")
                && t.contains("\"op\":\"relay\",\"kind\":\"ping\",\"result\":\"queue_full\"")
        })?;
        // 去った起動役の 1 件と満杯の 1 件は VM へ渡らない（実行は block と待っていた 3 件だけ）。
        let marks = std::fs::read_to_string(&marker).map_err(|e| format!("marker: {e}"))?;
        check(marks == "start\nrelay\nrelay\nrelay\nrelay\n", || {
            format!("vm marker {marks:?}")
        })?;
        println!(
            "vm_keeper: relays run beside the accept loop and abandoned or excess relays are not run"
        );
        Ok(())
    }

    fn scenario_n() -> Res {
        let s = scratch("n");
        let marker = s.join("marker");
        let mut k = spawn_keeper(&s, &s, 2000, &marker, "k")?;
        let client = KeeperClient::new(&s).map_err(te)?;
        wait_ready(&client, Duration::from_secs(10))?;
        let socket = runtime_dir(&s)?.join(SOCKET_FILE);
        let block = RuntimeId::new("block").map_err(|e| format!("{e}"))?;
        std::thread::scope(|sc| -> Res {
            let blocked =
                sc.spawn(|| client.relay(&RuntimeRequest::State(IdBody { id: block.clone() })));
            wait_file(&marker.with_extension("relaying"), Duration::from_secs(5))?;
            let mut queued = raw_relay(&socket, 200)?;
            // 猶予が過ぎて停止の手順に入ったのを見てから、実行中の 1 件を終わらせる。
            wait_stderr(&k, Duration::from_secs(10), |t| {
                t.contains("vm keeper idle grace elapsed")
            })?;
            File::create(marker.with_extension("release")).map_err(|e| format!("release: {e}"))?;
            let r = blocked
                .join()
                .map_err(|_| "blocked relay panicked".to_string())?;
            check(
                matches!(&r, Ok(RuntimeResponse::Status(b)) if b.id == block),
                || format!("blocked relay -> {r:?}"),
            )?;
            let timeout = RpcTimeout::new(Duration::from_secs(5)).map_err(|e| format!("{e}"))?;
            let frame = queued
                .read_frame(timeout)
                .map_err(|e| format!("read: {e}"))?;
            let r = decode_relay_reply(frame.payload(), MessageId::new(200)).map_err(te)?;
            check(
                matches!(&r, Err(e) if (e.code(), e.message())
                    == (ErrorCode::Unavailable, "the vm keeper is stopping")),
                || format!("queued relay -> {r:?}"),
            )?;
            Ok(())
        })?;
        let st = wait_exit(&mut k.child, Duration::from_secs(10))?;
        check(st.code() == Some(0), || {
            format!("exit {st:?}, stderr {:?}", k.stderr_text())
        })?;
        check(
            k.stderr_text()
                .contains("\"op\":\"relay\",\"kind\":\"ping\",\"result\":\"stopping\""),
            || format!("stderr {:?}", k.stderr_text()),
        )?;
        // 待ち行列の 1 件は VM へ渡らず、VM の停止は実行中の中継の後。
        let marks = std::fs::read_to_string(&marker).map_err(|e| format!("marker: {e}"))?;
        check(marks == "start\nrelay\nstop\n", || {
            format!("vm marker {marks:?}")
        })?;
        println!(
            "vm_keeper: stopping runs no queued relay and stops the vm after the running relay"
        );
        Ok(())
    }

    /// 試験バイナリの複製を許可一覧つきの plugin-macos として置いた `XDG_DATA_HOME` を作る。
    ///
    /// 祖先の所有者と権限も検証されるため `/tmp` は使えない（Linux は `$HOME`、macOS は正規化した `temp_dir()`）。
    fn plugin_data_home() -> Res<TestRoot> {
        let base = if cfg!(target_os = "linux") {
            PathBuf::from(std::env::var_os("HOME").ok_or("HOME must be set")?)
        } else {
            std::env::temp_dir()
                .canonicalize()
                .map_err(|e| format!("temp_dir: {e}"))?
        };
        let root = test_root_at(base.join(format!("fcvk-plugin-{}", std::process::id())));
        let dir = root.join("fandhe-container/plugins");
        let file = "fandhe-container-plugin-macos";
        let place = || -> io::Result<()> {
            let chmod =
                |p: &Path, mode| std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
            std::fs::create_dir_all(&dir)?;
            chmod(&root.join("fandhe-container"), 0o755)?;
            chmod(&dir, 0o755)?;
            std::fs::copy(std::env::current_exe()?, dir.join(file))?;
            chmod(&dir.join(file), 0o755)
        };
        place().map_err(|e| format!("place plugin: {e}"))?;
        let digest = verify_plugin_dir(&dir)
            .and_then(|d| d.verify_file(file.as_ref()))
            .and_then(|f| f.sha256())
            .map_err(|e| format!("plugin digest: {e}"))?;
        let list = dir.join("allowed-sha256sums");
        std::fs::write(&list, format!("{digest}\n"))
            .and_then(|()| std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o644)))
            .map_err(|e| format!("allowlist: {e}"))?;
        Ok(root)
    }

    fn scenario_p() -> Res {
        let data_home = plugin_data_home()?;
        let exit_line = |termination: &str, exit_code: &str, code: &str, bytes, truncated| {
            format!(
                "{{\"level\":\"warn\",\"event\":\"vm_keeper_backend_exit\",\"termination\":\"{termination}\",\"exit_code\":{exit_code},\"code\":{code},\"stderr_bytes\":{bytes},\"stderr_truncated\":{truncated}}}"
            )
        };
        let failed = "UNAVAILABLE: plugin backend call failed with UNAVAILABLE";
        let cases = [
            (
                "die",
                failed,
                exit_line("exited", "7", "\"UNAVAILABLE\"", DIE_STDERR_BYTES, false),
            ),
            (
                "hang",
                failed,
                exit_line("killed", "null", "null", HANG_STDERR_BYTES, true),
            ),
            (
                "bad-reply",
                "INTERNAL: plugin backend call failed with DATA_LOSS",
                exit_line("killed", "null", "null", DIE_STDERR_BYTES, false),
            ),
        ];
        for (name, failed, want) in cases {
            let s = scratch(name);
            let marker = s.join("marker");
            let dir = runtime_dir(&s)?;
            std::fs::write(
                marker.with_extension("plugin"),
                data_home.to_str().ok_or("utf8 path")?,
            )
            .map_err(|e| format!("flag: {e}"))?;
            if name != "die" {
                File::create(dir.join(format!("plugin-{name}")))
                    .map_err(|e| format!("flag: {e}"))?;
            }
            let mut k = spawn_keeper(&s, &s, DEFAULT_GRACE_MS, &marker, "k")?;
            wait_stderr(&k, Duration::from_secs(10), |t| {
                t.contains("vm keeper started")
            })?;
            // 受付は接続を受けるたびに死活を確かめる。VM を失うので、この要求への応答は無い。
            let asked = KeeperClient::new(&s).map_err(te)?.status();
            check(asked.is_err(), || format!("{name}: answered {asked:?}"))?;
            let st = wait_exit(&mut k.child, Duration::from_secs(30))?;
            let log = k.stderr_text();
            check(st.code() == exit_of(ErrorCode::Unavailable), || {
                format!("{name}: exit {st:?}, stderr {log:?}")
            })?;
            for line in [
                &format!("vm_keeper child: check failed: {failed}"),
                "vm_keeper child error: UNAVAILABLE: backend vm lost",
                "vm_keeper child: second stop Ok(NoVm)",
            ] {
                check(log.lines().filter(|l| *l == line).count() == 1, || {
                    format!("{name}: want one {line:?}, stderr {log:?}")
                })?;
            }
            let exits: Vec<&str> = log
                .lines()
                .filter(|l| l.contains("vm_keeper_backend_exit"))
                .collect();
            check(exits == [want.as_str()], || {
                format!("{name}: want {want:?}, got {exits:?}, stderr {log:?}")
            })?;
            check(!log.contains(PLUGIN_STDERR_CANARY), || {
                format!("{name}: plugin stderr leaked: {log:?}")
            })?;
        }
        println!(
            "vm_keeper: a failed or violating ping leaves one backend exit line without plugin stderr"
        );
        Ok(())
    }

    /// 書き込みが止まるまで詰めた socket と、その読み手。
    fn full_stderr() -> io::Result<(UnixStream, UnixStream)> {
        use std::io::Write as _;
        let (mut writer, reader) = UnixStream::pair()?;
        writer.set_nonblocking(true)?;
        while writer.write(&[b'\n'; 4096]).is_ok() {}
        while writer.write(b"\n").is_ok() {}
        writer.set_nonblocking(false)?;
        reader.set_read_timeout(Some(Duration::from_secs(10)))?;
        Ok((writer, reader))
    }

    fn scenario_q() -> Res {
        use std::io::Read as _;
        const SWEEP: &str = "{\"event\":\"plugin_sweep_one_shot\",\"op\":\"plugin.sweep_one_shot\",\"success\":false,\"error_code\":\"FAILED_PRECONDITION\",\"incomplete\":false}";
        let one_sweep_line = |case: &str, text: &str| {
            // 回転ログは行の頭に出どころ（`stderr `）を付ける。
            let lines = text.lines().map(|l| l.strip_prefix("stderr ").unwrap_or(l));
            let n = lines.filter(|l| *l == SWEEP).count();
            check(n == 1, || format!("{case}: {n} sweep lines in {text:?}"))
        };
        // 走査位置ヒントの名前がディレクトリだと、排他を確かめられず掃除を始めない。
        let prepare = |tag: &str, flags: &[&str]| -> Res<(TestRoot, PathBuf, PathBuf)> {
            let s = scratch(tag);
            let marker = s.join("marker");
            let dir = runtime_dir(&s)?;
            std::fs::create_dir(dir.join("fcsweep-cursor")).map_err(|e| format!("block: {e}"))?;
            for ext in flags {
                File::create(marker.with_extension(ext)).map_err(|e| format!("flag: {e}"))?;
            }
            Ok((s, marker, dir))
        };
        // 起動できる道は猶予後に 0 で終わり、起動できない道は起動の失敗のコードで終わる。
        for (tag, flags, want, marks) in [
            ("q1", &[][..], Some(0), Some("start\nstop\n")),
            (
                "q2",
                &["nostart"][..],
                exit_of(ErrorCode::Unavailable),
                None,
            ),
        ] {
            let (s, marker, _) = prepare(tag, flags)?;
            let (full, mut reader) = full_stderr().map_err(|e| format!("full stderr: {e}"))?;
            let child = spawn_with(OwnedFd::from(full).into(), &s, 300, &marker)
                .map_err(|e| format!("spawn keeper: {e}"))?;
            let stderr = PathBuf::new();
            let mut k = Keeper { child, stderr };
            // 詰まったままで起動するのを見届けてから、読み手を空ける。
            let until = Instant::now() + Duration::from_secs(10);
            while marks.is_some() && !marker.exists() && Instant::now() < until {
                std::thread::sleep(Duration::from_millis(10));
            }
            let started = marker.exists();
            let mut text = String::new();
            reader
                .read_to_string(&mut text)
                .map_err(|e| format!("{tag}: read stderr: {e}"))?;
            let text = text.trim_start();
            let st = wait_exit(&mut k.child, Duration::from_secs(10))?;
            check(started == marks.is_some() && st.code() == want, || {
                format!("{tag}: started {started}, exit {st:?}, stderr {text:?}")
            })?;
            let marked = std::fs::read_to_string(&marker).ok();
            check(marked.as_deref() == marks, || format!("{tag}: {marked:?}"))?;
            one_sweep_line(tag, text)?;
        }
        // 本番の入口は回転ログへ書くので、stderr は詰まったままでよい。plugin の無い発見の起点を渡し、起動の検査を
        // 通った後の発見の失敗で終わらせる（system の置き場に plugin-macos が無い前提）。
        let (s, marker, dir) = prepare("q3", &["main"])?;
        std::fs::write(
            marker.with_extension("plugin"),
            s.to_str().ok_or("utf8 path")?,
        )
        .map_err(|e| format!("flag: {e}"))?;
        let (full, _reader) = full_stderr().map_err(|e| format!("full stderr: {e}"))?;
        let child = spawn_with(OwnedFd::from(full).into(), &s, 300, &marker)
            .map_err(|e| format!("spawn keeper: {e}"))?;
        let stderr = dir.join("vm-keeper-events.log");
        let ended_in_log = Keeper { child, stderr };
        // `presink` ではログを差し込めず、行は stderr へ出る。
        let (s, marker, _) = prepare("q4", &["main", "presink"])?;
        let ended_in_stderr = spawn_keeper(&s, &s, 300, &marker, "k")?;
        for (tag, mut k, want) in [
            (
                "q3",
                ended_in_log,
                "platform backend plugin is not installed",
            ),
            (
                "q4",
                ended_in_stderr,
                "stderr writer can only be installed once before first use",
            ),
        ] {
            let st = wait_exit(&mut k.child, Duration::from_secs(20))?;
            let text = k.stderr_text();
            let ended = st.code() == exit_of(ErrorCode::FailedPrecondition) && text.contains(want);
            check(ended, || format!("{tag}: exit {st:?}, output {text:?}"))?;
            one_sweep_line(tag, &text)?;
        }
        println!(
            "vm_keeper: a failed leftover sweep neither blocks the vm start nor loses or repeats its line"
        );
        Ok(())
    }

    pub(super) fn main() -> ExitCode {
        let args: Vec<String> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("--vm-keeper-child") {
            return child_main(&args);
        }
        std::thread::spawn(|| {
            std::thread::sleep(WATCHDOG);
            eprintln!("WATCHDOG EXPIRED: vm_keeper did not finish within {WATCHDOG:?}");
            std::process::exit(124);
        });
        let scenarios: [(&str, Scenario); 17] = [
            ("A", scenario_a),
            ("B", scenario_b),
            ("C", scenario_c),
            ("D", scenario_d),
            ("E", scenario_e),
            ("F", scenario_f),
            ("G", scenario_g),
            ("H", scenario_h),
            ("I", scenario_i),
            ("J", scenario_j),
            ("K", scenario_k),
            ("L", scenario_l),
            ("M", scenario_m),
            ("N", scenario_n),
            ("O", scenario_o),
            ("P", scenario_p),
            ("Q", scenario_q),
        ];
        for (name, f) in scenarios {
            if let Err(e) = f() {
                eprintln!("vm_keeper: scenario {name} FAILED: {e}");
                return ExitCode::FAILURE;
            }
        }
        println!("vm_keeper: all scenarios ok");
        ExitCode::SUCCESS
    }
}

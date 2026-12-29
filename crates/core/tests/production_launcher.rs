//! 本番 `ProcessLauncher`（`oci_runtime::ProductionLauncher`）を `create` → `start` 経由で実プロセスに通す結合試験
//! （CORE-1・CORE-2・CORE-5・SEC-1・SEC-5・REPAIR-3・REPAIR-12・TASK-29）。
//!
//! `start` が検証して組み立てた `LaunchSpec` を、本番 launcher が中間プロセス経由で PID 1 として起動するところまでを
//! 親から具体値で照合する（模擬 launcher の `oci_start.rs` / `oci_lifecycle.rs` では通らない経路）。照合内容と期待する
//! ErrorCode は各 `scenario_*` の doc、成功行（CI が試験ソースの文字列から導出して照合）はコードにある。
//!
//! # シナリオ
//! - 起動: A（正常）・B（失敗で何も残さない）・B2（消えた cgroup）・B3（`pids.max` が 1）・C（複数スレッドは拒否）・dropped-handle・
//!   P・R（entrypoint の解決）・S・X（entrypoint の拒否）
//! - mount: D・DV・U（bind）・E・F・G・H（bind の拒否）・Y（読み取り専用 rootfs）・OV（overlay の rootfs）・
//!   S（起動オプション）・V（sysctls）
//! - 実行後の制限: J・T（capability）・K（seccomp の SIGSYS）・Q（`exit_signal` の記録）
//! - namespace・端末・入力: W・W-net・W-shm・W-uts（pod への join）・N・Z・A-attach・pinned-netns（ネットワーク）・pty-init・pty-init-with-init・
//!   pty-init-shared-dev・STDIN
//! - 範囲写像（`FANDHE_CONTAINER_TEST_ID_HELPER=1` の時だけ。`uidmap`・subuid / subgid の自ユーザー行・`USER` が要る）:
//!   I・S・補助グループ・N・A-attach。root 実行では launch の拒否（状態 Created・子なし）だけを照合する（SEC-5）
//!
//! # 前提と実機前提テストとしての分離
//! Linux 6.12 以上（Landlock ABI 6 以上。満たさないと launcher が起動を拒否して失敗する。CORE-5）・非特権 user namespace を
//! 許可するホスト・委譲された cgroup v2 サブツリー（`DelegatedCgroup::detect`）が要る。
//! 動的リンクのためホストの共有ライブラリを
//! rootfs へコピーする（ネットワークは不要）。
//! GitHub ホステッド runner で保証できないため `-- --ignored` 指定時のみ実行し（ci.md「実機前提テスト」）、
//! user namespace の拒否・Landlock ABI 不足・cgroup の委譲無しを含む失敗はすべて失敗として扱う。
//! 同一 cgroup に他プロセスがいると `prepare` が失敗する。前提欠如の失敗行・既知の制約（REPAIR-3）は `linux::run` の
//! doc。実行手順（委譲スコープ内でバイナリを直接実行）:
//!
//! ```text
//! cargo test -p fandhe-container-core --test production_launcher --no-run
//! systemd-run --user --scope -p Delegate=yes <target/debug/deps/production_launcher-XXXX> --ignored
//! ```

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("production_launcher: Linux only, not applicable on this OS");
}

#[cfg(all(
    target_os = "linux",
    not(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
fn main() {
    println!("production_launcher: x86_64/aarch64 only, not applicable on this architecture");
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn main() {
    // 子（コンテナ内）は同じバイナリを `--container-probe` で再実行したもの。
    if std::env::args().any(|a| a == "--container-probe") {
        linux::probe();
        return;
    }
    // 前提欠如の分類の自己照合（既定のテスト集合でも常に走る。REPAIR-12）。
    linux::self_check_precondition();
    real_entry::precondition::self_check();
    if std::env::args().any(|a| a == "--ignored") {
        linux::run();
    } else {
        println!(
            "production_launcher: ignored (real-machine test; run with `-- --ignored`, see AGENTS.md)"
        );
    }
}

// rootfs 構築の部品（`mkdir`・`install_binary_at`）を rootless 系の試験と共有する（REPAIR-1）。
// 本試験が使うのはその 2 つだけで、直接ステージ経路の部品は `seccomp` 専用、報告の部品は rootless 系専用の
// ため、未使用になる項目は real_entry.rs 側で個別に理由つきの dead_code 抑止を
// 付けている（モジュール全体には抑止しない）。
#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "support/real_entry.rs"]
mod real_entry;

#[cfg(target_os = "linux")]
#[path = "support/proc_status.rs"]
mod proc_status;

#[cfg(target_os = "linux")]
#[path = "support/scratch_root.rs"]
mod scratch_root;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod linux {
    use super::{real_entry, scratch_root};
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{
        AUDIT_LOG_FILE_NAME, AuditLayer, AuditRecord, AuditSink, ControlAuditRelay, FileAuditSink,
    };
    use fandhe_container_core::capabilities::OCI_DEFAULT_CAPABILITIES;
    use fandhe_container_core::cgroups::{
        CgroupName, ContainerCgroup, Controller, ControllerSet, CpuMax, CpuQuota, MemoryLimit,
        MemoryLimits, PidsMax,
    };
    use fandhe_container_core::exec::{
        ChildExit, DevptsGidSource, EscapeSyscallProbe, IsolationPrivilege, ProbeOutcome,
        SeccompProbeRecord, emit_diagnostic_line, escape_probe_mount, fork_into_cgroup_for_test,
        probe_denied_syscalls_for_test, probe_escape_syscall, probe_kcmp_self_for_test,
    };
    use fandhe_container_core::injected_files::{
        InjectedContent, InjectedFileMode, InjectedFileSet, InjectedFileSpec,
    };
    use fandhe_container_core::observability::{OpRecorder, OpStats};
    use fandhe_container_core::oci_runtime::{
        AttachableNamespaces, CgroupRemoval, ContainerCgroupRemover, ContainerImage,
        ContainerImageRefs, ImageManifestDigest, ImageRefGeneration, ImageRefRegistration,
        ImageRefRelease, LaunchIpcMode, LaunchNetworkMode, LaunchOptions, LaunchStdinMode,
        NetnsAttachHook, PodShmSource, PrePivotHook, PrePivotReport, ProcessExit, ProcessLauncher,
        ProductionLauncher, StartTimeouts, SubordinateIdSource, claim_start_awaiting_netns, create,
        create_with_image, delete_releasing_image_ref, start,
    };
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::tmpfs::{TmpfsMountSet, TmpfsMountSpec};
    use fandhe_container_core::traits::{
        CgroupScope, CleanupOutcome, ContainerId, ContainerState, ContainerStatus, CreateRequest,
        DeleteRequest, ErrorCode, GetStateRequest, StartRequest, StateRevision, StateStore,
        TraitError, UpdateStateRequest,
    };
    use serde_json::json;

    /// launcher が子を作る直前（`cgroup_join_source` の呼び出し時。start の検証より後）に 1 回だけ実行する処理
    /// （シナリオ H が状態ルートを改名する）。
    type PreSpawnHook = Box<dyn FnOnce() + Send>;
    static PRE_SPAWN_HOOK: std::sync::Mutex<Option<PreSpawnHook>> = std::sync::Mutex::new(None);

    /// コンテナ内の hostname（config と照合する固有値）。
    const HOSTNAME: &str = "fandhe-prod-launcher";
    /// プローブが `READY` を出した後に待ち続ける（親が terminate するまで生存させる）。
    const PROBE_READY: &str = "READY";
    /// シナリオ D でコンテナ内が bind 先へ書く固定の内容（親がホスト側の同名ファイルと完全一致で照合する）。
    const BIND_CONTENT: &str = "written inside the container\n";
    /// シナリオ D の bind 先のコンテナ内パスと、書くファイル名。
    const BIND_DEST: &str = "/data";
    const BIND_FILE: &str = "from-container";
    /// シナリオ DV（`/dev` 配下の bind の許可リスト）: ホスト側の元に置く初期の内容と、コンテナ内が書く内容。
    const DEV_TERM_SEED: &str = "host-termination-seed\n";
    const DEV_TERM_WRITTEN: &str = "container-wrote-termination\n";
    const DEV_SHM_SEED: &str = "host-shm-seed\n";
    const DEV_SHM_WRITTEN: &str = "container-wrote-shm\n";
    /// シナリオ S（起動オプション。SUP-12・CORE-5・SEC-1）の注入ファイルの
    /// コンテナ内パス・内容（ダミー値）・モード。
    const LO_SECRET_PATH: &str = "/secrets/token";
    const LO_SECRET_CONTENT: &str = "dummy-secret-for-launch-options-test";
    const LO_SECRET_MODE: u32 = 0o440;
    /// シナリオ S で指定する tmpfs のコンテナ内パス。
    const LO_TMPFS_DEST: &str = "/run";
    /// シナリオ CDI（GPU-2・CORE-6・SEC-5）: ホストの `/dev/null` を bind して置く CDI のノードのコンテナ内パス。
    const CDI_NODE_PATH: &str = "/dev/cdi-null";
    /// シナリオ CDI-M（GPU-2・SEC-1）: 起動オプションの CDI の mount のコンテナ内パスと、元に置くファイルの名前・内容。
    const CDI_MOUNT_PATH: &str = "/cdi-lib";
    const CDI_MOUNT_FILE: &str = "libcdi.so";
    const CDI_MOUNT_CONTENT: &str = "cdi-mount-content\n";
    /// シナリオ Y（読み取り専用 rootfs）: 試験が rootfs に先に置く既存ファイル・内容と、rw の bind に書く内容。
    const RO_MARKER_FILE: &str = "ro-marker";
    const RO_MARKER_CONTENT: &str = "ro-marker-original\n";
    const RO_DATA_FILE: &str = "y";
    const RO_DATA_CONTENT: &str = "written-to-rw-bind-under-readonly-root\n";
    /// シナリオ OV（overlay の rootfs）: lower に置く既存ファイルと内容、コンテナ内が追記・新規作成する内容。
    const OV_MARKER_FILE: &str = "ov-marker";
    const OV_MARKER_CONTENT: &str = "from lower\n";
    const OV_APPENDED: &str = "appended in container\n";
    const OV_NEW_FILE: &str = "ov-new";
    const OV_NEW_CONTENT: &str = "created in container\n";
    /// 1 行の長さの上限（無制限確保を避ける。REPAIR-5 と同趣旨）。
    const LINE_MAX: u64 = 4096;
    /// 受け取る行数の上限。
    const LINES_MAX: usize = 256;

    /// 1 件の待ちの上限。`FANDHE_CONTAINER_TEST_TIMEOUT_SECS`（未設定・不正値は 10 秒）。`StartTimeouts` が
    /// `START_TIMEOUT_MAX`（600 秒）以下を要求するため 295 秒に丸める。
    fn timeout() -> Duration {
        let secs = std::env::var("FANDHE_CONTAINER_TEST_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|s| *s >= 1)
            .map_or(10, |s| s.min(295));
        Duration::from_secs(secs)
    }

    fn timeouts() -> StartTimeouts {
        let t = timeout();
        StartTimeouts::new(t, t, t).expect("start timeouts")
    }

    fn is_root() -> bool {
        status_field("/proc/self/status", "Uid:")
            .and_then(|v| v.split_whitespace().nth(1).map(str::to_string))
            .as_deref()
            == Some("0")
    }

    /// 適用前の kcmp 対照の分類（CORE-5・SEC-4・REPAIR-12。純関数で自己照合する）。
    #[derive(Debug, PartialEq)]
    enum KcmpPrecondition {
        Ok,
        /// 外側の環境が kcmp を errno で拒否している（試験環境の問題で、フィルタの回帰ではない）。
        Denied {
            errno: i32,
        },
        /// 判定不能（`Unsupported`・`Failed`）。前提欠如とは断定しない。
        Unknown,
    }

    fn classify_kcmp_before(outcome: ProbeOutcome) -> KcmpPrecondition {
        match outcome {
            ProbeOutcome::Ok => KcmpPrecondition::Ok,
            ProbeOutcome::Errno(errno) => KcmpPrecondition::Denied { errno },
            ProbeOutcome::Unsupported | ProbeOutcome::Failed => KcmpPrecondition::Unknown,
        }
    }

    /// 前提欠如の panic メッセージ（1 行目で前提欠如と回帰を判別でき、値から決まるヒントだけを添える）。
    fn precondition_message(errno: i32, seccomp_before: &str) -> String {
        let hint = match (errno, seccomp_before) {
            (1, "0") => "kcmp is denied by something other than seccomp (e.g. an LSM)",
            (1, _) => {
                "an outer seccomp filter denies kcmp (e.g. Docker's default seccomp profile under make docker-ci)"
            }
            (38, _) => "the kernel does not provide kcmp (CONFIG_KCMP)",
            _ => "the environment denies kcmp",
        };
        format!(
            "production_launcher: PRECONDITION FAILED (test environment, not a seccomp filter regression): \
             kcmp(self, self, KCMP_VM) was denied with errno {errno} before the built-in seccomp stage \
             (Seccomp: {seccomp_before}).\n\
             hint: {hint}.\n\
             Run it on the host: cargo test -p fandhe-container-core --test production_launcher --no-run, then \
             systemd-run --user --scope -p Delegate=yes <binary> --ignored. See AGENTS.md production_launcher."
        )
    }

    /// 分類とメッセージの自己照合（`main` から既定集合でも毎回走らせる）。
    pub fn self_check_precondition() {
        assert_eq!(classify_kcmp_before(ProbeOutcome::Ok), KcmpPrecondition::Ok);
        assert_eq!(
            classify_kcmp_before(ProbeOutcome::Errno(1)),
            KcmpPrecondition::Denied { errno: 1 }
        );
        assert_eq!(
            classify_kcmp_before(ProbeOutcome::Unsupported),
            KcmpPrecondition::Unknown
        );
        assert_eq!(
            classify_kcmp_before(ProbeOutcome::Failed),
            KcmpPrecondition::Unknown
        );
        let msg = precondition_message(1, "2");
        assert_eq!(
            msg.lines().next(),
            Some(
                "production_launcher: PRECONDITION FAILED (test environment, not a seccomp filter regression): kcmp(self, self, KCMP_VM) was denied with errno 1 before the built-in seccomp stage (Seccomp: 2)."
            )
        );
        assert!(msg.contains("--ignored"), "{msg}");
        assert!(msg.contains("make docker-ci"), "{msg}");
        assert!(precondition_message(38, "0").contains("CONFIG_KCMP"));
    }

    /// `/proc/<x>/status` 形式のファイルから、`key` で始まる行の値（key の後ろ）を返す。
    fn status_field(path: &str, key: &str) -> Option<String> {
        std::fs::read_to_string(path)
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_string()))
    }

    /// 呼び出しプロセスの子（全スレッド分）の pid 一覧。
    fn children_of_self() -> Vec<String> {
        let mut out = Vec::new();
        let tasks = std::fs::read_dir("/proc/self/task").expect("read /proc/self/task");
        for t in tasks {
            let t = t.expect("task entry");
            if let Ok(s) = std::fs::read_to_string(t.path().join("children")) {
                out.extend(s.split_whitespace().map(str::to_string));
            }
        }
        out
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

    /// 呼び出しプロセスが単一スレッドに戻るのを待つ（fork の前提。join 済みスレッドの消滅は僅かに遅れ得る）。
    fn wait_single_thread() {
        assert!(
            eventually(|| status_field("/proc/self/status", "Threads:").as_deref() == Some("1")),
            "the test process must be single-threaded before a launch"
        );
    }

    // ----- コンテナ内プローブ ------------------------------------------------------------------------------

    /// rdev の major（glibc の `gnu_dev_major`）。
    fn dev_major(rdev: u64) -> u64 {
        ((rdev >> 8) & 0xfff) | ((rdev >> 32) & !0xfff)
    }

    /// rdev の minor（glibc の `gnu_dev_minor`）。
    fn dev_minor(rdev: u64) -> u64 {
        (rdev & 0xff) | ((rdev >> 12) & !0xff)
    }

    /// コンテナ内で動くプローブ。観測値を `KEY value` 形式の固定語彙で stdout へ出し、`READY` の後は親が
    /// 終了させるまで待つ。
    pub fn probe() {
        let mut out = std::io::stdout();
        let mut emit = |line: String| {
            writeln!(out, "{line}").expect("write probe line");
            out.flush().expect("flush probe line");
        };
        emit(format!("PID {}", std::process::id()));
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").map_or_else(
            |e| format!("error:{:?}", e.kind()),
            |s| s.trim().to_string(),
        );
        emit(format!("HOSTNAME {hostname}"));
        let cgroup = std::fs::read_to_string("/proc/self/cgroup").map_or_else(
            |e| format!("error:{:?}", e.kind()),
            |s| s.trim().to_string(),
        );
        emit(format!("CGROUP {cgroup}"));
        let field = |key: &str| {
            status_field("/proc/self/status", key).unwrap_or_else(|| "missing".to_string())
        };
        emit(format!("NONEWPRIVS {}", field("NoNewPrivs:")));
        emit(format!("SECCOMP {}", field("Seccomp:")));
        for name in ["null", "zero", "full", "random", "urandom", "tty"] {
            let line = match std::fs::symlink_metadata(format!("/dev/{name}")) {
                Ok(m) if m.file_type().is_char_device() => {
                    format!(
                        "DEV {name} c {}:{}",
                        dev_major(m.rdev()),
                        dev_minor(m.rdev())
                    )
                }
                Ok(_) => format!("DEV {name} not-char"),
                Err(e) => format!("DEV {name} error:{:?}", e.kind()),
            };
            emit(line);
        }
        for name in ["fd", "stdin", "stdout", "stderr"] {
            let target = std::fs::read_link(format!("/dev/{name}")).map_or_else(
                |e| format!("error:{:?}", e.kind()),
                |p| p.display().to_string(),
            );
            emit(format!("LINK {name} {target}"));
        }
        for name in ["pts", "shm"] {
            emit(format!(
                "DIR {name} {}",
                Path::new(&format!("/dev/{name}")).is_dir()
            ));
        }
        let wrote = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .and_then(|mut f| f.write_all(b"x"));
        emit(format!(
            "DEVNULL_WRITE {}",
            wrote.map_or_else(|e| format!("error:{:?}", e.kind()), |()| "ok".to_string())
        ));
        let mut buf = [0u8; 16];
        let read = std::fs::File::open("/dev/zero").and_then(|mut f| f.read(&mut buf));
        emit(format!(
            "DEVZERO_READ {}",
            read.map_or_else(|e| format!("error:{:?}", e.kind()), |n| n.to_string())
        ));
        // シナリオ L〜O・I の拡張(OCI-1・SEC-5): 作業ディレクトリと実・実効・保存・FS の uid / gid。
        let cwd = std::fs::read_link("/proc/self/cwd").map_or_else(
            |e| format!("error:{:?}", e.kind()),
            |p| p.display().to_string(),
        );
        emit(format!("CWD {cwd}"));
        for (name, key) in [("UIDS", "Uid:"), ("GIDS", "Gid:")] {
            emit(format!(
                "{name} {}",
                field(key).split_whitespace().collect::<Vec<_>>().join(",")
            ));
        }
        // シナリオ I の拡張（補助グループ。OCI-1・SEC-5・CORE-6）: `Groups:` をカンマ区切りで出す（空なら空文字）。
        emit(format!(
            "GROUPS {}",
            field("Groups:")
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(",")
        ));
        // シナリオ K（exec 後の seccomp の識別的な拒否）: 禁止 syscall を 1 件発行する。フィルタが効いていれば
        // SIGSYS で終了して戻らない。戻った場合（フィルタ欠落）は固定語彙の行を出して正常終了し、
        // 親が失敗にする。
        let args: Vec<String> = std::env::args().collect();
        if let Some(i) = args.iter().position(|a| a == "--seccomp-kill") {
            let name = args.get(i + 1).map_or("missing", String::as_str);
            let which = match name {
                "unshare" => EscapeSyscallProbe::Unshare,
                "ptrace" => EscapeSyscallProbe::Ptrace,
                "kexec_load" => EscapeSyscallProbe::KexecLoad,
                other => panic!("unknown seccomp-kill probe {other}"),
            };
            emit(format!("SECCOMP_KILL_ATTEMPT {name}"));
            let outcome = probe_escape_syscall(which);
            emit(format!("SECCOMP_KILL_RETURNED {outcome:?}"));
            std::process::exit(0);
        }
        // シナリオ J（exec 後の capability と seccomp の実効）。
        if args.iter().any(|a| a == "--with-restrictions") {
            for key in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
                emit(format!("CAP {key} {}", field(&format!("{key}:"))));
            }
            // PID 1 かつ `Seccomp: 2` のときだけ発行される安全な入口。`mount` は seccomp が `EPERM` で拒否する。
            emit(format!("SECCOMP_MOUNT {:?}", escape_probe_mount()));
            // exec 後の PID 1 の記録（`kcmp` の errno を識別的に照合する）。入口は PID 1 かつ `Seccomp: 2` でだけ発行する。
            match probe_denied_syscalls_for_test() {
                Ok(rec) => {
                    for line in rec.render().lines() {
                        emit(format!("SECCOMP_RECORD {line}"));
                    }
                }
                Err(e) => emit(format!("SECCOMP_RECORD_ERROR {:?}", e.code)),
            }
            // 許可された syscall（`openat`・`read`）の対照。拒否一辺倒のフィルタ（全拒否）と区別する。
            let control = std::fs::read_to_string("/proc/thread-self/status");
            emit(format!(
                "SECCOMP_CONTROL {}",
                control.map_or_else(|e| format!("error:{:?}", e.kind()), |_| "ok".to_string())
            ));
        }
        // シナリオ pty-init(端末つき起動。CRI-6・SEC-1・CORE-5): fd 0〜2 の pty の slave・セッション・制御端末を出す。
        if args.iter().any(|a| a == "--tty-report") {
            tty_report_probe(&mut emit);
        }
        // シナリオ N(Loopback モード。NET-6・CORE-6): 新しい netns の識別子・インターフェース・自己宛て UDP 配送を出す。
        if args.iter().any(|a| a == "--net-loopback") {
            net_loopback_probe(&mut emit);
        }
        // シナリオ STDIN(SUP-7・CRI-6・SEC-1): fd 0 が pipe であること、親が書いた 1 行、書き込み端を閉じた後の EOF
        // (EOF が来る = コンテナ側のどこにも書き込み端の複製が残っていない)を出す。親が書くまでここで待つ。
        if args.iter().any(|a| a == "--with-stdin") {
            let kind = std::fs::read_link("/proc/self/fd/0").map_or_else(
                |e| format!("error:{:?}", e.kind()),
                |p| {
                    p.to_string_lossy()
                        .split('[')
                        .next()
                        .unwrap_or("")
                        .to_string()
                },
            );
            emit(format!("STDIN_KIND {kind}"));
            let mut stdin = std::io::stdin().lock();
            let mut line = String::new();
            let n = stdin.read_line(&mut line);
            emit(format!(
                "STDIN_LINE {}",
                n.map_or_else(
                    |e| format!("error:{:?}", e.kind()),
                    |_| line.trim_end().to_string()
                )
            ));
            let mut rest = Vec::new();
            let eof = stdin.read_to_end(&mut rest);
            emit(format!(
                "STDIN_EOF {}",
                eof.map_or_else(
                    |e| format!("error:{:?}", e.kind()),
                    |n| format!("bytes={n}")
                )
            ));
        }
        // シナリオ V(sysctls の適用。CRI-2・CORE-3): コンテナ内の IPC namespace の `kernel.shmmax` を出す。
        if args.iter().any(|a| a == "--with-sysctl") {
            let v = std::fs::read_to_string("/proc/sys/kernel/shmmax").map_or_else(
                |e| format!("error:{:?}", e.kind()),
                |s| s.trim().to_string(),
            );
            emit(format!("SYSCTL_SHMMAX {v}"));
        }
        // シナリオ D（bind mount）: bind 先へ固定の内容を書き、mountinfo 上のマウントオプションを出す。
        if std::env::args().any(|a| a == "--with-bind") {
            let wrote = std::fs::write(format!("{BIND_DEST}/{BIND_FILE}"), BIND_CONTENT);
            emit(format!(
                "BIND_WRITE {}",
                wrote.map_or_else(|e| format!("error:{:?}", e.kind()), |()| "ok".to_string())
            ));
            let opts = std::fs::read_to_string("/proc/self/mountinfo").map_or_else(
                |e| format!("error:{:?}", e.kind()),
                |info| {
                    info.lines()
                        .filter_map(|l| {
                            let f: Vec<&str> = l.split_whitespace().collect();
                            (f.get(4).copied() == Some(BIND_DEST))
                                .then(|| f.get(5).copied().unwrap_or("").to_string())
                        })
                        .next_back()
                        .unwrap_or_else(|| "not-mounted".to_string())
                },
            );
            emit(format!("BIND_OPTS {opts}"));
        }
        // シナリオ DV（`/dev` 配下の bind の許可リスト）: `/dev/termination-log`・`/dev/shm` の bind を読み書きし、
        // mountinfo 上の `/dev/shm` のマウント数と各オプションを出す。`--with-dev-binds-ro` は `/dev/shm` が `ro` の bind の構成で、
        // 書き込みの errno（EROFS=30）だけを出す。
        let dev_rw = std::env::args().any(|a| a == "--with-dev-binds");
        let dev_ro = std::env::args().any(|a| a == "--with-dev-binds-ro");
        if dev_rw || dev_ro {
            let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            let rows = |dest: &str| -> Vec<String> {
                info.lines()
                    .filter_map(|l| {
                        let f: Vec<&str> = l.split_whitespace().collect();
                        (f.get(4).copied() == Some(dest))
                            .then(|| f.get(5).copied().unwrap_or("").to_string())
                    })
                    .collect()
            };
            let shm = rows("/dev/shm");
            emit(format!("DEV_SHM_COUNT {}", shm.len()));
            emit(format!(
                "DEV_SHM_OPTS {}",
                shm.last().map_or("none", String::as_str)
            ));
            if dev_rw {
                let term = rows("/dev/termination-log");
                emit(format!("DEV_TERM_COUNT {}", term.len()));
                emit(format!(
                    "DEV_TERM_OPTS {}",
                    term.last().map_or("none", String::as_str)
                ));
                emit(format!(
                    "DEV_TERM_READ {}",
                    std::fs::read_to_string("/dev/termination-log").map_or_else(
                        |e| format!("error:{:?}", e.kind()),
                        |s| s.trim().to_string()
                    )
                ));
                emit(format!(
                    "DEV_TERM_WRITE {}",
                    std::fs::write("/dev/termination-log", DEV_TERM_WRITTEN)
                        .map_or_else(|e| format!("error:{:?}", e.kind()), |()| "ok".to_string())
                ));
                emit(format!(
                    "DEV_SHM_READ {}",
                    std::fs::read_to_string("/dev/shm/seed").map_or_else(
                        |e| format!("error:{:?}", e.kind()),
                        |s| s.trim().to_string()
                    )
                ));
                emit(format!(
                    "DEV_SHM_WRITE {}",
                    std::fs::write("/dev/shm/from-container", DEV_SHM_WRITTEN)
                        .map_or_else(|e| format!("error:{:?}", e.kind()), |()| "ok".to_string())
                ));
            } else {
                emit(format!(
                    "DEV_SHM_WRITE {}",
                    std::fs::write("/dev/shm/denied", "x").map_or_else(
                        |e| e
                            .raw_os_error()
                            .map_or("none".to_string(), |n| n.to_string()),
                        |()| "ok".to_string()
                    )
                ));
            }
        }
        // シナリオ U（`rslave` の bind）: bind 先のマウントの optional fields（`master:N` など）を出す。
        if std::env::args().any(|a| a == "--with-rslave") {
            let optional = std::fs::read_to_string("/proc/self/mountinfo").map_or_else(
                |e| format!("error:{:?}", e.kind()),
                |info| {
                    info.lines()
                        .filter_map(|l| {
                            let f: Vec<&str> = l.split_whitespace().collect();
                            (f.get(4).copied() == Some(BIND_DEST)).then(|| {
                                f.iter()
                                    .skip(6)
                                    .take_while(|x| **x != "-")
                                    .copied()
                                    .collect::<Vec<_>>()
                                    .join(",")
                            })
                        })
                        .next_back()
                        .unwrap_or_else(|| "not-mounted".to_string())
                },
            );
            emit(format!("RSLAVE_OPTIONAL {optional}"));
        }
        // シナリオ Y（読み取り専用 rootfs）: rootfs への書き込みの errno（VFS の EROFS=30 か、Landlock だけが止めた
        // EACCES=13 かを区別する）・`/` と `/proc` の per-mount オプション・書き込み可能であるべきマウントへの書き込み。
        if std::env::args().any(|a| a == "--with-readonly-root") {
            let errno = |r: std::io::Result<()>| {
                r.map_or_else(
                    |e| {
                        e.raw_os_error()
                            .map_or("none".to_string(), |n| n.to_string())
                    },
                    |()| "ok".to_string(),
                )
            };
            emit(format!(
                "RO_CREATE {}",
                errno(
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open("/ro-probe-new")
                        .map(|_| ())
                )
            ));
            emit(format!(
                "RO_WRITE {}",
                errno(
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(format!("/{RO_MARKER_FILE}"))
                        .map(|_| ())
                )
            ));
            emit(format!(
                "RO_MKDIR {}",
                errno(std::fs::create_dir("/ro-dir"))
            ));
            let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            let opts_of = |dest: &str| -> String {
                info.lines()
                    .filter_map(|l| {
                        let f: Vec<&str> = l.split_whitespace().collect();
                        (f.get(4).copied() == Some(dest))
                            .then(|| f.get(5).copied().unwrap_or("").to_string())
                    })
                    .next_back()
                    .unwrap_or_else(|| "not-mounted".to_string())
            };
            emit(format!("RO_ROOT_OPTS {}", opts_of("/")));
            emit(format!("RO_PROC_OPTS {}", opts_of("/proc")));
            emit(format!(
                "RO_RUN {}",
                errno(std::fs::write("/run/y", RO_DATA_CONTENT))
            ));
            emit(format!(
                "RO_SHM {}",
                errno(std::fs::write("/dev/shm/y", RO_DATA_CONTENT))
            ));
            emit(format!(
                "RO_DEVNULL {}",
                errno(std::fs::write("/dev/null", RO_DATA_CONTENT))
            ));
            emit(format!(
                "RO_DATA {}",
                errno(std::fs::write(
                    format!("{BIND_DEST}/{RO_DATA_FILE}"),
                    RO_DATA_CONTENT
                ))
            ));
        }
        // シナリオ S（起動オプション）: IPC namespace の識別子・指定 tmpfs の種別・`/dev/shm` の有無・注入ファイル。
        if std::env::args().any(|a| a == "--with-launch-options") {
            let ipc = std::fs::read_link("/proc/self/ns/ipc").map_or_else(
                |e| format!("error:{:?}", e.kind()),
                |p| p.display().to_string(),
            );
            emit(format!("LO_IPC {ipc}"));
            let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            // mountinfo の 5 番目がマウント先、`-` の次が fs 種別。
            let fstype_of = |dest: &str| -> String {
                info.lines()
                    .filter_map(|l| {
                        let f: Vec<&str> = l.split_whitespace().collect();
                        let dash = f.iter().position(|x| *x == "-")?;
                        (f.get(4).copied() == Some(dest))
                            .then(|| f.get(dash + 1).copied().unwrap_or("").to_string())
                    })
                    .next_back()
                    .unwrap_or_else(|| "not-mounted".to_string())
            };
            emit(format!(
                "LO_TMPFS {LO_TMPFS_DEST} {}",
                fstype_of(LO_TMPFS_DEST)
            ));
            emit(format!("LO_SHM {}", fstype_of("/dev/shm")));
            emit(format!("LO_SECRET_DIR {}", fstype_of("/secrets")));
            let content = std::fs::read_to_string(LO_SECRET_PATH)
                .unwrap_or_else(|e| format!("error:{:?}", e.kind()));
            emit(format!("LO_SECRET {content}"));
            let mode = std::fs::metadata(LO_SECRET_PATH).map_or_else(
                |e| format!("error:{:?}", e.kind()),
                |m| format!("{:o}", m.permissions().mode() & 0o777),
            );
            emit(format!("LO_SECRET_MODE {mode}"));
        }
        // シナリオ CDI: ノードの種別と rdev・宛先のマウント数・`O_RDWR` での書き込みと開き直し。ioctl は std で
        // 確かめられないため open と write まで。
        // シナリオ CDI-M: CDI の mount の実 namespace での属性（mountinfo の per-mount options のうち ro/rw・nosuid・nodev・
        // noexec を決まった順で）と、元に置いたファイルの内容。
        if std::env::args().any(|a| a == "--with-cdi-mount") {
            let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            let opts: Vec<String> = info
                .lines()
                .filter(|l| l.split_whitespace().nth(4) == Some(CDI_MOUNT_PATH))
                .map(|l| {
                    let have: Vec<&str> = l
                        .split_whitespace()
                        .nth(5)
                        .unwrap_or("")
                        .split(',')
                        .collect();
                    ["ro", "rw", "nosuid", "nodev", "noexec"]
                        .into_iter()
                        .filter(|o| have.contains(o))
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .collect();
            emit(format!("CDI_MOUNT_OPTS {}", opts.join(";")));
            emit(format!(
                "CDI_MOUNT_READ {}",
                std::fs::read_to_string(format!("{CDI_MOUNT_PATH}/{CDI_MOUNT_FILE}")).map_or_else(
                    |e| format!("error:{:?}", e.kind()),
                    |c| c.trim_end().to_owned()
                )
            ));
        }
        if std::env::args().any(|a| a == "--with-cdi-node") {
            emit(format!(
                "CDI_NODE {}",
                std::fs::metadata(CDI_NODE_PATH).map_or_else(
                    |e| format!("error:{:?}", e.kind()),
                    |m| if m.file_type().is_char_device() {
                        format!("c {}:{}", dev_major(m.rdev()), dev_minor(m.rdev()))
                    } else {
                        "not-char".to_string()
                    }
                )
            ));
            let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            let mounts = info
                .lines()
                .filter(|l| l.split_whitespace().nth(4) == Some(CDI_NODE_PATH))
                .count();
            emit(format!("CDI_MOUNTS {mounts}"));
            let open_rw = || {
                std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(CDI_NODE_PATH)
            };
            emit(format!(
                "CDI_RDWR {}",
                open_rw()
                    .and_then(|mut f| f.write_all(b"x"))
                    .map_or_else(|e| format!("error:{:?}", e.kind()), |()| "ok".to_string())
            ));
            // `/dev/null` の読み出しは常に 0 バイト(EOF)。
            emit(format!(
                "CDI_REOPEN {}",
                open_rw()
                    .and_then(|mut f| f.write_all(b"y").and_then(|()| f.read(&mut [0u8; 8])))
                    .map_or_else(|e| format!("error:{:?}", e.kind()), |n| n.to_string())
            ));
        }
        // シナリオ W-shm（pod で共有する `/dev/shm`）: A が書いた内容が見えること・自分の書き込みが通ること（Landlock の
        // 暗黙規則と載せたマウントの整合）・`/dev/shm` のマウントの種別と属性。
        if std::env::args().any(|a| a == "--with-pod-shm") {
            let content = std::fs::read_to_string("/dev/shm/from-a")
                .unwrap_or_else(|e| format!("error:{:?}", e.kind()));
            emit(format!("PODSHM_READ {content}"));
            let wrote = std::fs::write("/dev/shm/from-b", "from-b").map_or_else(
                |e| {
                    e.raw_os_error()
                        .map_or("none".to_string(), |n| n.to_string())
                },
                |()| "ok".to_string(),
            );
            emit(format!("PODSHM_WRITE {wrote}"));
            let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            // 5 番目がマウント先、6 番目がマウントごとのオプション、`-` の次が fs 種別、その次の次が superblock のオプション。
            let row = info
                .lines()
                .filter_map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    let dash = f.iter().position(|x| *x == "-")?;
                    (f.get(4).copied() == Some("/dev/shm")).then(|| {
                        format!(
                            "{} {} {}",
                            f.get(5).copied().unwrap_or(""),
                            f.get(dash + 1).copied().unwrap_or(""),
                            f.get(dash + 3).copied().unwrap_or("")
                        )
                    })
                })
                .next_back()
                .unwrap_or_else(|| "not-mounted".to_string());
            emit(format!("PODSHM_MOUNT {row}"));
        }
        // シナリオ OV（overlay の rootfs）: `/` の既存ファイルへ追記し、新規ファイルを作る。親が upper と lower を照合する。
        if std::env::args().any(|a| a == "--with-overlay") {
            let wrote = std::fs::OpenOptions::new()
                .append(true)
                .open(format!("/{OV_MARKER_FILE}"))
                .and_then(|mut f| f.write_all(OV_APPENDED.as_bytes()))
                .and_then(|()| std::fs::write(format!("/{OV_NEW_FILE}"), OV_NEW_CONTENT));
            emit(format!(
                "OVERLAY_WRITE {}",
                wrote.map_or_else(|e| format!("error:{:?}", e.kind()), |()| "ok".to_string())
            ));
        }
        emit(PROBE_READY.to_string());
        // シナリオ P（名前だけの args[0]）: READY の後に指定の終了コードで終わる。
        let args: Vec<String> = std::env::args().collect();
        if let Some(pos) = args.iter().position(|a| a == "--exit-code")
            && let Some(code) = args.get(pos + 1).and_then(|c| c.parse::<i32>().ok())
        {
            std::process::exit(code);
        }
        loop {
            std::thread::sleep(Duration::from_secs(3600));
        }
    }

    // ----- 親側の準備 --------------------------------------------------------------------------------------

    /// 一時 bundle（drop で削除。`create_dir` で排他的に作り、既存パスを再利用しない）。
    struct Bundle {
        dir: PathBuf,
    }

    /// 保護済みの親ディレクトリ（共通補助 `scratch_root`。tmpfiles の掃除と flock 競合の回避）。
    fn scratch_root() -> &'static Path {
        scratch_root::scratch_root("fandhe-prodlaunch", timeout())
    }

    impl Bundle {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            Self::at(scratch_root().join(format!(
                "fandhe-prodlaunch-{tag}-{}-{nanos}",
                std::process::id()
            )))
        }

        /// `dir` に作る（親は既にあること）。
        fn at(dir: PathBuf) -> Self {
            std::fs::create_dir(&dir).expect("exclusively create bundle dir");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod bundle dir");
            Self { dir }
        }

        fn rootfs(&self) -> PathBuf {
            self.dir.join("rootfs")
        }
    }

    impl Drop for Bundle {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// 最小 rootfs を作る。`with_proc` が false なら `proc/` を作らない（シナリオ B の失敗注入）。
    /// 実体は `real_entry::install_binary_at`（rootless 系の試験と共有）。戻り値はプローブが使う
    /// `LD_LIBRARY_PATH` の値。
    fn make_rootfs(rootfs: &Path, with_proc: bool) -> String {
        let dirs: &[&str] = if with_proc {
            &["proc", "dev", "tmp", "etc"]
        } else {
            &["dev", "tmp", "etc"]
        };
        real_entry::install_binary_at(rootfs, "probe", dirs)
    }

    fn mkdir(path: &Path) {
        real_entry::mkdir(path);
    }

    /// 新しい netns でカーネルが自動生成するフォールバックトンネルデバイス名(モジュールのロード状況で有無が変わる)。
    const FALLBACK_TUNNEL_DEVICES: [&str; 10] = [
        "tunl0",
        "gre0",
        "gretap0",
        "erspan0",
        "ip_vti0",
        "ip6_vti0",
        "sit0",
        "ip6tnl0",
        "ip6gre0",
        "ip6erspan0",
    ];
    /// 自己宛て UDP の内容(固定)。
    const NET_PING: &[u8] = b"fandhe-loopback-ping";

    /// シナリオ pty-init のコンテナ内プローブ(CRI-6・SEC-1)。std だけを使い、`unsafe`・libc は使わない。
    ///
    /// fd 0〜2 が同じ UNIX98 pty の slave(`rdev` が 136:N)であること、自分が PID 1 かつセッションリーダーであること、
    /// `/proc/self/stat` の `tty_nr`(制御端末)が fd 0 の `rdev` と一致することを、1 行ずつ出す。
    fn tty_report_probe(emit: &mut dyn FnMut(String)) {
        let rdev_of = |fd: u32| {
            std::fs::metadata(format!("/proc/self/fd/{fd}"))
                .map(|m| m.rdev())
                .map_err(|e| format!("error:{:?}", e.kind()))
        };
        let fds: Vec<String> = (0..3)
            .map(|fd| {
                rdev_of(fd).map_or_else(|e| e, |r| format!("{}:{}", dev_major(r), dev_minor(r)))
            })
            .collect();
        emit(format!("TTY_FDS {}", fds.join(",")));
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
        // `comm` は括弧で囲まれ空白を含み得るため、最後の ')' の後ろを区切る。続く欄は state ppid pgrp session tty_nr。
        let after = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
        let fields: Vec<&str> = after.split_whitespace().collect();
        emit(format!(
            "TTY_SESSION {} PID {}",
            fields.get(3).copied().unwrap_or("missing"),
            std::process::id()
        ));
        let tty_nr = fields
            .get(4)
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        emit(format!(
            "TTY_CTTY_MATCHES_FD0 {}",
            rdev_of(0).is_ok_and(|r| r == tty_nr && tty_nr != 0)
        ));
        // `/dev/console`(OCI-4・CORE-2): init の slave の bind。symlink ではなく文字デバイスで、`rdev` が fd 0 と同じ
        // slave、マウント先として mountinfo にあり、所有者は単一写像の root(0)。
        match std::fs::symlink_metadata("/dev/console") {
            Ok(m) if m.file_type().is_symlink() => emit("TTY_CONSOLE symlink".to_string()),
            Ok(m) => {
                emit(format!(
                    "TTY_CONSOLE {}:{}",
                    dev_major(m.rdev()),
                    dev_minor(m.rdev())
                ));
                emit(format!("TTY_CONSOLE_OWNER {}", m.uid()));
            }
            Err(e) => emit(format!("TTY_CONSOLE error:{:?}", e.kind())),
        }
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        emit(format!(
            "TTY_CONSOLE_MOUNT {}",
            mountinfo
                .lines()
                .any(|l| l.split_whitespace().nth(4) == Some("/dev/console"))
        ));
    }

    /// シナリオ N のコンテナ内プローブ(NET-6)。std だけを使い、`unsafe`・libc は使わない。
    fn net_loopback_probe(emit: &mut dyn FnMut(String)) {
        let ns = std::fs::read_link("/proc/self/ns/net").map_or_else(
            |e| format!("error:{:?}", e.kind()),
            |p| p.display().to_string(),
        );
        emit(format!("NETNS {ns}"));
        let names = std::fs::read_to_string("/proc/self/net/dev").map_or_else(
            |e| vec![format!("error:{:?}", e.kind())],
            |t| {
                t.lines()
                    .skip(2)
                    .filter_map(|l| l.split(':').next())
                    .map(|n| n.trim().to_string())
                    .collect()
            },
        );
        emit(format!("NETDEV_LO {}", names.iter().any(|n| n == "lo")));
        let extra: Vec<&str> = names
            .iter()
            .map(String::as_str)
            .filter(|n| *n != "lo" && !FALLBACK_TUNNEL_DEVICES.contains(n))
            .collect();
        emit(format!(
            "NETDEV_EXTRA {}",
            if extra.is_empty() {
                "none".to_string()
            } else {
                extra.join(",")
            }
        ));
        let delivery = (|| -> Result<String, String> {
            let sock = std::net::UdpSocket::bind("127.0.0.1:0")
                .map_err(|e| format!("bind:{:?}", e.kind()))?;
            sock.set_read_timeout(Some(Duration::from_secs(2)))
                .map_err(|e| format!("timeout:{:?}", e.kind()))?;
            let me = sock
                .local_addr()
                .map_err(|e| format!("addr:{:?}", e.kind()))?;
            sock.send_to(NET_PING, me)
                .map_err(|e| format!("send:{:?}", e.kind()))?;
            let mut buf = [0u8; 64];
            let (n, from) = sock
                .recv_from(&mut buf)
                .map_err(|e| format!("recv:{:?}", e.kind()))?;
            if buf.get(..n) == Some(NET_PING) && from == me {
                Ok("ok".to_string())
            } else {
                Err("mismatch".to_string())
            }
        })();
        emit(format!(
            "UDP_SELF {}",
            delivery.unwrap_or_else(|e| format!("error:{e}"))
        ));
    }

    fn write_config(
        bundle: &Bundle,
        ld_library_path: &str,
        extra_args: &[&str],
        mounts: serde_json::Value,
    ) {
        write_config_with(bundle, ld_library_path, extra_args, mounts, "/", (0, 0));
    }

    /// `write_config` に `process.cwd` と `process.user`(uid, gid)を指定できる版(OCI-1・SEC-5)。
    fn write_config_with(
        bundle: &Bundle,
        ld_library_path: &str,
        extra_args: &[&str],
        mounts: serde_json::Value,
        cwd: &str,
        user: (u32, u32),
    ) {
        write_config_groups(bundle, ld_library_path, extra_args, mounts, cwd, user, &[]);
    }

    /// `write_config_with` に `process.user.additionalGids` を指定できる版(OCI-1・SEC-5・CORE-6)。
    fn write_config_groups(
        bundle: &Bundle,
        ld_library_path: &str,
        extra_args: &[&str],
        mounts: serde_json::Value,
        cwd: &str,
        (uid, gid): (u32, u32),
        additional_gids: &[u32],
    ) {
        let mut args = vec!["/probe", "--container-probe"];
        args.extend_from_slice(extra_args);
        let config = json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs", "readonly": false},
            "hostname": HOSTNAME,
            "process": {
                "user": {"uid": uid, "gid": gid, "additionalGids": additional_gids},
                "args": args,
                "env": [
                    "PATH=/",
                    "TERM=dumb",
                    format!("LD_LIBRARY_PATH={ld_library_path}"),
                ],
                "cwd": cwd
            },
            "mounts": mounts,
            "linux": {"namespaces": [
                {"type": "pid"}, {"type": "mount"}, {"type": "uts"}, {"type": "ipc"}, {"type": "user"}
            ]}
        });
        std::fs::write(
            bundle.dir.join("config.json"),
            serde_json::to_vec(&config).expect("serialize config"),
        )
        .expect("write config.json");
    }

    /// 書き出し済みの `config.json` の `root.readonly` を真にする（シナリオ Y）。
    fn set_root_readonly(bundle: &Bundle) {
        let path = bundle.dir.join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read config.json"))
                .expect("parse config.json");
        config["root"]["readonly"] = json!(true);
        std::fs::write(
            &path,
            serde_json::to_vec(&config).expect("serialize config"),
        )
        .expect("write config.json");
    }

    /// 監査レコードをメモリへ追記するだけの sink（本試験は監査内容を照合しない）。
    struct MemSink(std::sync::Mutex<Vec<String>>);

    impl AuditSink for MemSink {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("{record:?}"));
            Ok(())
        }
    }

    /// 子の出力を行単位で読んで送るリーダースレッド。1 行と総行数に上限を設ける。
    fn spawn_reader(
        stdout: Box<dyn std::io::Read + Send>,
    ) -> (mpsc::Receiver<String>, std::thread::JoinHandle<()>) {
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(stdout);
            for _ in 0..LINES_MAX {
                let mut line = String::new();
                match (&mut reader).take(LINE_MAX).read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        if tx.send(line.trim_end().to_string()).is_err() {
                            return;
                        }
                    }
                }
            }
        });
        (rx, handle)
    }

    /// `READY` までのプローブ出力を集める（期限つき）。
    ///
    /// 失敗の panic は呼び出し元（シナリオ）の行を指し、子の終了状態と標準エラーを添える。
    #[track_caller]
    fn collect_probe(
        reader: &Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)>,
        started: &fandhe_container_core::oci_runtime::StartedContainer,
        stderr: Option<Box<dyn std::io::Read + Send>>,
    ) -> Vec<String> {
        let (rx, _) = reader.as_ref().expect("reader slot");
        let deadline = Instant::now() + timeout();
        let mut lines = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(line) if line == PROBE_READY => return lines,
                Ok(line) => lines.push(line),
                Err(e) => {
                    let exit = started.process().wait(timeout());
                    let mut err = Vec::new();
                    // 生きている子の標準エラーは EOF にならないので、終了を確かめたときだけ読む。
                    if let (Ok(Some(_)), Some(stderr)) = (&exit, stderr) {
                        let _ = stderr.take(LINE_MAX).read_to_end(&mut err);
                    }
                    panic!(
                        "probe output ended before READY ({e}); got {lines:?}; exit={exit:?} stderr={:?}",
                        String::from_utf8_lossy(&err)
                    );
                }
            }
        }
    }

    fn value_of<'a>(lines: &'a [String], key: &str) -> &'a str {
        lines
            .iter()
            .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(' ')))
            .unwrap_or_else(|| panic!("probe line {key:?} missing in {lines:?}"))
    }

    struct Env {
        store: FileStateStore,
        state_dir: Bundle,
        launcher: Arc<dyn ProcessLauncher>,
        recorder: OpRecorder,
    }

    fn state_of(store: &FileStateStore, id: &ContainerId) -> ContainerState {
        store
            .get(&GetStateRequest::new(id.clone()))
            .expect("get state")
            .status()
            .state()
    }

    /// `state.json` から読み戻した launch 時の分離の記録を検証する(SUP-6・CORE-5・SEC-1)。`/` の識別子は
    /// ホスト側の rootfs ディレクトリの `(st_dev, st_ino)` と一致し(bind は inode と `st_dev` を保つ)、ルールは
    /// 先頭が rootfs で、`bind_dest` があれば `mounts[0]` 由来の Mount ルールを含む。
    fn assert_recorded_launch_isolation(
        env: &Env,
        id: &ContainerId,
        bundle: &Bundle,
        bind_dest: Option<&str>,
    ) {
        use fandhe_container_core::launch_isolation::RecordedTarget;
        use std::os::unix::fs::MetadataExt as _;
        let record = env
            .store
            .get(&GetStateRequest::new(id.clone()))
            .expect("get state");
        let iso = record
            .launch_isolation()
            .expect("launch_isolation recorded");
        let meta = std::fs::metadata(bundle.rootfs()).expect("rootfs metadata");
        assert_eq!(iso.root().dev(), meta.dev());
        assert_eq!(iso.root().ino(), meta.ino());
        let rules = iso.landlock().rules();
        assert!(
            matches!(
                rules.first().map(|r| r.target()),
                Some(RecordedTarget::Root)
            ),
            "first rule must be the rootfs"
        );
        assert_ne!(iso.landlock().handled(), 0);
        let mounts: Vec<(String, usize)> = rules
            .iter()
            .filter_map(|r| match r.target() {
                RecordedTarget::Mount { destination, index } => {
                    Some((destination.as_str().to_owned(), *index))
                }
                _ => None,
            })
            .collect();
        let want: Vec<(String, usize)> = bind_dest.map(|d| (d.to_owned(), 0)).into_iter().collect();
        assert_eq!(mounts, want);
    }

    fn do_create(env: &Env, bundle: &Bundle, id: &ContainerId) {
        let req = CreateRequest::new(id.clone(), bundle.dir.clone()).expect("absolute bundle");
        if let Err(e) = create(&env.store, &env.recorder, &req) {
            // 間欠失敗の再発時に 1 回でロック保持者を特定できるよう、bundle の flock の保持者を
            // 出す（判定は変えない）。
            eprintln!(
                "create failed for {}: lock holders: {}",
                bundle.dir.display(),
                lock_holders(&bundle.dir)
            );
            panic!("create: {e:?}");
        }
    }

    /// `/proc/locks` から `path` の inode を持つ行と保持者の `comm` を文字列化する（診断専用。取れなければ "unknown"）。
    fn lock_holders(path: &Path) -> String {
        use std::os::unix::fs::MetadataExt;
        let Ok(md) = std::fs::metadata(path) else {
            return "unknown".to_owned();
        };
        let needle = format!(":{}", md.ino());
        let Ok(locks) = std::fs::read_to_string("/proc/locks") else {
            return "unknown".to_owned();
        };
        let rows: Vec<String> = locks
            .lines()
            .filter(|l| l.split_whitespace().any(|f| f.ends_with(&needle)))
            .map(|l| {
                let comm = l
                    .split_whitespace()
                    .nth(4)
                    .and_then(|pid| std::fs::read_to_string(format!("/proc/{pid}/comm")).ok())
                    .unwrap_or_default();
                format!("[{l}] comm={}", comm.trim())
            })
            .collect();
        if rows.is_empty() {
            "none".to_owned()
        } else {
            rows.join("; ")
        }
    }

    /// 全シナリオを実行する。委譲された cgroup の中で動くため、
    /// `cargo` を経由せずビルド済みバイナリを直接実行する（手順は冒頭）。
    ///
    /// 前提（委譲 cgroup・範囲写像の `USER`・`uidmap`・subuid / subgid の自ユーザー行）の欠如は、`PRECONDITION FAILED` を含む
    /// 1 行目で失敗する（分類は `tests/support/precondition.rs`。REPAIR-12）。
    ///
    /// 既知の制約（REPAIR-3）:
    /// - Landlock の適用は、コンテナ内で `NoNewPrivs`・`Seccomp` を読む間接証拠に留まる。
    ///   パス単位の拒否を直接観測するには
    ///   `core` の公開 API の追加が要るため範囲外（`landlock_implicit_dev` 等が単体で観測している）。capability と seccomp の
    ///   実効はシナリオ J・K が exec 後のプロセスで直接照合する
    /// - seccomp の識別は、シナリオ J の exec 後の `kcmp` の `EPERM`（test 限定の入口 `probe_denied_syscalls_for_test`。適用前の
    ///   `kcmp` 対照は親側で要求し、満たさなければ前提欠如として失敗する）とシナリオ K の SIGSYS が担う。
    ///   `mount` の `EPERM` は網羅確認
    /// - 対象外: bind 以外の `mounts[]` の種類、`ro` の bind の実機での `EROFS` の観測（実機の確認は #1916）、
    ///   段ごとの個別観測（#1916）、
    ///   `linux.resources`、supervisor 経由の起動（`crates/supervisor/tests/supervisor_bin_real.rs`）
    /// - 実機での実行結果の記録は #1621（Phase 3 の分離系結合試験の実機実行。人間担当）
    pub fn run() {
        let root = is_root();
        // 前提（委譲 cgroup・範囲写像の helper ケースの `uidmap`・subuid / subgid・`USER`）の欠如は、回帰と見分けられる
        // `PRECONDITION FAILED` の 1 行目で失敗させる（REPAIR-12）。失敗の範囲は変えない。
        let delegated = real_entry::precondition::delegated_cgroup();
        if !B3_CONTROLLERS
            .iter()
            .all(|c| delegated.controllers().contains(*c))
        {
            real_entry::precondition::failed(
                real_entry::precondition::Kind::DelegatedCgroup,
                "the pids, memory and cpu controllers are not all delegated",
            );
        }
        if subordinate_requested() && !root {
            real_entry::precondition::require_subordinate_ids(own_ids().0);
        }
        let tag = std::process::id();
        let cg_id = ContainerId::new(format!("pl{tag}")).expect("container id");
        let cg_name = CgroupName::new(&cg_id).expect("cgroup name");
        // detect / prepare / join_hook は isolate（pivot）より前。pivot 後はホストの cgroupfs が見えない。
        let (container, proof) = delegated
            .prepare(&cg_name)
            .expect("prepare container cgroup");
        let container: Arc<ContainerCgroup> = Arc::new(container);
        let expected_cgroup = format!(
            "0::{}/{}",
            delegated.path().trim_end_matches('/'),
            cg_name.as_str()
        );

        // 後始末は成否に関わらず行う（panic でも cgroup と一時領域を残さない）。
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // シナリオ B3 が子 cgroup の上限を設定する。
            delegated
                .enable_controllers(&proof, &ControllerSet::of(&B3_CONTROLLERS))
                .expect("enable the pids, memory and cpu controllers");
            // 参加が必ず失敗する源（シナリオ B2・CDI-H）: 作って消した cgroup の fd。
            let gone_id = ContainerId::new(format!("pl{tag}gone")).expect("container id");
            let gone_name = CgroupName::new(&gone_id).expect("cgroup name");
            let gone_dir = Path::new("/sys/fs/cgroup")
                .join(delegated.path().trim_start_matches('/'))
                .join(gone_name.as_str());
            std::fs::create_dir(&gone_dir).expect("create the cgroup to remove");
            let gone = delegated
                .open_child(&gone_name)
                .expect("open the cgroup to remove")
                .expect("the cgroup to remove exists");
            delegated.remove_child(&gone).expect("remove the cgroup");
            let gone = Arc::new(gone);
            scenarios(root, &container, &gone, &expected_cgroup, tag);
        }));
        let removed = delegated.remove_child(&container);
        scratch_root::remove_scratch_root();
        if let Err(p) = result {
            std::panic::resume_unwind(p);
        }
        removed.expect("remove container cgroup");

        if root {
            println!(
                "production_launcher: launch refused for root, no process left (SEC-5) (root=true)"
            );
        } else {
            println!(
                "production_launcher: pid1, default /dev nodes, landlock evidence, cgroup join verified; failed launch left no process; bind mount visible on host; post-exec capabilities and seccomp verified (root=false)"
            );
        }
    }

    fn scenarios(
        root: bool,
        container: &Arc<ContainerCgroup>,
        gone: &Arc<ContainerCgroup>,
        expected_cgroup: &str,
        tag: u32,
    ) {
        let state_dir = Bundle::new("state");
        let store = FileStateStore::open(
            StateRoot::from_override(state_dir.dir.join("state")).expect("state root"),
        );
        // 状態ルートは 0700 で自分が作る（`open` が作成し所有者・権限を検査する）。
        let store = store.expect("open state store");

        let join_container = Arc::clone(container);
        let launcher = ProductionLauncher::builder()
            .privilege(IsolationPrivilege::RootlessSingleId)
            .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
            .cgroup_join_source(move || {
                let hook = PRE_SPAWN_HOOK
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .take();
                if let Some(hook) = hook {
                    hook();
                }
                join_container.join_hook()
            })
            .build()
            .expect("build production launcher");
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(launcher);
        let env = Env {
            store,
            state_dir,
            launcher,
            recorder: OpRecorder::new(),
        };

        if root {
            scenario_root_refused(&env, tag);
            if subordinate_requested() {
                scenario_i_root_refused();
            }
            return;
        }
        scenario_a_normal(&env, expected_cgroup, tag);
        scenario_b_failed_launch_leaves_nothing(&env, tag);
        scenario_b2_vanished_cgroup_leaves_nothing(&env, gone, tag);
        for (cpu_quota_us, memory_max, inside) in [
            (50_000, 16 << 20, true),
            (49_999, 16 << 20, false),
            (50_000, (16 << 20) - (64 << 10), false),
        ] {
            let limits = (cpu_quota_us, memory_max);
            scenario_b3_pids_max_one(&env, container, expected_cgroup, limits, inside, tag);
        }
        scenario_c_multithreaded_refused(&env, tag);
        scenario_dropped_handle_confirmed(&env, tag);
        scenario_d_bind_mount(&env, tag, false);
        scenario_d_bind_mount(&env, tag, true);
        scenario_u_rslave_bind(&env, tag);
        scenario_dev_binds(&env, tag, false);
        scenario_dev_binds(&env, tag, true);
        scenario_e_state_root_bind_refused(&env, tag);
        scenario_f_bind_over_protected_path_refused(&env, tag);
        scenario_g_devtmpfs_bind_refused(&env, tag);
        scenario_h_state_root_moved_after_start(&env, tag);
        scenario_s_launch_options(&env, tag);
        scenario_y_readonly_root(&env, tag);
        scenario_cdi_device_node(&env, tag);
        scenario_cdi_mount(&env, tag);
        scenario_cdi_pre_pivot_hook(&env, container, gone, expected_cgroup, tag);
        scenario_ov_rootfs_overlay(&env, tag);
        scenario_n_network_loopback(&env, tag, false);
        scenario_z_network_host_netns_sync(&env, tag);
        scenario_attachable_network(&env, tag, false);
        scenario_pty_init(&env, tag, false);
        scenario_pty_init(&env, tag, true);
        scenario_pty_init_shared_dev(&env, tag);
        if subordinate_requested() {
            scenario_n_network_loopback(&env, tag, true);
            scenario_attachable_network(&env, tag, true);
            scenario_i_subordinate_ids(&env, tag);
            scenario_s_subordinate_sealed_inject(&env, tag);
        } else {
            println!(
                "production_launcher: subordinate id case not requested (set FANDHE_CONTAINER_TEST_ID_HELPER=1)"
            );
        }
        scenario_j_exec_restrictions(&env, tag);
        scenario_k_seccomp_kill_after_exec(&env, tag);
        scenario_t_capabilities_drop(&env, tag);
        scenario_v_sysctls(&env, tag);
        scenario_stdin_pipe(&env, tag);
        scenario_w_pod_ipc_join(&env, tag);
        scenario_w_net_pod_network_join(&env, tag);
        scenario_w_shm_pod_dev_shm(&env, tag);
        scenario_w_uts_pod_hostname(&env, tag);
        scenario_pinned_netns_join(&env, tag, false);
        scenario_pinned_netns_join(&env, tag, true);
        scenario_l_working_dir(&env, tag);
        scenario_m_n_working_dir_refused(&env, tag);
        scenario_o_user_outside_mapping_refused(&env, tag);
        scenario_o_groups_single_id_refused(&env, tag);
        scenario_p_bare_name_entrypoint(&env, tag);
        scenario_r_cwd_relative_entrypoint(&env, tag);
        scenario_s_entrypoint_violation_recorded(&env, container, tag);
        scenario_x_exec_failures(&env, container, tag);
        scenario_q_exit_signal_via_relay(&env, container, tag);
        if subordinate_requested() {
            scenario_i_user_applied(tag);
        }
    }

    /// シナリオ A: 正常起動（非 root）。
    /// - 状態: `StartedContainer` が Running で pid が `process().pid()` と一致する。ホストの `/proc/<pid>/status` の `NSpid` 末尾が 1
    /// - コンテナ内プローブ（stdout の固定語彙の行）: PID 1・hostname・既定 `/dev` ノード 6 種の種別と `rdev`・symlink 4 本・
    ///   `/dev/null` 書き込み・`/dev/zero` 読み出し・`NoNewPrivs: 1`・`Seccomp: 2`（制限ステージ適用の間接証拠）
    /// - cgroup: ホストの `/proc/<pid>/cgroup` とプローブ内の `/proc/self/cgroup` が、作成した子 cgroup と完全一致する
    /// - 終了後は回収され `/proc/<pid>` が消える
    fn scenario_a_normal(env: &Env, expected_cgroup: &str, tag: u32) {
        let bundle = Bundle::new("a");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        let id = ContainerId::new(format!("pla{tag}")).expect("id");
        do_create(env, &bundle, &id);
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        // 検証は catch_unwind の中で行い、成否に関わらず terminate と回収を行ってから panic を再送出する
        // （`LaunchedProcess` は Drop で終了・回収しないため、ここで回収しないと実機にプロセスが残る）。
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // 起動直後の状態検証も保護範囲に含め、panic 時も terminate と回収を行う。
            assert_eq!(started.record().status().state(), ContainerState::Running);
            assert_eq!(started.record().status().pid(), Some(pid));
            assert_eq!(state_of(&env.store, &id), ContainerState::Running);
            assert_recorded_launch_isolation(env, &id, &bundle, None);
            // ホストから見た PID 1 の確認（NSpid の末尾が 1）。
            let nspid = status_field(&format!("/proc/{pid}/status"), "NSpid:").expect("host NSpid");
            let parts: Vec<&str> = nspid.split_whitespace().collect();
            assert_eq!(parts.len(), 2, "NSpid must have two levels: {nspid:?}");
            assert_eq!(parts.first().copied(), Some(pid.to_string().as_str()));
            assert_eq!(parts.last().copied(), Some("1"));
            // 起動のたびに登録された CgroupJoin 段で、子 cgroup に参加している。
            let host_cgroup =
                std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("cgroup");
            assert_eq!(host_cgroup.trim(), expected_cgroup);

            // SEC-4: PID 1 が NEW_LISTENER で得た listener を launcher が検証して持っている。種別は notify で、
            // 1 回だけ取り出せ、PID 1 側（コンテナ内）には残らない（ホストから見た PID 1 の fd に notify が無い）。
            let listener = started
                .process()
                .take_seccomp_listener()
                .expect("seccomp listener handed over");
            let kind = std::fs::read_link(format!(
                "/proc/self/fd/{}",
                std::os::fd::AsRawFd::as_raw_fd(&listener.as_fd())
            ))
            .expect("readlink of the listener");
            assert_eq!(kind.to_str(), Some("anon_inode:seccomp notify"));
            assert!(started.process().take_seccomp_listener().is_none());
            let pid1_fds: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
                .expect("pid1 fd dir")
                .filter_map(Result::ok)
                .filter_map(|e| std::fs::read_link(e.path()).ok())
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            assert!(
                !pid1_fds.iter().any(|p| p.contains("seccomp notify")),
                "the workload must not hold the listener: {pid1_fds:?}"
            );

            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            let (rx, reader) = spawn_reader(stdout);
            // 以降の検証が panic しても、起動済みプロセスの終了と回収を必ず行うため rx / reader は外へ預ける。
            reader_slot = Some((rx, reader));
            let lines = collect_probe(&reader_slot, &started, output.stderr);

            assert_eq!(value_of(&lines, "PID"), "1");
            assert_eq!(value_of(&lines, "HOSTNAME"), HOSTNAME);
            assert_eq!(value_of(&lines, "CGROUP"), expected_cgroup);
            // 制限ステージ（no_new_privs・seccomp）の適用の間接証拠。Landlock 本体の直接観測は範囲外（モジュール doc）。
            assert_eq!(value_of(&lines, "NONEWPRIVS"), "1");
            assert_eq!(value_of(&lines, "SECCOMP"), "2");
            for (name, major, minor) in [
                ("null", 1, 3),
                ("zero", 1, 5),
                ("full", 1, 7),
                ("random", 1, 8),
                ("urandom", 1, 9),
                ("tty", 5, 0),
            ] {
                assert_eq!(
                    value_of(&lines, &format!("DEV {name}")),
                    format!("c {major}:{minor}"),
                    "/dev/{name}"
                );
            }
            for (name, target) in [
                ("fd", "/proc/self/fd"),
                ("stdin", "/proc/self/fd/0"),
                ("stdout", "/proc/self/fd/1"),
                ("stderr", "/proc/self/fd/2"),
            ] {
                assert_eq!(
                    value_of(&lines, &format!("LINK {name}")),
                    target,
                    "/dev/{name}"
                );
            }
            assert_eq!(value_of(&lines, "DIR pts"), "true");
            assert_eq!(value_of(&lines, "DIR shm"), "true");
            assert_eq!(value_of(&lines, "DEVNULL_WRITE"), "ok");
            assert_eq!(value_of(&lines, "DEVZERO_READ"), "16");
            println!(
                "production_launcher: scenario=ok pid={pid} nspid={nspid:?} hostname={HOSTNAME}"
            );
        }));

        // 終了と回収。
        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            // 検証側の panic を優先する。terminate の失敗で元の panic を覆い隠さない。
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        let (rx, reader) = reader_slot.take().expect("reader slot");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
        // 出力パイプは子の終了で EOF になり、リーダーは終了する。次の start の前に必ず join する。
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// シナリオ B: rootfs から `proc/` を除いて pre-pivot 段を失敗させる起動。何も残さない。
    /// `start` が `Err`・状態が Created に戻る・`last_launch_may_have_left_process() == false`・`confirm_no_process` が `Ok`・
    /// テストプロセスの子が 0 件であることを照合する。
    fn scenario_b_failed_launch_leaves_nothing(env: &Env, tag: u32) {
        let bundle = Bundle::new("b");
        let ld = make_rootfs(&bundle.rootfs(), false);
        write_config(&bundle, &ld, &[], json!([]));
        let id = ContainerId::new(format!("plb{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let err = match start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) {
            Ok(_) => panic!("start must fail without rootfs/proc"),
            Err(e) => e,
        };
        assert_ne!(err.code(), ErrorCode::Timeout, "{}", err.message());
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(
            env.store
                .get(&GetStateRequest::new(id.clone()))
                .expect("get state")
                .launch_isolation()
                .is_none(),
            "a failed launch must leave no launch_isolation"
        );
        assert!(!env.launcher.last_launch_may_have_left_process());
        env.launcher
            .confirm_no_process(&id, timeout())
            .expect("confirm_no_process must be Ok for a cleanly failed launch");
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no intermediate process or PID 1 may remain: {:?}",
            children_of_self()
        );
        println!(
            "production_launcher: scenario=failed-launch code={:?} state=created children=0",
            err.code()
        );
    }

    /// 参加の源だけを差し替えた本番 launcher（hook・`--init` なし）。
    fn launcher_joining(cgroup: &Arc<ContainerCgroup>) -> Arc<dyn ProcessLauncher> {
        let cgroup = Arc::clone(cgroup);
        Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .cgroup_join_source(move || cgroup.join_hook())
                .build()
                .expect("build a launcher joining the given cgroup"),
        )
    }

    /// シナリオ B2（CORE-3・CORE-2・SEC-6・#6022）: 消えた cgroup への起動は失敗し、workload を実行せず、PID 1 も中間
    /// プロセスも残さず、状態は Created に戻る（hook がある起動はシナリオ CDI-H）。
    fn scenario_b2_vanished_cgroup_leaves_nothing(
        env: &Env,
        gone: &Arc<ContainerCgroup>,
        tag: u32,
    ) {
        let bundle = Bundle::new("b2");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        let id = ContainerId::new(format!("plb2{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let launcher = launcher_joining(gone);
        let Err(err) = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) else {
            panic!("start must fail when the container cgroup is gone")
        };
        // glibc では `clone3` が断られ、PID 1 は作られない（cgroup の外で作り直さない）。作ってから参加する musl では、
        // PID 1 が listener を渡す前に終わるため、親には段 `seccomp` の失敗として見える。
        let (code, stage) = if STARTS_INSIDE {
            (ErrorCode::NotFound, "cgroup_join")
        } else {
            (ErrorCode::Internal, "seccomp")
        };
        assert_eq!(err.code(), code, "{}", err.message());
        assert_eq!(
            err.message(),
            format!("container launch failed in the {stage} stage")
        );
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(!launcher.last_launch_may_have_left_process());
        launcher
            .confirm_no_process(&id, timeout())
            .expect("confirm_no_process must be Ok when the cgroup is gone");
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no intermediate process or PID 1 may remain: {:?}",
            children_of_self()
        );
        println!(
            "production_launcher: scenario=vanished-cgroup code={:?} state=created children=0",
            err.code()
        );
    }

    /// PID 1 を最初から cgroup の中に作る libc か（musl は作ってから参加する。SEC-1・#6022）。
    const STARTS_INSIDE: bool = cfg!(not(target_env = "musl"));

    /// シナリオ B3 が上限を書く controller。
    const B3_CONTROLLERS: [Controller; 3] = [Controller::Pids, Controller::Memory, Controller::Cpu];

    /// シナリオ B3（SUP-13・CORE-3・#6022・#6029）: `pids.max` が 1 の cgroup でもコンテナは起動し、PID 1 がその 1 つに数えられ、
    /// 終了後に何も残らない（中間プロセスは枠を使わない）。CPU の上限（周期 100 ms の µs）と `memory.max`（バイト）は、PID 1 を
    /// cgroup の中に作る境（0.5 CPU・16 MiB。`inside` が真）と、作ってから参加するそれぞれの直下で呼ぶ。
    fn scenario_b3_pids_max_one(
        env: &Env,
        container: &ContainerCgroup,
        expected_cgroup: &str,
        (cpu_quota_us, memory_bytes): (u64, u64),
        inside: bool,
        tag: u32,
    ) {
        let set_pids_max = |limit: PidsMax| {
            assert_eq!(container.set_pids_max(&env.recorder, &limit), Ok(limit));
        };
        let set_memory_and_cpu = |memory_max: MemoryLimit, quota: CpuQuota| {
            let limits = MemoryLimits {
                memory_max,
                swap_max: None,
            };
            container
                .set_memory_limits(&env.recorder, &ControllerSet::of(&B3_CONTROLLERS), &limits)
                .expect("set memory.max");
            let limit = CpuMax::new(quota, CpuMax::DEFAULT_PERIOD_US).expect("cpu.max");
            assert_eq!(container.set_cpu_max(&env.recorder, &limit), Ok(limit));
        };
        set_pids_max(PidsMax::count(1).expect("pids.max of 1"));
        set_memory_and_cpu(
            MemoryLimit::Bytes(memory_bytes),
            CpuQuota::Micros(cpu_quota_us),
        );
        assert_pid1_child_of_clone3(container, expected_cgroup, STARTS_INSIDE && inside);
        let bundle = Bundle::new(&format!("b3{cpu_quota_us}m{memory_bytes}"));
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        let id = ContainerId::new(format!("plb3{cpu_quota_us}m{memory_bytes}t{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let lines = wait_probe_lines(&started);
            assert_eq!(value_of(&lines, "PID"), "1");
            assert_eq!(value_of(&lines, "CGROUP"), expected_cgroup);
            let dir = Path::new("/sys/fs/cgroup").join(expected_cgroup.trim_start_matches("0::/"));
            let read = |f: &str| std::fs::read_to_string(dir.join(f)).expect("read a pids file");
            assert_eq!(read("pids.max").trim(), "1");
            assert_eq!(read("pids.current").trim(), "1");
            assert_eq!(
                read("cgroup.procs").trim(),
                started.process().pid().to_string()
            );
        }));
        finish_started(started, verified);
        // 後のシナリオは同じ cgroup に複数のプロセスを入れるため、上限を戻す。
        set_pids_max(PidsMax::unlimited());
        set_memory_and_cpu(MemoryLimit::Max, CpuQuota::Unlimited);
        println!("production_launcher: scenario=pids-max-one started and reaped");
    }

    /// PID 1 と同じ作り方（`clone3`）の子の終わり方（CORE-3・#6022）: 生まれた時から目的の cgroup にいて、確保とファイルの
    /// 読み出しができ、panic は準備の失敗の終了コード 125 になる。`inside` が偽なら、中には作らない。
    fn assert_pid1_child_of_clone3(container: &ContainerCgroup, cgroup: &str, inside: bool) {
        wait_single_thread();
        let exit = fork_into_cgroup_for_test(container, || {
            let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
            let sum: usize = vec![1_usize; 1 << 17].iter().sum();
            if own.trim() == cgroup && sum == 1 << 17 {
                7
            } else {
                1
            }
        });
        if !inside {
            assert_eq!(
                exit.expect_err("must not start inside").code,
                ErrorCode::FailedPrecondition
            );
            return;
        }
        assert_eq!(exit, Ok(ChildExit::Exited(7)));
        let exit = fork_into_cgroup_for_test(container, || panic!("expected panic in the child"));
        assert_eq!(exit, Ok(ChildExit::Exited(125)));
    }

    /// シナリオ C: 補助スレッドが生きている状態の start は fork 前に `FailedPrecondition`（単一スレッド要求。
    /// CORE-1）で拒否される。状態は Created のままで子が作られない（副作用なし）。
    fn scenario_c_multithreaded_refused(env: &Env, tag: u32) {
        let bundle = Bundle::new("c");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        let id = ContainerId::new(format!("plc{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let helper = std::thread::spawn(move || {
            let _ = stop_rx.recv_timeout(Duration::from_secs(60));
        });
        let result = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        );
        let _ = stop_tx.send(());
        helper.join().expect("join helper");
        let err = match result {
            Ok(_) => panic!("start must be refused while a second thread is alive"),
            Err(e) => e,
        };
        assert_eq!(
            err.code(),
            ErrorCode::FailedPrecondition,
            "{}",
            err.message()
        );
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(
            children_of_self().is_empty(),
            "a refused launch must not fork"
        );
        println!("production_launcher: scenario=multithreaded-refused code=FailedPrecondition");
    }

    /// シナリオ dropped-handle: 起動に成功したハンドルを terminate せずに捨てても、同じ launcher の
    /// `confirm_no_process` が子（PID 1）を kill・回収して `Ok` になる（`Handed` のまま詰まらない。
    /// pasta ラッパーが attachment 欠落で terminate に失敗して捨てた場合と同じ状態。CORE-2・NET-9・REPAIR-5）。
    fn scenario_dropped_handle_confirmed(env: &Env, tag: u32) {
        let bundle = Bundle::new("dh");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        let id = ContainerId::new(format!("pldh{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        let (_record, process) = started.into_parts();
        drop(process);
        assert!(
            Path::new(&format!("/proc/{pid}")).exists(),
            "dropping the handle must not kill or reap the child"
        );
        env.launcher
            .confirm_no_process(&id, timeout())
            .expect("confirm_no_process must reap the child of the dropped handle");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after the confirmation"
        );
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain: {:?}",
            children_of_self()
        );
        println!("production_launcher: scenario=dropped-handle-confirmed pid gone");
    }

    /// シナリオ D: `mounts[]` の `/data` の bind mount（`rw`）が start と本番 launcher を通って適用される（OCI-4・IO-8・SEC-1）。
    /// コンテナ内が bind 先へ書いた内容がホスト側の元に完全一致で現れ、mountinfo 上の `/data` のオプションに
    /// `rw`・`nosuid`・`nodev` が含まれる。
    ///
    /// `in_state_root` では `up` と同じく bundle を状態ルートの中に置き、rootfs の中で閉じたハードリンクも作る（STACK-8・#5944）。
    /// bind の適用の時点では `rootfs/proc` が載っており、状態ルートの走査がそこへ降りると拒否になる。
    fn scenario_d_bind_mount(env: &Env, tag: u32, in_state_root: bool) {
        let src = Bundle::new("d-src");
        let bundle = if in_state_root {
            let bundles = env.state_dir.dir.join("state/.stack/bundles");
            std::fs::create_dir_all(&bundles).expect("create bundles dir");
            Bundle::at(bundles.join("d"))
        } else {
            Bundle::new("d")
        };
        let ld = make_rootfs(&bundle.rootfs(), true);
        if in_state_root {
            let file = bundle.rootfs().join("tmp/linked");
            std::fs::write(&file, b"x").expect("write linked file");
            std::fs::hard_link(&file, bundle.rootfs().join("tmp/alias")).expect("hard link");
        }
        let mounts = json!([{
            "destination": BIND_DEST,
            "type": "bind",
            "source": src.dir.to_str().expect("utf8 source path"),
            "options": ["bind", "rw"]
        }]);
        write_config(&bundle, &ld, &["--with-bind"], mounts);
        let id = ContainerId::new(format!("pld{}{tag}", if in_state_root { "s" } else { "" }))
            .expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| {
            panic!(
                "start with bind mount failed: {:?} {}",
                e.code(),
                e.message()
            )
        });
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            assert_recorded_launch_isolation(env, &id, &bundle, Some(BIND_DEST));
            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(value_of(&lines, "BIND_WRITE"), "ok");
            let opts = value_of(&lines, "BIND_OPTS");
            let opts: Vec<&str> = opts.split(',').collect();
            assert!(opts.contains(&"rw"), "{opts:?}");
            assert!(opts.contains(&"nosuid"), "{opts:?}");
            assert!(opts.contains(&"nodev"), "{opts:?}");
            let on_host = std::fs::read_to_string(src.dir.join(BIND_FILE)).expect("host file");
            assert_eq!(on_host, BIND_CONTENT);
            if in_state_root {
                println!(
                    "production_launcher: scenario=bind-mount pid={pid} dest={BIND_DEST} with the bundle inside the state root"
                );
            } else {
                println!(
                    "production_launcher: scenario=bind-mount pid={pid} dest={BIND_DEST} visible on host, nosuid+nodev"
                );
            }
        }));
        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        let (rx, reader) = reader_slot.take().expect("reader slot");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// シナリオ DV: `mounts[]` の `/dev/shm`（ディレクトリ）・`/dev/termination-log`（ファイル）
    /// の bind が start と本番 launcher を通って適用される（許可リストの宛先。CRI-2・OCI-4・SEC-1・CORE-5）。
    /// 暗黙の `/dev/shm` の tmpfs は載らず、コンテナ内の mountinfo の `/dev/shm` は 1 枚（bind）で `nosuid`・`nodev`。
    /// コンテナ内の読み書きはホスト側の元と完全一致で現れる。分離の記録には `Mount` の規則が 2 件（index
    /// 0・1）あり、暗黙の `DevShm` の規則は無い。`ro` の構成は `/dev/shm` への書き込みが EROFS（30）になる。
    fn scenario_dev_binds(env: &Env, tag: u32, read_only: bool) {
        use fandhe_container_core::launch_isolation::RecordedTarget;
        let shm_src = Bundle::new(if read_only { "dvr-shm" } else { "dv-shm" });
        let term_src = Bundle::new(if read_only { "dvr-term" } else { "dv-term" });
        let term_file = term_src.dir.join("termination-log");
        std::fs::write(shm_src.dir.join("seed"), DEV_SHM_SEED).expect("seed shm");
        std::fs::write(&term_file, DEV_TERM_SEED).expect("seed termination-log");
        let bundle = Bundle::new(if read_only { "dvr" } else { "dv" });
        let ld = make_rootfs(&bundle.rootfs(), true);
        let shm_opts: &[&str] = if read_only {
            &["rbind", "ro"]
        } else {
            &["rbind", "rprivate", "nosuid", "nodev", "rw"]
        };
        let mut list = vec![json!({
            "destination": "/dev/shm",
            "type": "bind",
            "source": shm_src.dir.to_str().expect("utf8 source path"),
            "options": shm_opts
        })];
        if !read_only {
            list.push(json!({
                "destination": "/dev/termination-log",
                "type": "bind",
                "source": term_file.to_str().expect("utf8 source path"),
                "options": ["rbind", "rprivate", "nosuid", "nodev", "rw"]
            }));
        }
        let probe_flag = if read_only {
            "--with-dev-binds-ro"
        } else {
            "--with-dev-binds"
        };
        write_config(&bundle, &ld, &[probe_flag], json!(list));
        let id = ContainerId::new(format!("pldv{}{tag}", u8::from(read_only))).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| {
            panic!(
                "start with /dev binds failed: {:?} {}",
                e.code(),
                e.message()
            )
        });
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            // 分離の記録: Mount の規則は bind の件数ぶん（index 順）、暗黙の `/dev/shm` の規則は無い。
            let record = env
                .store
                .get(&GetStateRequest::new(id.clone()))
                .expect("get state");
            let iso = record
                .launch_isolation()
                .expect("launch_isolation recorded");
            let rules = iso.landlock().rules();
            let mounts: Vec<(String, usize)> = rules
                .iter()
                .filter_map(|r| match r.target() {
                    RecordedTarget::Mount { destination, index } => {
                        Some((destination.as_str().to_owned(), *index))
                    }
                    _ => None,
                })
                .collect();
            let mut want = vec![("/dev/shm".to_owned(), 0)];
            if !read_only {
                want.push(("/dev/termination-log".to_owned(), 1));
            }
            assert_eq!(mounts, want);
            assert!(
                !rules
                    .iter()
                    .any(|r| matches!(r.target(), RecordedTarget::Implicit(m)
                        if m.destination() == "/dev/shm")),
                "no implicit /dev/shm rule when /dev/shm is a bind"
            );
            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(value_of(&lines, "DEV_SHM_COUNT"), "1");
            let shm_o = value_of(&lines, "DEV_SHM_OPTS");
            let shm_o: Vec<&str> = shm_o.split(',').collect();
            assert!(shm_o.contains(&"nosuid"), "{shm_o:?}");
            assert!(shm_o.contains(&"nodev"), "{shm_o:?}");
            if read_only {
                assert!(shm_o.contains(&"ro"), "{shm_o:?}");
                assert_eq!(value_of(&lines, "DEV_SHM_WRITE"), "30");
                assert!(!shm_src.dir.join("denied").exists());
                println!(
                    "production_launcher: dev binds read-only /dev/shm bind rejects writes with EROFS"
                );
            } else {
                assert!(shm_o.contains(&"rw"), "{shm_o:?}");
                assert_eq!(value_of(&lines, "DEV_TERM_COUNT"), "1");
                let term_o = value_of(&lines, "DEV_TERM_OPTS");
                let term_o: Vec<&str> = term_o.split(',').collect();
                assert!(term_o.contains(&"nosuid"), "{term_o:?}");
                assert!(term_o.contains(&"nodev"), "{term_o:?}");
                assert_eq!(value_of(&lines, "DEV_TERM_READ"), DEV_TERM_SEED.trim_end());
                assert_eq!(value_of(&lines, "DEV_TERM_WRITE"), "ok");
                assert_eq!(value_of(&lines, "DEV_SHM_READ"), DEV_SHM_SEED.trim_end());
                assert_eq!(value_of(&lines, "DEV_SHM_WRITE"), "ok");
                assert_eq!(
                    std::fs::read_to_string(&term_file).expect("host termination-log"),
                    DEV_TERM_WRITTEN
                );
                assert_eq!(
                    std::fs::read_to_string(shm_src.dir.join("from-container"))
                        .expect("host shm file"),
                    DEV_SHM_WRITTEN
                );
                println!(
                    "production_launcher: dev binds /dev/termination-log and /dev/shm are visible on host with one /dev/shm mount (nosuid, nodev)"
                );
            }
        }));
        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        let (rx, reader) = reader_slot.take().expect("reader slot");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// 元が属するホスト側のマウントの伝播（`/proc/self/mountinfo` の最長一致の行の optional fields。試験プロセスはホストの
    /// mount namespace にいる）。`(shared, slave)`。
    fn host_propagation_of(path: &Path) -> (bool, bool) {
        let info = std::fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
        let mut best: Option<(usize, bool, bool)> = None;
        for line in info.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            let Some(mount_point) = f.get(4) else {
                continue;
            };
            if !path.starts_with(mount_point) {
                continue;
            }
            let optional: Vec<&str> = f
                .iter()
                .skip(6)
                .take_while(|x| **x != "-")
                .copied()
                .collect();
            let shared = optional.iter().any(|o| o.starts_with("shared:"));
            let slave = optional
                .iter()
                .any(|o| o.starts_with("master:") || o.starts_with("propagate_from:"));
            if best.is_none_or(|(len, _, _)| mount_point.len() >= len) {
                best = Some((mount_point.len(), shared, slave));
            }
        }
        let (_, shared, slave) = best.expect("a mount must contain the source directory");
        (shared, slave)
    }

    /// シナリオ U: `rslave` の bind（OCI-4・CRI-2・SEC-1）。ホスト側の元のマウントが shared か slave なら起動でき、
    /// コンテナ内の bind 先は `master:` を持ち `shared:` を持たない。ホスト側が private なら rootfs に触れる前に
    /// `FailedPrecondition` で拒否される（黙って private で載せない）。拒否の分岐では状態が Created のまま子が
    /// 残らず、bind 先が rootfs に作られない。ホスト側で後からマウントした内容がコンテナ内に見えること
    /// 自体は root が要るため確かめない（`docs/verification/bind-rslave-propagation.md`）。
    fn scenario_u_rslave_bind(env: &Env, tag: u32) {
        let src = Bundle::new("u-src");
        let bundle = Bundle::new("u");
        let ld = make_rootfs(&bundle.rootfs(), true);
        let mounts = json!([{
            "destination": BIND_DEST,
            "type": "bind",
            "source": src.dir.to_str().expect("utf8 source path"),
            "options": ["rbind", "rslave", "rw"]
        }]);
        write_config(&bundle, &ld, &["--with-rslave"], mounts);
        let id = ContainerId::new(format!("plu{tag}")).expect("id");
        do_create(env, &bundle, &id);
        let (host_shared, host_slave) = host_propagation_of(&src.dir);
        let host = match (host_shared, host_slave) {
            (true, _) => "shared",
            (false, true) => "slave",
            (false, false) => "private",
        };

        wait_single_thread();
        let result = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        );
        if !(host_shared || host_slave) {
            let err = match result {
                Ok(_) => panic!("rslave bind of a private host mount must be refused"),
                Err(e) => e,
            };
            assert_eq!(
                err.code(),
                ErrorCode::FailedPrecondition,
                "{}",
                err.message()
            );
            assert_eq!(state_of(&env.store, &id), ContainerState::Created);
            assert!(!env.launcher.last_launch_may_have_left_process());
            env.launcher
                .confirm_no_process(&id, timeout())
                .expect("confirm_no_process must be Ok for a cleanly failed launch");
            assert!(
                eventually(|| children_of_self().is_empty()),
                "no intermediate process or PID 1 may remain: {:?}",
                children_of_self()
            );
            assert!(
                !bundle.rootfs().join("data").exists(),
                "the bind destination must not be created in the rootfs"
            );
            println!(
                "production_launcher: scenario=rslave-bind host={host} refused code={:?} state=created children=0",
                err.code()
            );
            return;
        }
        let started = result.unwrap_or_else(|e| {
            panic!(
                "start with rslave bind failed: {:?} {}",
                e.code(),
                e.message()
            )
        });
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            let optional = value_of(&lines, "RSLAVE_OPTIONAL");
            let fields: Vec<&str> = optional.split(',').collect();
            assert!(
                fields.iter().any(|f| f.starts_with("master:")),
                "the rslave bind must be a slave in the container: {optional}"
            );
            assert!(
                !fields.iter().any(|f| f.starts_with("shared:")),
                "the rslave bind must not be shared in the container: {optional}"
            );
            println!(
                "production_launcher: scenario=rslave-bind host={host} pid={pid} dest={BIND_DEST} slave in the container, not shared"
            );
        }));
        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        let (rx, reader) = reader_slot.take().expect("reader slot");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// シナリオ S(SUP-12・CORE-5・SEC-1): `ProductionLauncher::builder().launch_options(..)` で渡した
    /// `--ipc=host` + `--tmpfs /run` + 注入ファイルが、`create` → `start` の実プロセスへ実効状態として届くことを
    /// 具体値で照合する(IPC namespace の識別子がホストと一致・`/run` が tmpfs・`/dev/shm` を載せない・注入ファイルの
    /// 内容とモード・注入ディレクトリが専用 tmpfs)。supervisor の `ContainerOptions::launch_options` から同じ
    /// builder 呼び出しへ至る変換は supervisor 側の単体試験が担う。
    fn scenario_s_launch_options(env: &Env, tag: u32) {
        let mut tmpfs = TmpfsMountSet::new();
        tmpfs
            .push(TmpfsMountSpec::new(LO_TMPFS_DEST, None).expect("tmpfs spec"))
            .expect("push tmpfs");
        // 単一 ID の rootless も呼び出し元のメモリの注入を拒否するため、封印 memfd にする(#5395)。
        let host_dir = scratch_root().join(format!("fandhe-plt-s-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&host_dir);
        std::fs::create_dir_all(&host_dir).expect("host dir");
        let host_file = host_dir.join("secret");
        std::fs::write(&host_file, LO_SECRET_CONTENT).expect("write host secret");
        let file = std::fs::File::open(&host_file).expect("open host secret");
        let content = InjectedContent::from_file(&file).expect("sealed content");
        drop(file);
        let _ = std::fs::remove_dir_all(&host_dir);
        let mut inject = InjectedFileSet::new();
        inject
            .push(
                InjectedFileSpec::new(
                    LO_SECRET_PATH,
                    content,
                    InjectedFileMode::new(LO_SECRET_MODE).expect("mode"),
                )
                .expect("inject spec"),
            )
            .expect("push inject");
        let options =
            LaunchOptions::new(tmpfs, inject, LaunchIpcMode::Host).expect("launch options");
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .build()
                .expect("build launcher with launch options"),
        );
        let host_ipc = std::fs::read_link("/proc/self/ns/ipc")
            .expect("host ipc ns")
            .display()
            .to_string();

        let bundle = Bundle::new("s");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--with-launch-options"], json!([]));
        let id = ContainerId::new(format!("plt{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            // ホストから見た PID 1 の IPC namespace も、コンテナ内の見え方も、起動側と同じ。
            let from_host = std::fs::read_link(format!("/proc/{pid}/ns/ipc"))
                .expect("container ipc ns from host")
                .display()
                .to_string();
            assert_eq!(from_host, host_ipc);
            assert_eq!(value_of(&lines, "LO_IPC"), host_ipc);
            assert_eq!(
                value_of(&lines, "LO_TMPFS"),
                format!("{LO_TMPFS_DEST} tmpfs")
            );
            // `--ipc=host` では専用の `/dev/shm` を載せない。
            assert_eq!(value_of(&lines, "LO_SHM"), "not-mounted");
            assert_eq!(value_of(&lines, "LO_SECRET_DIR"), "tmpfs");
            assert_eq!(value_of(&lines, "LO_SECRET"), LO_SECRET_CONTENT);
            assert_eq!(value_of(&lines, "LO_SECRET_MODE"), "440");
            println!(
                "production_launcher: launch options reached the container (scenario=S ipc=host tmpfs={LO_TMPFS_DEST} secret mode=440)"
            );
        }));
        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        let (rx, reader) = reader_slot.take().expect("reader slot");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// シナリオ OV の参照テーブルの代役（登録・確定・解除をすべて成功させるだけ。下位層の回収はこの試験の範囲外）。
    struct OvRefs;

    impl ContainerImageRefs for OvRefs {
        fn register(
            &self,
            _id: &ContainerId,
            _manifest: &ImageManifestDigest,
        ) -> Result<ImageRefRegistration, TraitError> {
            Ok(ImageRefRegistration::Registered)
        }
        fn release(&self, _id: &ContainerId) -> Result<ImageRefRelease, TraitError> {
            Ok(ImageRefRelease::Released)
        }
        fn bind(&self, _id: &ContainerId) -> Result<ImageRefGeneration, TraitError> {
            Ok(ImageRefGeneration::from_raw(1))
        }
        fn registration(
            &self,
            _id: &ContainerId,
        ) -> Result<Option<ImageRefGeneration>, TraitError> {
            Ok(Some(ImageRefGeneration::from_raw(1)))
        }
        fn release_if(
            &self,
            _id: &ContainerId,
            _expected: ImageRefGeneration,
        ) -> Result<ImageRefRelease, TraitError> {
            Ok(ImageRefRelease::Released)
        }
    }

    /// シナリオ OV の記録は cgroup の配置を持たない。delete が触れたら失敗にする。
    struct OvNoCgroup;

    impl ContainerCgroupRemover for OvNoCgroup {
        fn scope(&self) -> Result<CgroupScope, TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "no cgroup recorded"))
        }
        fn remove(
            &self,
            _id: &ContainerId,
            _instance: StateRevision,
        ) -> Result<CgroupRemoval, TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "no cgroup recorded"))
        }
    }

    /// カーネルが作る overlay の `work/work` はモード 0 のため、drop で開けて bundle の削除を通す（失敗の経路を含む）。
    struct OpenWorkOnDrop(PathBuf);

    impl Drop for OpenWorkOnDrop {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
        }
    }

    /// シナリオ OV（overlay の rootfs。OCI-2・SEC-1・SEC-5・#5395）: `create_with_image` の
    /// `with_bundle_rootfs_overlay`（CLI の `create --rootfs-overlay` と同じ形）で作り、本番 launcher の rootless start で
    /// overlay の `/` へ pivot したことを親から照合する。
    /// - 記録の root（exec が参加後の `/` と比べる値。#5471）が `stat(/proc/<pid>/root)` と一致し、ホスト側の空の rootfs とは違う
    ///   （通常の rootfs に落ちていれば一致してしまう）。`/proc/<pid>/mountinfo` の `/` は 1 行だけで種別が overlay
    /// - コンテナ内の追記と新規作成が upper に現れ、lower とホスト側の rootfs は変わらない
    /// - `/data` の bind（両層に無い先）は overlay の top に載り、書き込みがホスト側の元に現れ、宛先は upper に作られる
    /// - 証跡の rootfs は start の後もホスト側の rootfs と同じ実体で、終了の後の delete は rootfs・upper・work（カーネルの
    ///   `work/work` を含む）を消し、lower を残す（#5609）
    /// - exec の本番入口は supervisor にあるため、exec 自体の照合は supervisor 側の試験に任せる
    fn scenario_ov_rootfs_overlay(env: &Env, tag: u32) {
        // lower は bundle の外（イメージストアの展開済みの木に相当）に置く。
        let image = Bundle::new("ov-lower");
        let lower = image.dir.join("lower");
        let ld = make_rootfs(&lower, true);
        std::fs::write(lower.join(OV_MARKER_FILE), OV_MARKER_CONTENT).expect("write lower marker");
        let bundle = Bundle::new("ov");
        let src = Bundle::new("ov-src");
        let mounts = json!([{
            "destination": BIND_DEST,
            "type": "bind",
            "source": src.dir.to_str().expect("utf8 source path"),
            "options": ["bind", "rw"]
        }]);
        write_config(&bundle, &ld, &["--with-overlay", "--with-bind"], mounts);
        let id = ContainerId::new(format!("plov{tag}")).expect("id");
        let manifest = ImageManifestDigest::new(
            "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        )
        .expect("digest");
        let req = CreateRequest::new(id.clone(), bundle.dir.clone()).expect("absolute bundle");
        create_with_image(
            &env.store,
            &env.recorder,
            ContainerImage::new(&OvRefs, &manifest).with_bundle_rootfs_overlay(&lower),
            &req,
        )
        .unwrap_or_else(|e| panic!("create_with_image: {:?} {}", e.code(), e.message()));
        let overlay = env
            .store
            .get(&GetStateRequest::new(id.clone()))
            .expect("get state")
            .rootfs_overlay()
            .cloned()
            .expect("rootfs overlay recorded");
        assert_eq!(overlay.lower(), lower.as_path(), "recorded lower");
        let upper = bundle.dir.join(overlay.upper());
        let work = bundle.dir.join(overlay.work());
        // start の失敗で panic しても bundle を消せるよう、`bundle` より先に drop される位置に置く。
        let _open_work = OpenWorkOnDrop(work.join("work"));

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(state_of(&env.store, &id), ContainerState::Running);
            let record = env
                .store
                .get(&GetStateRequest::new(id.clone()))
                .expect("get state");
            let root = record
                .launch_isolation()
                .expect("launch_isolation recorded")
                .root();
            let pid1_root = std::fs::metadata(format!("/proc/{pid}/root")).expect("pid1 root");
            assert_eq!((root.dev(), root.ino()), (pid1_root.dev(), pid1_root.ino()));
            let host = std::fs::metadata(bundle.rootfs()).expect("host rootfs");
            assert_ne!(
                (root.dev(), root.ino()),
                (host.dev(), host.ino()),
                "recorded root must be the overlay, not the host rootfs directory"
            );
            let owner = overlay.owner().expect("owner evidence");
            assert_eq!(owner.rootfs_identity(), Some((host.dev(), host.ino())));
            let mountinfo =
                std::fs::read_to_string(format!("/proc/{pid}/mountinfo")).expect("mountinfo");
            // 5 番目がマウント先、`-` の次が fs 種別。
            let root_types: Vec<&str> = mountinfo
                .lines()
                .filter_map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    let dash = f.iter().position(|x| *x == "-")?;
                    (f.get(4).copied() == Some("/")).then(|| f.get(dash + 1).copied().unwrap_or(""))
                })
                .collect();
            assert_eq!(root_types, ["overlay"], "{mountinfo}");

            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(value_of(&lines, "OVERLAY_WRITE"), "ok");
            assert_eq!(value_of(&lines, "BIND_WRITE"), "ok");
            assert!(
                value_of(&lines, "BIND_OPTS").split(',').any(|o| o == "rw"),
                "bind must be mounted rw on the overlay top"
            );
            let read =
                |p: PathBuf| std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"));
            assert_eq!(read(upper.join(OV_NEW_FILE)), OV_NEW_CONTENT);
            assert_eq!(
                read(upper.join(OV_MARKER_FILE)),
                format!("{OV_MARKER_CONTENT}{OV_APPENDED}")
            );
            assert_eq!(read(lower.join(OV_MARKER_FILE)), OV_MARKER_CONTENT);
            assert_eq!(read(src.dir.join(BIND_FILE)), BIND_CONTENT);
            assert!(
                upper.join(BIND_DEST.trim_start_matches('/')).is_dir(),
                "bind destination must be created in upper"
            );
            assert!(
                !lower.join(OV_NEW_FILE).exists(),
                "lower must stay unchanged"
            );
            assert_eq!(
                std::fs::read_dir(bundle.rootfs())
                    .expect("read rootfs")
                    .count(),
                0,
                "host-side rootfs must stay empty"
            );
            println!(
                "production_launcher: rootfs overlay start recorded the pivoted root, overlay at /, writes in upper, lower unchanged, bind on the top"
            );
        }));

        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        let (rx, reader) = reader_slot.take().expect("reader slot");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );

        // 監視役の終了の記録に当たる更新をしてから、本番の delete を呼ぶ。
        let record = env
            .store
            .get(&GetStateRequest::new(id.clone()))
            .expect("get state");
        env.store
            .update(&UpdateStateRequest::new(
                ContainerStatus::stopped(id.clone(), None),
                record.revision(),
            ))
            .expect("record stopped");
        let deleted = delete_releasing_image_ref(
            &env.store,
            &env.recorder,
            &OvNoCgroup,
            &OvRefs,
            &DeleteRequest::new(id),
        )
        .unwrap_or_else(|e| panic!("delete: {:?} {}", e.code(), e.message()));
        assert_eq!(deleted.image_rootfs(), CleanupOutcome::Removed);
        assert!(!bundle.rootfs().exists(), "rootfs must be removed");
        assert!(!upper.exists() && !work.exists(), "layers must be removed");
        assert!(lower.join(OV_MARKER_FILE).is_file(), "lower must be kept");
    }

    /// シナリオ Y（読み取り専用 rootfs。CORE-5・SEC-1・SUP-12）: `root.readonly=true` の config を start し、
    /// rootfs への新規作成・既存ファイルへの書き込み・mkdir が **`EROFS`（30）** で拒否されることを照合する。
    /// Landlock だけが止めている場合は `EACCES`（13）になるため、これを失敗として扱う（VFS の読み取り専用化が
    /// 効いていることの判別条件。カーネルは `got_write` が無いとき Landlock のフックより先に `EROFS` を返す:
    /// `fs/namei.c` の `lookup_open`・`filename_create` と `fs/open.c` の `do_dentry_open` で書き込みアクセスの取得が `security_*`
    /// より先）。あわせて `/` の per-mount オプションに `ro` と `nodev` が含まれる（属性の追加だけで `nodev` が
    /// 落ちない）こと、`/proc` に `ro` が付かない（非再帰）こと、`--tmpfs`（`/run`）・専用
    /// `/dev`（`/dev/shm`・`/dev/null`）・rw の bind（`/data`）への書き込みが成功し、bind はホスト側に内容が
    /// 現れることを照合する。非 root の経路だけで回す。
    fn scenario_y_readonly_root(env: &Env, tag: u32) {
        let _ = env;
        let mut tmpfs = TmpfsMountSet::new();
        tmpfs
            .push(TmpfsMountSpec::new(LO_TMPFS_DEST, None).expect("tmpfs spec"))
            .expect("push tmpfs");
        // Private IPC では専用の `/dev/shm` が要る(`LaunchOptions::new` の検査)。ここで既定の 1 件を足す。
        tmpfs.ensure_default_dev_shm().expect("default dev shm");
        let options = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
            .expect("launch options");
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .build()
                .expect("build launcher for readonly root"),
        );
        let src = Bundle::new("y-src");
        let bundle = Bundle::new("y");
        let ld = make_rootfs(&bundle.rootfs(), true);
        std::fs::write(bundle.rootfs().join(RO_MARKER_FILE), RO_MARKER_CONTENT).expect("marker");
        let mounts = json!([{
            "destination": BIND_DEST,
            "type": "bind",
            "source": src.dir.to_str().expect("utf8 source path"),
            "options": ["bind", "rw"]
        }]);
        write_config(&bundle, &ld, &["--with-readonly-root"], mounts);
        set_root_readonly(&bundle);
        let id = ContainerId::new(format!("ply{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            // EROFS = 30。13（EACCES）なら Landlock だけが止めていて、VFS の読み取り専用化が効いていない。
            for key in ["RO_CREATE", "RO_WRITE", "RO_MKDIR"] {
                assert_eq!(value_of(&lines, key), "30", "{key}: {lines:?}");
            }
            let root_opts: Vec<&str> = value_of(&lines, "RO_ROOT_OPTS").split(',').collect();
            assert!(root_opts.contains(&"ro"), "{root_opts:?}");
            assert!(root_opts.contains(&"nodev"), "{root_opts:?}");
            let proc_opts: Vec<&str> = value_of(&lines, "RO_PROC_OPTS").split(',').collect();
            assert!(!proc_opts.contains(&"ro"), "{proc_opts:?}");
            for key in ["RO_RUN", "RO_SHM", "RO_DEVNULL", "RO_DATA"] {
                assert_eq!(value_of(&lines, key), "ok", "{key}: {lines:?}");
            }
            let on_host = std::fs::read_to_string(src.dir.join(RO_DATA_FILE)).expect("host file");
            assert_eq!(on_host, RO_DATA_CONTENT);
            assert!(!bundle.rootfs().join("ro-probe-new").exists());
            assert!(!bundle.rootfs().join("ro-dir").exists());
            assert_eq!(
                std::fs::read_to_string(bundle.rootfs().join(RO_MARKER_FILE)).expect("marker"),
                RO_MARKER_CONTENT
            );
            println!(
                "production_launcher: readonly rootfs refused writes with EROFS; tmpfs, /dev, bind writable (scenario=Y root=ro nodev=kept tmpfs={LO_TMPFS_DEST})"
            );
        }));
        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        let (rx, reader) = reader_slot.take().expect("reader slot");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// シナリオ CDI(GPU-2・CORE-6・SEC-5・#2774): 起動オプションの CDI のノード(ホストの `/dev/null` = `c 1:3` を
    /// `/dev/cdi-null` へ)が、本番 launcher の rootless start で bind され、コンテナ内で `O_RDWR` の書き込みと開き直しが
    /// 通ることを照合する。GPU を要さない。宛先のマウントが 1 つあることで mknod でなく bind で置かれたことを確かめる。
    fn scenario_cdi_device_node(env: &Env, tag: u32) {
        let node = fandhe_container_core::exec::CdiDeviceNodeSpec {
            path: CDI_NODE_PATH,
            host_path: "/dev/null",
            kind: fandhe_container_core::exec::CdiNodeKind::Char,
            major: 1,
            minor: 3,
            file_mode: None,
            uid: None,
            gid: None,
            permissions: Some("rw"),
        };
        let gid_map = fandhe_container_core::rootless::single_id_mapping(own_ids().1)
            .expect("single id mapping");
        let options = LaunchOptions::try_default()
            .expect("default launch options")
            .with_cdi_device_nodes(&[node], DevptsGidSource::Rootless(&gid_map))
            .expect("cdi device nodes");
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .build()
                .expect("build launcher with cdi device nodes"),
        );
        let bundle = Bundle::new("cdi");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--with-cdi-node"], json!([]));
        let id = ContainerId::new(format!("plcdi{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(value_of(&lines, "CDI_NODE"), "c 1:3", "{lines:?}");
            assert_eq!(value_of(&lines, "CDI_MOUNTS"), "1", "{lines:?}");
            assert_eq!(value_of(&lines, "CDI_RDWR"), "ok", "{lines:?}");
            assert_eq!(value_of(&lines, "CDI_REOPEN"), "0", "{lines:?}");
            println!(
                "production_launcher: launch options bound a CDI device node from the host (scenario=CDI path=/dev/cdi-null c 1:3 rdwr=ok reopen=ok)"
            );
        }));
        finish_started(started, verified);
        if let Some((rx, reader)) = reader_slot.take() {
            reader.join().expect("join reader");
            drop(rx);
        }
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after terminate"
        );
    }

    /// シナリオ CDI-M(GPU-2・SEC-1・#5573): 起動オプションの CDI の mount(`ro`・`nosuid`・`nodev`・`noexec`)が、本番 launcher の
    /// rootless start で `mounts[]` の後ろへ足されて bind され、実 namespace の mountinfo に同じ属性で 1 つだけ現れ、元の内容が
    /// 読めることを照合する(#548 の受け入れ条件「各マウントオプションが期待どおり反映される」の実適用側)。
    fn scenario_cdi_mount(env: &Env, tag: u32) {
        let bundle = Bundle::new("cdim");
        let src = bundle.dir.join("cdi-src");
        std::fs::create_dir(&src).expect("cdi source dir");
        std::fs::write(src.join(CDI_MOUNT_FILE), CDI_MOUNT_CONTENT).expect("cdi source file");
        let mount = fandhe_container_core::oci_runtime::OciMount::bind(
            CDI_MOUNT_PATH,
            &src,
            ["bind", "ro", "nosuid", "nodev", "noexec", "private"]
                .map(str::to_owned)
                .to_vec(),
        )
        .expect("cdi mount");
        let options = LaunchOptions::try_default()
            .expect("default launch options")
            .with_cdi_mounts(vec![mount])
            .expect("cdi mounts");
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .build()
                .expect("build launcher with cdi mounts"),
        );
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--with-cdi-mount"], json!([]));
        let id = ContainerId::new(format!("plcdim{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(
                value_of(&lines, "CDI_MOUNT_OPTS"),
                "ro,nosuid,nodev,noexec",
                "{lines:?}"
            );
            assert_eq!(
                value_of(&lines, "CDI_MOUNT_READ"),
                CDI_MOUNT_CONTENT.trim_end(),
                "{lines:?}"
            );
            println!(
                "production_launcher: launch options bound a CDI mount (scenario=CDI-M path=/cdi-lib opts=ro,nosuid,nodev,noexec read=ok)"
            );
        }));
        finish_started(started, verified);
        if let Some((rx, reader)) = reader_slot.take() {
            reader.join().expect("join reader");
            drop(rx);
        }
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after terminate"
        );
    }

    /// 試験用 hook と、その計測を起動元へ返す口。所要時間は呼び出しごとに違う固定値を送る。
    struct ReportingHook(TestHook, Arc<PrePivotReport>);

    impl PrePivotHook for ReportingHook {
        fn run(&self, rootfs: &Path) -> Result<(), TraitError> {
            // hook の stderr はコンテナの出力の pipe で、診断の経路では起動元へ届かない。
            let diagnostic = format!("{:?}", emit_diagnostic_line("pre-pivot hook"));
            assert_eq!(diagnostic, "Dropped(NotUnixSocket)");
            if matches!(self.0, TestHook::Hang) {
                self.1.record(None, Duration::from_micros(3));
            }
            let result = self.0.run(rootfs);
            let error = result.as_ref().err().map(TraitError::code);
            let us = if error.is_none() { 1 } else { 2 };
            self.1.record(error, Duration::from_micros(us));
            result
        }
    }

    /// シナリオ CDI-H・pty-init-shared-dev の試験用 hook。`Mark` は init が見た rootfs に印と、起こした子の `/proc/self/cgroup` を書き、
    /// `Fail` は失敗を返し、`Hang` は戻らず、`ShareDev` はコンテナの `/dev` を shared にする。
    enum TestHook {
        ShareDev,
        Mark,
        Fail,
        Hang,
    }

    impl PrePivotHook for TestHook {
        fn run(&self, rootfs: &Path) -> Result<(), TraitError> {
            match self {
                Self::ShareDev => {
                    let failed = || TraitError::new(ErrorCode::Internal, "make-shared failed");
                    let status = std::process::Command::new("mount")
                        .arg("--make-shared")
                        .arg(rootfs.join("dev"))
                        .status()
                        .map_err(|_| failed())?;
                    status.success().then_some(()).ok_or_else(failed)
                }
                Self::Mark => {
                    let failed = |_| TraitError::new(ErrorCode::Internal, "mark failed");
                    std::fs::write(rootfs.join("cdi-hook-ran"), std::process::id().to_string())
                        .map_err(failed)?;
                    let child = std::process::Command::new("/bin/cat")
                        .arg("/proc/self/cgroup")
                        .output()
                        .map_err(failed)?;
                    std::fs::write(rootfs.join("cdi-hook-cgroup"), child.stdout).map_err(failed)
                }
                Self::Fail => Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "hook said no",
                )),
                Self::Hang => loop {
                    std::thread::sleep(Duration::from_secs(3600));
                },
            }
        }
    }

    /// シナリオ CDI-H（GPU-2・SEC-5・REPAIR-5・#5573）: builder で注入した pivot 前の hook が本番 launcher の rootless start で
    /// コンテナの子（launch の親と別の pid）として rootfs を見て走ること、失敗は段 `cdi_hooks` の固定文言と `code` で返って
    /// 子が残らないこと、戻らない hook は launch の期限で `Timeout` になり子が残らないことを照合する。hook の子がコンテナの cgroup に居ることと、
    /// cgroup への参加が失敗したら hook が走らず段 `cgroup_join` で拒否されることも照合する（CORE-3）。
    /// 成功・失敗・期限切れの前に書き終えた計測が、その launch の分だけ起動元の `OpRecorder` に届くことも照合する（REPAIR-4）。
    fn scenario_cdi_pre_pivot_hook(
        env: &Env,
        container: &Arc<ContainerCgroup>,
        gone: &Arc<ContainerCgroup>,
        expected_cgroup: &str,
        tag: u32,
    ) {
        let recorder = Arc::new(OpRecorder::new());
        let report = Arc::new(PrePivotReport::new(Arc::clone(&recorder)));
        // 起動元の記録器の中身（op 名 成功/失敗 最長の所要）。
        let row = |s: &OpStats| {
            let max = s.latency().map(|l| l.max());
            format!("{} {}/{} {max:?}", s.name(), s.success(), s.failure())
        };
        let reported = || -> Vec<_> { recorder.snapshot().iter().map(row).collect() };
        let launcher_with =
            |hook: TestHook, cgroup: &Arc<ContainerCgroup>| -> Arc<dyn ProcessLauncher> {
                let cgroup = Arc::clone(cgroup);
                Arc::new(
                    ProductionLauncher::builder()
                        .privilege(IsolationPrivilege::RootlessSingleId)
                        .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                        .cgroup_join_source(move || cgroup.join_hook())
                        .pre_pivot_hook(Arc::new(ReportingHook(hook, Arc::clone(&report))))
                        .pre_pivot_report(Arc::clone(&report))
                        .build()
                        .expect("build launcher with a pre-pivot hook"),
                )
            };
        let run = |name: &str,
                   hook: TestHook,
                   cgroup: &Arc<ContainerCgroup>,
                   timeouts: &StartTimeouts| {
            let bundle = Bundle::new(name);
            let ld = make_rootfs(&bundle.rootfs(), true);
            write_config(&bundle, &ld, &[], json!([]));
            let id = ContainerId::new(format!("pl{name}{tag}")).expect("id");
            do_create(env, &bundle, &id);
            wait_single_thread();
            let launcher = launcher_with(hook, cgroup);
            let started = start(
                &env.store,
                &env.recorder,
                &launcher,
                &StartRequest::new(id.clone()),
                timeouts,
            );
            (bundle, id, started)
        };

        let (bundle, _id, started) = run("cdih", TestHook::Mark, container, &timeouts());
        let started =
            started.unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mark = std::fs::read_to_string(bundle.rootfs().join("cdi-hook-ran"));
        let child_cgroup = std::fs::read_to_string(bundle.rootfs().join("cdi-hook-cgroup"));
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let pid = mark.as_deref().expect("the hook must mark the rootfs");
            assert_ne!(
                pid,
                std::process::id().to_string(),
                "the hook must run in the container child"
            );
            assert_eq!(
                child_cgroup
                    .as_deref()
                    .expect("the hook must record its child's cgroup")
                    .trim(),
                expected_cgroup,
                "the child of the hook must be born in the container cgroup"
            );
        }));
        finish_started(started, verified);
        assert_eq!(reported(), ["pre_pivot_hook 1/0 Some(1µs)"]);

        let (_b, id, started) = run("cdihf", TestHook::Fail, container, &timeouts());
        let Err(err) = started else {
            panic!("a failing hook must refuse the start")
        };
        assert_eq!(
            err.code(),
            ErrorCode::FailedPrecondition,
            "{}",
            err.message()
        );
        // 親へは段名だけの固定文言が届く（hook の文言を載せない）。
        assert_eq!(
            err.message(),
            "container launch failed in the prepare_rootfs stage"
        );
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after a failed hook"
        );
        let failed = "pre_pivot_hook.FAILED_PRECONDITION 0/1 Some(0ns)";
        assert_eq!(reported(), ["pre_pivot_hook 1/1 Some(2µs)", failed]);

        let short = StartTimeouts::new(Duration::from_secs(2), timeout(), timeout())
            .expect("short launch timeout");
        let (_b, id, started) = run("cdihh", TestHook::Hang, container, &short);
        let Err(err) = started else {
            panic!("a hanging hook must time out")
        };
        assert_eq!(err.code(), ErrorCode::Timeout, "{}", err.message());
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after a hung hook"
        );
        // 戻らない hook の前に書き終えた 1 件は届く。
        let after_hang = ["pre_pivot_hook 2/1 Some(3µs)", failed];
        assert_eq!(reported(), after_hang);

        let (bundle, id, started) = run("cdihj", TestHook::Mark, gone, &timeouts());
        let Err(err) = started else {
            panic!("a failed cgroup join must refuse the start")
        };
        assert_eq!(err.code(), ErrorCode::NotFound, "{}", err.message());
        assert_eq!(
            err.message(),
            "container launch failed in the cgroup_join stage"
        );
        assert!(
            !bundle.rootfs().join("cdi-hook-ran").exists(),
            "the hook must not run after a failed cgroup join"
        );
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after a failed cgroup join"
        );
        assert_eq!(reported(), after_hang);
        println!(
            "production_launcher: pre-pivot hook ran in the child, failure and hang were refused (scenario=CDI-H)"
        );
    }

    /// シナリオ I の opt-in 環境変数(`rootless_file_owner` の helper ケースと同じ流儀)。
    fn subordinate_requested() -> bool {
        std::env::var("FANDHE_CONTAINER_TEST_ID_HELPER").as_deref() == Ok("1")
    }

    /// 起動ユーザーの euid / egid(`/proc/self/status` の実効 ID)。
    fn own_ids() -> (u32, u32) {
        let id = |key: &str| -> u32 {
            std::fs::read_to_string("/proc/self/status")
                .expect("read status")
                .lines()
                .find(|l| l.starts_with(key))
                .and_then(|l| l.split_whitespace().nth(2))
                .and_then(|v| v.parse().ok())
                .expect("parse id")
        };
        (id("Uid:"), id("Gid:"))
    }

    /// `RootlessSubordinateIds` の launcher を作る。所有者名は試験側が `USER` から渡す(ライブラリは読まない)。
    fn build_subordinate_launcher() -> Result<ProductionLauncher, TraitError> {
        ProductionLauncher::builder()
            .privilege(IsolationPrivilege::RootlessSubordinateIds)
            .subordinate_ids(SubordinateIdSource::system(std::env::var("USER").ok())?)
            .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
            .build()
    }

    /// シナリオ I(`FANDHE_CONTAINER_TEST_ID_HELPER=1`。CORE-6・SEC-5): `RootlessSubordinateIds` の launcher で
    /// 起動し、ホストから見た PID 1 の `uid_map` / `gid_map` が `/etc/subuid`・`/etc/subgid` の範囲写像と完全一致する
    /// (コンテナ 0 → 自 ID、コンテナ 1 以上 → subuid / subgid の範囲)ことを照合する。コンテナ内の
    /// `/proc/self/uid_map` は読み手基準の表示になるため照合に使わない。前提(`uidmap`・subuid / subgid の自ユーザー行)が
    /// 無ければ失敗とする。
    fn scenario_i_subordinate_ids(env: &Env, tag: u32) {
        use fandhe_container_core::rootless::{
            IdKind, SubIdOwner, TargetPid, load_subordinate_ids, read_id_map, rootless_mapping,
        };
        let launcher: Arc<dyn ProcessLauncher> =
            Arc::new(build_subordinate_launcher().expect("build subordinate launcher"));
        let (euid, egid) = own_ids();
        let name = std::env::var("USER").ok();
        let uowner = SubIdOwner::new(euid, name.clone()).expect("uid owner");
        let gowner = SubIdOwner::new(euid, name).expect("gid owner");
        let uranges =
            load_subordinate_ids(Path::new("/etc/subuid"), &uowner).expect("load /etc/subuid");
        let granges =
            load_subordinate_ids(Path::new("/etc/subgid"), &gowner).expect("load /etc/subgid");
        assert!(
            !uranges.is_empty() && !granges.is_empty(),
            "scenario I requires subuid/subgid entries for the current user"
        );
        let want_uid = rootless_mapping(euid, &uranges).expect("uid range mapping");
        let want_gid = rootless_mapping(egid, &granges).expect("gid range mapping");

        let bundle = Bundle::new("i");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        let id = ContainerId::new(format!("pli{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let target = TargetPid::new(pid.get()).expect("target pid");
            let uid_map = read_id_map(target, IdKind::Uid).expect("read uid_map");
            let gid_map = read_id_map(target, IdKind::Gid).expect("read gid_map");
            assert_eq!(uid_map.as_slice(), want_uid.entries());
            assert_eq!(gid_map.as_slice(), want_gid.entries());
            assert!(uid_map.len() >= 2 && gid_map.len() >= 2, "{uid_map:?}");
            let first_sub_uid = uranges.first().expect("a subuid range").start();
            assert_eq!(
                uid_map.get(1).map(|m| (m.container_id, m.host_id)),
                Some((1, first_sub_uid))
            );

            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(value_of(&lines, "PID"), "1");
            assert_eq!(value_of(&lines, "NONEWPRIVS"), "1");
            assert_eq!(value_of(&lines, "SECCOMP"), "2");
            println!(
                "production_launcher: subordinate id mapping verified (uid extents={}, gid extents={})",
                uid_map.len(),
                gid_map.len()
            );
        }));
        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        let (rx, reader) = reader_slot.take().expect("reader slot");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// シナリオ S の範囲写像版(`FANDHE_CONTAINER_TEST_ID_HELPER=1`。CORE-6・SEC-5・SUP-12): ホストのファイルを
    /// 封印 memfd(`InjectedContent::from_file`)にした注入が、`RootlessSubordinateIds` の launcher で拒否されず、
    /// 内容とモードが具体値でコンテナへ届くことを照合する。呼び出し元のメモリの内容(`from_bytes`)は start の前に
    /// 拒否されることも照合する（holder のメモリに secret が無いことは `rootless_holder_memory` が照合する）。
    fn scenario_s_subordinate_sealed_inject(env: &Env, tag: u32) {
        let host_dir = scratch_root().join(format!("fandhe-plt-sealed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&host_dir);
        std::fs::create_dir_all(&host_dir).expect("host dir");
        let host_file = host_dir.join("secret");
        std::fs::write(&host_file, LO_SECRET_CONTENT).expect("write host secret");
        let build = |content: InjectedContent| -> Result<ProductionLauncher, TraitError> {
            let mut tmpfs = TmpfsMountSet::new();
            tmpfs
                .push(TmpfsMountSpec::new(LO_TMPFS_DEST, None).expect("tmpfs spec"))
                .expect("push tmpfs");
            let mut inject = InjectedFileSet::new();
            inject
                .push(
                    InjectedFileSpec::new(
                        LO_SECRET_PATH,
                        content,
                        InjectedFileMode::new(LO_SECRET_MODE).expect("mode"),
                    )
                    .expect("inject spec"),
                )
                .expect("push inject");
            let options =
                LaunchOptions::new(tmpfs, inject, LaunchIpcMode::Host).expect("launch options");
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSubordinateIds)
                .subordinate_ids(SubordinateIdSource::system(std::env::var("USER").ok())?)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .build()
        };
        // 呼び出し元のメモリの内容は build で拒否される(fork 前)。
        let refused = build(
            InjectedContent::from_bytes(LO_SECRET_CONTENT.as_bytes().to_vec()).expect("content"),
        )
        .expect_err("caller-memory content must be refused under subordinate ids");
        assert_eq!(refused.code(), ErrorCode::InvalidArgument);

        let file = std::fs::File::open(&host_file).expect("open host secret");
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            build(InjectedContent::from_file(&file).expect("sealed content"))
                .expect("build subordinate launcher with sealed injection"),
        );
        drop(file);
        let _ = std::fs::remove_dir_all(&host_dir);

        let bundle = Bundle::new("ss");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--with-launch-options"], json!([]));
        let id = ContainerId::new(format!("plss{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(value_of(&lines, "LO_SECRET_DIR"), "tmpfs");
            assert_eq!(value_of(&lines, "LO_SECRET"), LO_SECRET_CONTENT);
            assert_eq!(value_of(&lines, "LO_SECRET_MODE"), "440");
            println!(
                "production_launcher: injected secret reached the container under subordinate id mapping (scenario=S-subordinate)"
            );
        }));
        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        let (rx, reader) = reader_slot.take().expect("reader slot");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// root で実行された場合のシナリオ I: `RootlessSubordinateIds` の構築が `PermissionDenied` で拒否される
    /// (コンテナ内 root をホスト root へ写さない。SEC-5)。
    fn scenario_i_root_refused() {
        let err = build_subordinate_launcher().expect_err("root must be refused");
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        println!(
            "production_launcher: scenario=subordinate-root-refused code={:?}",
            err.code()
        );
    }

    /// 指定の `cwd`・`user` で create → start し、`READY` までのプローブ出力を返して terminate・回収する
    /// (OCI-1・SEC-5)。`prepare` は rootfs の準備(作業ディレクトリの作成など)。非 root の `user` のときは
    /// ホストから見た uid を `HOST_UIDS` 行として足す。
    fn run_probe_with(
        env: &Env,
        launcher: &Arc<dyn ProcessLauncher>,
        name: &str,
        cwd: &str,
        user: (u32, u32),
        prepare: &dyn Fn(&Path),
        tag: u32,
    ) -> Vec<String> {
        run_probe_groups(env, launcher, name, cwd, user, &[], prepare, tag)
    }

    /// `run_probe_with` に `additionalGids` を指定できる版。ホストから見た補助グループを `HOST_GROUPS` 行として足す
    /// (OCI-1・SEC-5・CORE-6)。
    // 既存の `run_probe_with` と同じ並びに `additionalGids` を足した試験用ヘルパーで、引数は呼び出し側の
    // 試験ごとに全て異なる値を取る。構造体に束ねると 1 回限りの型が増えるため抑止する。
    #[allow(clippy::too_many_arguments)]
    fn run_probe_groups(
        env: &Env,
        launcher: &Arc<dyn ProcessLauncher>,
        name: &str,
        cwd: &str,
        user: (u32, u32),
        additional_gids: &[u32],
        prepare: &dyn Fn(&Path),
        tag: u32,
    ) -> Vec<String> {
        let bundle = Bundle::new(name);
        let ld = make_rootfs(&bundle.rootfs(), true);
        prepare(&bundle.rootfs());
        write_config_groups(&bundle, &ld, &[], json!([]), cwd, user, additional_gids);
        let id = ContainerId::new(format!("pl{name}{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let mut lines = Vec::new();
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let output = started.process().take_output().expect("container output");
            let stdout = output.stdout.expect("container stdout");
            reader_slot = Some(spawn_reader(stdout));
            lines = collect_probe(&reader_slot, &started, output.stderr);
            if user != (0, 0) {
                let host = status_field(&format!("/proc/{pid}/status"), "Uid:")
                    .unwrap_or_else(|| "missing".to_string());
                lines.push(format!(
                    "HOST_UIDS {}",
                    host.split_whitespace().collect::<Vec<_>>().join(",")
                ));
                let groups = status_field(&format!("/proc/{pid}/status"), "Groups:")
                    .unwrap_or_else(|| "missing".to_string());
                lines.push(format!(
                    "HOST_GROUPS {}",
                    groups.split_whitespace().collect::<Vec<_>>().join(",")
                ));
            }
        }));
        finish_started(started, verified);
        if let Some((rx, reader)) = reader_slot.take() {
            reader.join().expect("join reader");
            drop(rx);
        }
        assert!(eventually(|| children_of_self().is_empty()));
        lines
    }

    /// シナリオ L(OCI-1・TASK-29): `process.cwd` が rootfs 内の既存ディレクトリ(`/work/dir`)なら、
    /// pivot 直後に fd 起点で移り、コンテナ内の `/proc/self/cwd` がそのパスを指す。`/` のときは `/` のまま。
    fn scenario_l_working_dir(env: &Env, tag: u32) {
        let mk = |root: &Path| mkdir(&root.join("work/dir"));
        let lines = run_probe_with(env, &env.launcher, "l", "/work/dir", (0, 0), &mk, tag);
        assert_eq!(value_of(&lines, "CWD"), "/work/dir");
        assert_eq!(value_of(&lines, "UIDS"), "0,0,0,0");
        let lines = run_probe_with(env, &env.launcher, "l0", "/", (0, 0), &mk, tag);
        assert_eq!(value_of(&lines, "CWD"), "/");
        println!("production_launcher: scenario=working-dir cwd=/work/dir applied, / kept");
    }

    /// シナリオ M・N(OCI-1・TASK-29・SEC-1): 存在しない `cwd` は `NotFound`、ファイルを指す・symlink を含む `cwd` は
    /// `InvalidArgument` で start が失敗し、状態は Created のまま子が残らない。
    fn scenario_m_n_working_dir_refused(env: &Env, tag: u32) {
        for (name, cwd, want) in [
            ("m", "/missing", ErrorCode::NotFound),
            ("n", "/afile", ErrorCode::InvalidArgument),
            ("ns", "/alink/x", ErrorCode::InvalidArgument),
        ] {
            let bundle = Bundle::new(name);
            let ld = make_rootfs(&bundle.rootfs(), true);
            std::fs::write(bundle.rootfs().join("afile"), b"x").expect("write file");
            mkdir(&bundle.rootfs().join("real/x"));
            std::os::unix::fs::symlink("real", bundle.rootfs().join("alink")).expect("symlink");
            write_config_with(&bundle, &ld, &[], json!([]), cwd, (0, 0));
            let id = ContainerId::new(format!("pl{name}{tag}")).expect("id");
            do_create(env, &bundle, &id);
            wait_single_thread();
            let err = match start(
                &env.store,
                &env.recorder,
                &env.launcher,
                &StartRequest::new(id.clone()),
                &timeouts(),
            ) {
                Ok(_) => panic!("start must fail for cwd {cwd}"),
                Err(e) => e,
            };
            assert_eq!(err.code(), want, "{cwd}: {}", err.message());
            assert_eq!(state_of(&env.store, &id), ContainerState::Created);
            assert!(!env.launcher.last_launch_may_have_left_process());
            assert!(
                eventually(|| children_of_self().is_empty()),
                "no child may remain: {:?}",
                children_of_self()
            );
            println!(
                "production_launcher: scenario=working-dir-refused cwd={cwd} code={:?} state=created children=0",
                err.code()
            );
        }
    }

    /// シナリオ O(OCI-1・SEC-5): 単一 ID 写像で 0/0 以外の `process.user` は、fork の前に `FailedPrecondition` で
    /// 拒否される(状態は Created のまま、子は残らない)。
    fn scenario_o_user_outside_mapping_refused(env: &Env, tag: u32) {
        let bundle = Bundle::new("o");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config_with(&bundle, &ld, &[], json!([]), "/", (1000, 1000));
        let id = ContainerId::new(format!("plo{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let err = match start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) {
            Ok(_) => panic!("start must fail for an unmapped user"),
            Err(e) => e,
        };
        assert_eq!(
            err.code(),
            ErrorCode::FailedPrecondition,
            "{}",
            err.message()
        );
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(children_of_self().is_empty());
        println!(
            "production_launcher: scenario=user-unmapped-refused code={:?} state=created children=0",
            err.code()
        );
    }

    /// シナリオ O の拡張(OCI-1・SEC-5・CORE-6): 単一 ID 写像では `setgroups` が `deny` のため、
    /// `additionalGids` の指定は fork の前に `FailedPrecondition` で拒否され、状態は Created のまま子が残らない。
    fn scenario_o_groups_single_id_refused(env: &Env, tag: u32) {
        let bundle = Bundle::new("og");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config_groups(&bundle, &ld, &[], json!([]), "/", (0, 0), &[0]);
        let id = ContainerId::new(format!("plog{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let err = match start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) {
            Ok(_) => panic!("start must fail for additionalGids under a single id mapping"),
            Err(e) => e,
        };
        assert_eq!(
            err.code(),
            ErrorCode::FailedPrecondition,
            "{}",
            err.message()
        );
        assert_eq!(
            err.message(),
            "process.user.additionalGids requires a subordinate id mapping (SEC-5)"
        );
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(children_of_self().is_empty());
        println!(
            "production_launcher: scenario=groups-single-id-refused code={:?} state=created children=0",
            err.code()
        );
    }

    /// シナリオ I の拡張(`FANDHE_CONTAINER_TEST_ID_HELPER=1`。OCI-1・SEC-5・CORE-6): 範囲写像で `process.user` 1000:1000 を
    /// 指定すると、コンテナ内の実・実効・保存・FS の uid / gid が 1000 になり、ホストから見た uid は
    /// 「subuid の先頭 + 999」になる(コンテナ 1 → subuid 先頭)。
    /// 補助グループ: `additionalGids` [3000, 2000] を指定すると、コンテナ内の `Groups:` が `2000,3000`、ホストから見た
    /// `/proc/<pid>/status` の `Groups:` が subgid 先頭 + 1999 / + 2999 になる。
    fn scenario_i_user_applied(tag: u32) {
        use fandhe_container_core::rootless::{SubIdOwner, load_subordinate_ids};
        let state_dir = Bundle::new("istate");
        let store = FileStateStore::open(
            StateRoot::from_override(state_dir.dir.join("state")).expect("state root"),
        )
        .expect("open state store");
        let launcher: Arc<dyn ProcessLauncher> =
            Arc::new(build_subordinate_launcher().expect("build subordinate launcher"));
        let env = Env {
            store,
            state_dir,
            launcher: Arc::clone(&launcher),
            recorder: OpRecorder::new(),
        };
        let (euid, _) = own_ids();
        let owner = SubIdOwner::new(euid, std::env::var("USER").ok()).expect("owner");
        let uranges =
            load_subordinate_ids(Path::new("/etc/subuid"), &owner).expect("load /etc/subuid");
        let base = uranges.first().expect("a subuid range").start();
        let lines = run_probe_with(&env, &launcher, "iu", "/", (1000, 1000), &|_| (), tag);
        assert_eq!(value_of(&lines, "UIDS"), "1000,1000,1000,1000");
        assert_eq!(value_of(&lines, "GIDS"), "1000,1000,1000,1000");
        let host_uid = base + 999;
        assert!(
            value_of(&lines, "HOST_UIDS")
                .split(',')
                .all(|v| v == host_uid.to_string()),
            "{lines:?}"
        );
        println!("production_launcher: scenario=user-applied uid=gid=1000 host_uid={host_uid}");
        // 補助グループ: additionalGids [3000, 2000] は gid 写像内(コンテナ 1 → subgid 先頭)なので適用され、
        // コンテナ内の Groups: はカーネルがソートした 2000,3000、ホストからは subgid 先頭 + 1999 / + 2999 に見える。
        let gowner = SubIdOwner::new(euid, std::env::var("USER").ok()).expect("gid owner");
        let granges =
            load_subordinate_ids(Path::new("/etc/subgid"), &gowner).expect("load /etc/subgid");
        let gbase = granges.first().expect("a subgid range").start();
        let lines = run_probe_groups(
            &env,
            &launcher,
            "ig",
            "/",
            (1000, 1000),
            &[3000, 2000],
            &|_| (),
            tag,
        );
        assert_eq!(value_of(&lines, "GROUPS"), "2000,3000", "{lines:?}");
        let host_gids = format!("{},{}", gbase + 1999, gbase + 2999);
        assert_eq!(value_of(&lines, "HOST_GROUPS"), host_gids, "{lines:?}");
        println!(
            "production_launcher: scenario=groups-applied gids=2000,3000 host_gids={host_gids}"
        );
    }

    /// シナリオ E: 状態ルート自身、または状態ルートへの symlink 別名を bind mount の元にした start は、本番 launcher
    /// へ渡る前に `InvalidArgument` で拒否され、状態は Created のまま子が残らない（SEC-1・SEC-4）。
    /// start 後の改名・別の bind mount による別名は、namespace 内の mount 権限が要るため本試験の範囲外
    /// （`exec::mount_binds` の単体試験が inode の鎖で照合する）。
    fn scenario_e_state_root_bind_refused(env: &Env, tag: u32) {
        let state_root = env.state_dir.dir.join("state");
        let alias_dir = Bundle::new("e-alias");
        let alias = alias_dir.dir.join("state-alias");
        std::os::unix::fs::symlink(&state_root, &alias).expect("symlink alias of state root");
        for (label, source) in [("direct", state_root.clone()), ("symlink", alias)] {
            let bundle = Bundle::new("e");
            let ld = make_rootfs(&bundle.rootfs(), true);
            let mounts = json!([{
                "destination": BIND_DEST,
                "type": "bind",
                "source": source.to_str().expect("utf8 source path"),
                "options": ["bind", "rw"]
            }]);
            write_config(&bundle, &ld, &["--with-bind"], mounts);
            let id = ContainerId::new(format!("ple{label}{tag}")).expect("id");
            do_create(env, &bundle, &id);

            wait_single_thread();
            let err = match start(
                &env.store,
                &env.recorder,
                &env.launcher,
                &StartRequest::new(id.clone()),
                &timeouts(),
            ) {
                Ok(_) => panic!("start must refuse a bind of the state root ({label})"),
                Err(e) => e,
            };
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{}", err.message());
            assert_eq!(state_of(&env.store, &id), ContainerState::Created);
            assert!(!env.launcher.last_launch_may_have_left_process());
            assert!(
                children_of_self().is_empty(),
                "no process may be spawned for a refused bind ({label})"
            );
            println!(
                "production_launcher: scenario=state-root-bind-refused kind={label} code={:?}",
                err.code()
            );
        }
    }

    /// シナリオ F: `mounts[]` の bind 先が `linux.readonlyPaths` と重なる config は、fork 前に `InvalidArgument` で拒否される
    /// （SEC-1・SEC-2・OCI-4。`check_against_protected_paths`。同一・祖先・子孫を字句で拒否する）。
    ///
    /// 状態は Created のまま子が作られない（入口の拒否の副作用の無さを固定する）。
    /// config だけでは記録後のマウント差し替えを
    /// 作れない（`apply_readonly_paths` は symlink を辿らず、重なりは字句で拒否される）。
    /// Landlock の Mount 識別子照合（CORE-5）の
    /// 拒否理由（`ViolationReason::LandlockMountIdentityMismatch`）は `exec/landlock.rs`・`landlock/apply.rs` の単体試験が照合する。
    /// 本番経路で記録後に差し替える試験は test 限定の注入口が core に無いため未実装。
    /// 記録と一致する側はシナリオ A・D の成功が担う。
    fn scenario_f_bind_over_protected_path_refused(env: &Env, tag: u32) {
        let src = Bundle::new("f-src");
        let bundle = Bundle::new("f");
        let ld = make_rootfs(&bundle.rootfs(), true);
        let mounts = json!([{
            "destination": BIND_DEST,
            "type": "bind",
            "source": src.dir.to_str().expect("utf8 source path"),
            "options": ["bind", "rw"]
        }]);
        write_config(&bundle, &ld, &[], mounts);
        let path = bundle.dir.join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read config.json"))
                .expect("parse config.json");
        config["linux"]["readonlyPaths"] = json!([BIND_DEST]);
        std::fs::write(
            &path,
            serde_json::to_vec(&config).expect("serialize config"),
        )
        .expect("rewrite config.json");
        let id = ContainerId::new(format!("plf{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let err = match start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) {
            Ok(_) => panic!("start must refuse a bind destination that overlaps a readonly path"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{}", err.message());
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(!env.launcher.last_launch_may_have_left_process());
        assert!(
            children_of_self().is_empty(),
            "no process may be spawned for a refused config: {:?}",
            children_of_self()
        );
        println!(
            "production_launcher: scenario=bind-over-protected-path-refused code={:?} state=created children=0",
            err.code()
        );
    }

    /// シナリオ G: ホストの `/dev`（devtmpfs）を `bind` / `rbind` の元にした start は、付け替えた自分のマウントの
    /// fstype 名（`devtmpfs`）で拒否される。
    /// 起動は失敗し、状態は Created のまま子が残らず、後始末で bind 先（rootfs 内の `/data`）が
    /// 残らない（SEC-1）。`f_type` は tmpfs と同じ値のため `fstatfs` の判定では通り、mountinfo の照合だけが拒否する。
    /// 拒否理由そのものは `exec::bind_mounts` の単体試験が照合する（launch 中の拒否は pivot 後の子で起き、
    /// 状態 pipe では親へ届かない）。
    fn scenario_g_devtmpfs_bind_refused(env: &Env, tag: u32) {
        // 前提: ホストの `/dev` が devtmpfs であること（そうでない環境では本シナリオは意味を持たないため失敗させる）。
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
        assert!(
            mountinfo.lines().any(|l| {
                let (pre, post) = l.split_once(" - ").unwrap_or((l, ""));
                pre.split(' ').nth(4) == Some("/dev") && post.starts_with("devtmpfs ")
            }),
            "host /dev must be a devtmpfs mount for scenario G"
        );
        for label in ["bind", "rbind"] {
            let bundle = Bundle::new("g");
            let ld = make_rootfs(&bundle.rootfs(), true);
            let mounts = json!([{
                "destination": BIND_DEST,
                "type": "bind",
                "source": "/dev",
                "options": [label, "rw"]
            }]);
            write_config(&bundle, &ld, &["--with-bind"], mounts);
            let id = ContainerId::new(format!("plg{label}{tag}")).expect("id");
            do_create(env, &bundle, &id);

            wait_single_thread();
            let err = match start(
                &env.store,
                &env.recorder,
                &env.launcher,
                &StartRequest::new(id.clone()),
                &timeouts(),
            ) {
                Ok(_) => panic!("start must refuse a devtmpfs bind source ({label})"),
                Err(e) => e,
            };
            assert_ne!(err.code(), ErrorCode::Timeout, "{}", err.message());
            assert_eq!(state_of(&env.store, &id), ContainerState::Created);
            assert!(!env.launcher.last_launch_may_have_left_process());
            assert!(
                eventually(|| children_of_self().is_empty()),
                "no process may remain after a refused launch ({label}): {:?}",
                children_of_self()
            );
            // 後始末: 適用の段が rootfs 内に作った bind 先は取り除かれている。
            assert!(
                !bundle
                    .rootfs()
                    .join(BIND_DEST.trim_start_matches('/'))
                    .exists(),
                "the bind destination must be rolled back ({label})"
            );
            println!(
                "production_launcher: scenario=devtmpfs-bind-refused kind={label} code={:?} state=created children=0 dest-removed",
                err.code()
            );
        }
    }

    /// ディレクトリ木を別の場所へ複製する（通常ファイルとディレクトリのみ。権限を引き継ぐ）。
    fn copy_tree(from: &Path, to: &Path) {
        std::fs::create_dir(to).expect("create copy dir");
        let mode = std::fs::metadata(from)
            .expect("stat source dir")
            .permissions();
        std::fs::set_permissions(to, mode).expect("chmod copy dir");
        for entry in std::fs::read_dir(from).expect("read source dir") {
            let entry = entry.expect("dir entry");
            let target = to.join(entry.file_name());
            let kind = entry.file_type().expect("file type");
            if kind.is_dir() {
                copy_tree(&entry.path(), &target);
            } else if kind.is_file() {
                std::fs::copy(entry.path(), &target).expect("copy file");
            } else {
                panic!("unexpected entry kind in state root: {:?}", entry.path());
            }
        }
    }

    /// シナリオ H: start が状態ルートを固定した後（launcher が子を作る直前）に状態ルートが改名されると、
    /// 適用の段が記録したパスを辿り直して食い違いを検出し、bind mount を行わず拒否する（SEC-1）。
    /// 元は状態ルートと無関係なディレクトリで、改名が無ければ受理される（シナリオ D と同じ構成）。
    /// 子を作る前に 1 回だけ、状態ルートを別名へ改名し、同じパスへ内容を複製した別の inode の
    /// ディレクトリを置く（start の後始末が同じパスの状態ストアを使い続けられるようにするため。
    /// 固定した実体は改名先に残る）。状態は Created のまま子が残らず、bind 先も残らない。
    fn scenario_h_state_root_moved_after_start(env: &Env, tag: u32) {
        let src = Bundle::new("h-src");
        let bundle = Bundle::new("h");
        let ld = make_rootfs(&bundle.rootfs(), true);
        let mounts = json!([{
            "destination": BIND_DEST,
            "type": "bind",
            "source": src.dir.to_str().expect("utf8 source path"),
            "options": ["bind", "rw"]
        }]);
        write_config(&bundle, &ld, &["--with-bind"], mounts);
        let id = ContainerId::new(format!("plh{tag}")).expect("id");
        do_create(env, &bundle, &id);

        let state_root = env.state_dir.dir.join("state");
        let moved = env.state_dir.dir.join("state-moved");
        {
            let (from, to) = (state_root.clone(), moved.clone());
            *PRE_SPAWN_HOOK
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Box::new(move || {
                std::fs::rename(&from, &to).expect("rename state root after start");
                copy_tree(&to, &from);
            }));
        }
        wait_single_thread();
        let result = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        );
        // 固定した実体（改名先）は不要になる。同じパスの複製が以降の状態ルートになる。
        let renamed = moved.exists();
        if renamed {
            std::fs::remove_dir_all(&moved).expect("remove the renamed original state root");
        }
        assert!(
            renamed,
            "the pre-spawn hook must have renamed the state root"
        );
        let err = match result {
            Ok(_) => panic!("start must refuse when the state root moved after start"),
            Err(e) => e,
        };
        assert_ne!(err.code(), ErrorCode::InvalidArgument, "{}", err.message());
        assert_ne!(err.code(), ErrorCode::Timeout, "{}", err.message());
        assert!(!env.launcher.last_launch_may_have_left_process());
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no process may remain after a refused launch: {:?}",
            children_of_self()
        );
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(
            std::fs::read_dir(&src.dir)
                .expect("read bind source")
                .next()
                .is_none(),
            "nothing may be written to the bind source"
        );
        assert!(
            !bundle
                .rootfs()
                .join(BIND_DEST.trim_start_matches('/'))
                .exists(),
            "no bind destination may remain"
        );
        println!(
            "production_launcher: scenario=state-root-moved-after-start code={:?} state=created children=0",
            err.code()
        );
    }

    /// `/proc/<x>/status` の cap 行（16 桁の 16 進）を `u64` へ直す。
    fn cap_value(text: &str) -> u64 {
        u64::from_str_radix(text.trim(), 16)
            .unwrap_or_else(|e| panic!("cap field {text:?} is not hex: {e}"))
    }

    /// 起動済みの子を、成否に関わらず terminate して回収する共通後始末（panic を覆い隠さない）。
    fn finish_started(
        started: fandhe_container_core::oci_runtime::StartedContainer,
        verified: std::thread::Result<()>,
    ) {
        let pid = started.process().pid();
        let (_record, process) = started.into_parts();
        let terminated = process.terminate(timeout());
        if let Err(p) = verified {
            if let Err(e) = &terminated {
                eprintln!(
                    "production_launcher: terminate after failed verification also failed: {e:?}"
                );
            }
            std::panic::resume_unwind(p);
        }
        terminated.expect("terminate");
        assert!(
            eventually(|| !Path::new(&format!("/proc/{pid}")).exists()),
            "/proc/{pid} must disappear after terminate"
        );
    }

    /// シナリオ J: exec 後の capability と seccomp の実効（SEC-1・CORE-5）。
    /// - capability: コンテナ内プローブ（`--with-restrictions`）の `/proc/self/status` が `CapInh`・`CapAmb` = 0、
    ///   `CapPrm`・`CapEff`・`CapBnd` = `0x0000_0000_a804_25fb`（OCI 既定の 14 個。公開 API の `OCI_DEFAULT_CAPABILITIES` から
    ///   組んだマスクとリテラルの両方と照合）。ホストから見た同プロセスの `/proc/<pid>/status` も同値
    /// - seccomp: `mount(2)` が `EPERM`（`escape_probe_mount`。capability 不足でも `EPERM` になり得るため網羅確認）、許可された
    ///   `openat` / `read`（`/proc/thread-self/status`）が成功する対照、`NoNewPrivs: 1`・`Seccomp: 2`
    fn scenario_j_exec_restrictions(env: &Env, tag: u32) {
        // 公開 API の OCI 既定集合から組んだマスクと、リテラルの両方で照合する（`tests/capabilities.rs` の `mask_of` と同じ作り方）。
        let from_api = OCI_DEFAULT_CAPABILITIES
            .iter()
            .fold(0u64, |m, c| m | (1u64 << c.index()));
        const OCI_DEFAULT_MASK: u64 = 0x0000_0000_a804_25fb;
        assert_eq!(from_api, OCI_DEFAULT_MASK, "OCI default capability mask");

        // 適用前の kcmp 対照（親は組み込みフィルタを載せていない）。外側が拒否する環境は前提欠如と
        // して失敗させる。
        let kcmp_before = probe_kcmp_self_for_test();
        let seccomp_before =
            status_field("/proc/self/status", "Seccomp:").unwrap_or_else(|| "unknown".to_string());
        match classify_kcmp_before(kcmp_before) {
            KcmpPrecondition::Ok => {}
            KcmpPrecondition::Denied { errno } => {
                panic!("{}", precondition_message(errno, &seccomp_before))
            }
            // 判定不能は前提欠如と表示せず、汎用の失敗にする（fail-closed）。
            KcmpPrecondition::Unknown => panic!(
                "production_launcher: kcmp control probe could not be evaluated (got {kcmp_before:?})"
            ),
        }

        let bundle = Bundle::new("j");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--with-restrictions"], json!([]));
        let id = ContainerId::new(format!("plj{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let output = started.process().take_output().expect("container output");
            let (rx, reader) = spawn_reader(output.stdout.expect("container stdout"));
            reader_slot = Some((rx, reader));
            let lines = collect_probe(&reader_slot, &started, output.stderr);

            // コンテナ内（exec 後の PID 1）から見た値。
            assert_eq!(value_of(&lines, "PID"), "1");
            for (key, want) in [
                ("CapInh", 0),
                ("CapAmb", 0),
                ("CapPrm", OCI_DEFAULT_MASK),
                ("CapEff", OCI_DEFAULT_MASK),
                ("CapBnd", OCI_DEFAULT_MASK),
            ] {
                assert_eq!(
                    cap_value(value_of(&lines, &format!("CAP {key}"))),
                    want,
                    "in-container {key}"
                );
                // ホストから見た同じプロセス（exec 後）の値。
                let host = status_field(&format!("/proc/{pid}/status"), &format!("{key}:"))
                    .unwrap_or_else(|| panic!("host {key} missing"));
                assert_eq!(cap_value(&host), want, "host view of {key}");
            }
            assert_eq!(value_of(&lines, "NONEWPRIVS"), "1");
            assert_eq!(value_of(&lines, "SECCOMP"), "2");
            // 拒否される syscall と、許可される syscall の対照。
            assert_eq!(value_of(&lines, "SECCOMP_MOUNT"), "Ok(Errno(1))");
            assert_eq!(value_of(&lines, "SECCOMP_CONTROL"), "ok");
            // 識別的な照合: kcmp の EPERM は seccomp 以外では生じない（親側の適用前の対照が成功している前提）。
            assert!(
                !lines.iter().any(|l| l.starts_with("SECCOMP_RECORD_ERROR")),
                "seccomp record probe failed: {lines:?}"
            );
            let record_text = lines
                .iter()
                .filter_map(|l| l.strip_prefix("SECCOMP_RECORD "))
                .collect::<Vec<_>>()
                .join("\n");
            let rec = SeccompProbeRecord::parse(&record_text)
                .unwrap_or_else(|e| panic!("parse post-exec seccomp record: {e}; {lines:?}"));
            assert_eq!(rec.kcmp, ProbeOutcome::Errno(1), "post-exec kcmp EPERM");
            assert_eq!(rec.seccomp_mode, "2", "post-exec SECCOMP_MODE_FILTER");
            assert_eq!(rec.control, ProbeOutcome::Ok, "post-exec control read");
            assert_eq!(rec.mount, ProbeOutcome::Errno(1), "post-exec mount EPERM");
            assert_eq!(
                rec.pivot_root,
                ProbeOutcome::Errno(1),
                "post-exec pivot_root EPERM"
            );
            assert_eq!(
                rec.umount2,
                ProbeOutcome::Errno(1),
                "post-exec umount2 EPERM"
            );
            // 引数つきルール（MAC-4・SEC-1）。AF_UNIX は陽性対照。
            assert_eq!(
                rec.vsock,
                ProbeOutcome::Errno(1),
                "post-exec socket(AF_VSOCK) EPERM"
            );
            assert_eq!(
                rec.vsock_high_bits,
                ProbeOutcome::Errno(1),
                "post-exec socket(AF_VSOCK | 1<<32) EPERM"
            );
            assert_eq!(
                rec.unix_socket,
                ProbeOutcome::Ok,
                "post-exec socket(AF_UNIX) allowed"
            );
            println!("production_launcher: scenario=j pid={pid} post-exec caps and seccomp ok");
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// シナリオ T: `process.capabilities` の drop が exec 後の PID 1 に効く（SEC-1・CRI-2）。
    /// 3 集合を「OCI 既定 - CAP_NET_RAW - CAP_MKNOD」にすると、`CapPrm`・`CapEff`・`CapBnd` が
    /// `0xa80425fb` から bit 13・27 を除いた `0xa00405fb` になり、`CapInh`・`CapAmb` は 0 のまま。
    fn scenario_t_capabilities_drop(env: &Env, tag: u32) {
        const DROPPED_MASK: u64 = 0x0000_0000_a004_05fb;
        let names: Vec<&str> = OCI_DEFAULT_CAPABILITIES
            .iter()
            .filter(|c| c.as_str() != "CAP_NET_RAW" && c.as_str() != "CAP_MKNOD")
            .map(|c| c.as_str())
            .collect();
        let bundle = Bundle::new("t");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--with-restrictions"], json!([]));
        let path = bundle.dir.join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read config")).expect("json");
        config["process"]["capabilities"] =
            json!({"bounding": names, "effective": names, "permitted": names});
        std::fs::write(&path, serde_json::to_vec(&config).expect("serialize")).expect("write");
        let id = ContainerId::new(format!("plv{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let output = started.process().take_output().expect("container output");
            let (rx, reader) = spawn_reader(output.stdout.expect("container stdout"));
            reader_slot = Some((rx, reader));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            for (key, want) in [
                ("CapInh", 0),
                ("CapAmb", 0),
                ("CapPrm", DROPPED_MASK),
                ("CapEff", DROPPED_MASK),
                ("CapBnd", DROPPED_MASK),
            ] {
                assert_eq!(
                    cap_value(value_of(&lines, &format!("CAP {key}"))),
                    want,
                    "in-container {key}"
                );
                let host = status_field(&format!("/proc/{pid}/status"), &format!("{key}:"))
                    .unwrap_or_else(|| panic!("host {key} missing"));
                assert_eq!(cap_value(&host), want, "host view of {key}");
            }
            println!(
                "production_launcher: capabilities drop applied (scenario=T pid={pid} cap_eff=0xa00405fb)"
            );
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// シナリオ pinned-netns の opt-in 環境変数。値は `<置き場>:<pin のパス>`（init user namespace 所有の netns を
    /// 人間担当の準備手順が `unshare --net=<pin>` で pin したもの。docs/verification/real-machine-tests.md）。
    const PINNED_NETNS_ENV: &str = "FANDHE_CONTAINER_TEST_PINNED_NETNS";

    /// シナリオ pinned-netns(NET-1・SEC-1・CORE-3・REPAIR-12): 供給側（#3074）とは独立に
    /// `LaunchOptions::with_netns_join` で参加先を直接注入し、本番 launcher の中間プロセスが user namespace の作成前に
    /// pin 済み netns へ `setns` して PID 1 を exec するまでの結線を通す。起動後に、コンテナの `/proc/<pid>/ns/net` が
    /// pin の inode と一致し、uid が非特権 UID(ホストの自 uid)に写像されていることを具体値で照合する。
    ///
    /// 前提(人間担当・root での準備): 試験プロセスは非 root で ambient に `CAP_SYS_ADMIN` を持つ
    /// (`setpriv --ambient-caps +sys_admin` 等)。前提が欠けるときは `PRECONDITION FAILED` で落とす。
    /// 環境変数が未設定のときは明示の行を出して実行しない(CI の ubuntu では init 所有の netns を作れないため)。
    ///
    /// `deferred` が真なら、参加先を起動権の予約の後で渡す経路(`claim_start_awaiting_netns` →
    /// `ClaimedNetnsStart::pin_netns_join` → `launch`。CORE-2・#3074)を通し、同じ照合をする。
    fn scenario_pinned_netns_join(env: &Env, tag: u32, deferred: bool) {
        let Ok(spec) = std::env::var(PINNED_NETNS_ENV) else {
            println!(
                "production_launcher: pinned netns join case not requested (set {PINNED_NETNS_ENV}=<root>:<pin>)"
            );
            return;
        };
        let (pin_root, pin_path) = spec.split_once(':').unwrap_or_else(|| {
            panic!("PRECONDITION FAILED: {PINNED_NETNS_ENV} must be <root>:<pin>")
        });
        let (euid, _) = own_ids();
        assert_ne!(
            euid, 0,
            "PRECONDITION FAILED: the pinned netns scenario needs an unprivileged uid"
        );
        let cap_amb = status_field("/proc/self/status", "CapAmb:")
            .map(|v| cap_value(&v))
            .expect("CapAmb");
        assert_ne!(
            cap_amb & (1 << 21),
            0,
            "PRECONDITION FAILED: ambient CAP_SYS_ADMIN is required (CapAmb={cap_amb:#x})"
        );
        let meta = std::fs::metadata(pin_path)
            .unwrap_or_else(|e| panic!("PRECONDITION FAILED: stat pin: {e}"));
        let pin_ino = meta.ino();
        let target = fandhe_container_core::oci_runtime::NetnsJoinTarget::new(
            pin_root.into(),
            pin_path.into(),
            meta.dev(),
            pin_ino,
        )
        .expect("join target");
        let mut tmpfs = TmpfsMountSet::new();
        tmpfs.ensure_default_dev_shm().expect("default dev shm");
        let options = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
            .expect("launch options");
        let options = if deferred {
            options.with_deferred_netns_join()
        } else {
            options.with_netns_join(target.clone())
        };
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .build()
                .expect("build launcher for pinned netns join"),
        );
        let want_net = format!("net:[{pin_ino}]");
        let host_user = ns_link("self", "user");
        let bundle = Bundle::new(if deferred { "pinned-late" } else { "pinned" });
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--net-loopback"], json!([]));
        let id = ContainerId::new(format!("plpin{}{tag}", if deferred { "late" } else { "" }))
            .expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let req = StartRequest::new(id.clone());
        let started = if deferred {
            let mut claimed = claim_start_awaiting_netns(&env.store, launcher.as_ref(), &req)
                .unwrap_or_else(|e| panic!("claim failed: {:?} {}", e.code(), e.message()));
            claimed
                .pin_netns_join(launcher.as_ref(), &target)
                .unwrap_or_else(|e| panic!("pin failed: {:?} {}", e.code(), e.message()));
            claimed
                .launch(&env.store, &env.recorder, &launcher, &timeouts())
                .map_err(|failure| failure.error)
        } else {
            start(&env.store, &env.recorder, &launcher, &req, &timeouts())
        }
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let pid = started.process().pid();
            let output = started.process().take_output().expect("container output");
            reader_slot = Some(spawn_reader(output.stdout.expect("container stdout")));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(value_of(&lines, "NETNS"), want_net, "in-container netns");
            assert_eq!(ns_link(pid, "net"), want_net, "host view of the netns");
            assert_ne!(
                ns_link(pid, "user"),
                host_user,
                "the container must have its own user namespace"
            );
            let uid_map = std::fs::read_to_string(format!("/proc/{pid}/uid_map")).expect("uid_map");
            let fields: Vec<&str> = uid_map.split_whitespace().collect();
            assert_eq!(
                fields,
                ["0".to_string(), euid.to_string(), "1".to_string()],
                "container root must map to the unprivileged host uid"
            );
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
        println!(
            "production_launcher: pinned netns joined before user namespace creation, uid mapped to unprivileged host uid (scenario=pinned-netns{})",
            if deferred { "-deferred" } else { "" }
        );
    }

    /// シナリオ pty-init(CRI-6・SEC-1・CORE-5): 端末対応を opt-in した launcher で `process.terminal: true` を start すると、
    /// PID 1 がコンテナの devpts から pty を割り当て、slave を fd 0〜2 と制御端末にし、master が親へ返ることを照合する。
    ///
    /// 親側: master は pty の master(`take_pty_master`。受信時に種別と master であることを検証済み)で、
    /// `st_dev` がホストの `/dev/pts` と異なる(ホストの devpts の instance ではない)。プローブ側(master から読む): fd
    /// 0〜2 が `136:N` の同じ slave、PID 1 がセッションリーダー、制御端末が fd 0 の slave。
    /// N は master の `fdinfo` の `tty-index` と一致する。あわせて `/dev/console` が同じ slave（`136:N`）
    /// の bind マウントで所有者が 0 であること（OCI-4・CORE-2。割り当てと bind は制限の適用の前〔pre-stage〕）
    /// を照合する。terminal 無効で `/dev/console` を作らないことは単体試験が担う。
    /// `init` が真なら `--init`（SUP-8）: master は PID 1 が送り、workload は PID 1 の子でセッションリーダーになる。
    fn scenario_pty_init(env: &Env, tag: u32, init: bool) {
        let mut tmpfs = TmpfsMountSet::new();
        tmpfs.ensure_default_dev_shm().expect("default dev shm");
        let options = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
            .expect("launch options")
            .with_init(init);
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .with_terminal_support()
                .build()
                .expect("build launcher with terminal support"),
        );
        let bundle = Bundle::new(if init { "tty-init" } else { "tty" });
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--tty-report"], json!([]));
        let path = bundle.dir.join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read config")).expect("json");
        config["process"]["terminal"] = json!(true);
        std::fs::write(&path, serde_json::to_vec(&config).expect("serialize")).expect("write");
        let id =
            ContainerId::new(format!("pltty{}{tag}", if init { "i" } else { "" })).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let master = started
                .process()
                .take_pty_master()
                .expect("pty master handed to the parent");
            assert!(
                started.process().take_pty_master().is_none(),
                "the master is handed out once"
            );
            // ホストの devpts の instance ではない: master の `st_dev` はホストの `/dev/pts` と異なる。
            let master_dev = std::fs::metadata(format!(
                "/proc/self/fd/{}",
                std::os::fd::AsRawFd::as_raw_fd(&master.as_fd())
            ))
            .expect("stat master")
            .dev();
            let host_pts_dev = std::fs::metadata("/dev/pts")
                .expect("stat host /dev/pts")
                .dev();
            assert_ne!(
                master_dev, host_pts_dev,
                "master must not be on the host devpts"
            );
            let index = std::fs::read_to_string(format!(
                "/proc/self/fdinfo/{}",
                std::os::fd::AsRawFd::as_raw_fd(&master.as_fd())
            ))
            .expect("read fdinfo")
            .lines()
            .find_map(|l| l.strip_prefix("tty-index:"))
            .map(|v| v.trim().to_string())
            .expect("fdinfo tty-index of the master");
            let (rx, reader) = spawn_reader(Box::new(std::fs::File::from(master.into_owned_fd())));
            reader_slot = Some((rx, reader));
            let lines = collect_probe(&reader_slot, &started, None);
            let want = format!("136:{index}");
            assert_eq!(
                value_of(&lines, "TTY_FDS"),
                format!("{want},{want},{want}"),
                "fd 0-2 must be the same pty slave of the master"
            );
            // `--init` では workload は PID 1 の子で、自分のセッションのリーダー。
            let session = value_of(&lines, "TTY_SESSION");
            let (sid, pid) = session.split_once(" PID ").expect("TTY_SESSION");
            assert_eq!(sid, pid, "the workload is the session leader: {session}");
            assert_eq!(
                pid == "1",
                !init,
                "PID 1 runs the workload only without --init: {session}"
            );
            assert_eq!(value_of(&lines, "TTY_CTTY_MATCHES_FD0"), "true");
            // terminal 有効では pivot 後の `/dev/console` が同じ slave の bind(OCI-4・CORE-2)。
            assert_eq!(
                value_of(&lines, "TTY_CONSOLE"),
                want,
                "/dev/console must be the init pty slave"
            );
            assert_eq!(value_of(&lines, "TTY_CONSOLE_MOUNT"), "true");
            assert_eq!(value_of(&lines, "TTY_CONSOLE_OWNER"), "0");
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
        if init {
            println!(
                "production_launcher: init pty handed over by the --init PID 1 and the workload leads its session (scenario=pty-init-with-init)"
            );
        } else {
            println!(
                "production_launcher: init pty allocated from the container devpts and master handed over (scenario=pty-init)"
            );
        }
    }

    /// シナリオ pty-init-shared-dev(SEC-1・SEC-4・OCI-4): pivot 前の hook がコンテナの `/dev` を shared にすると、端末つき起動は
    /// `/dev/console` を載せる前に段 `create_devices` で拒否され、理由が監査に 1 件だけ残り、子が残らないことを照合する。
    fn scenario_pty_init_shared_dev(env: &Env, tag: u32) {
        let sink = Arc::new(MemSink(std::sync::Mutex::new(Vec::new())));
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::clone(&sink) as Arc<dyn AuditSink>)
                .pre_pivot_hook(Arc::new(TestHook::ShareDev))
                .with_terminal_support()
                .build()
                .expect("build launcher with terminal support and a hook"),
        );
        let bundle = Bundle::new("ttysh");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--tty-report"], json!([]));
        let path = bundle.dir.join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read config")).expect("json");
        config["process"]["terminal"] = json!(true);
        std::fs::write(&path, serde_json::to_vec(&config).expect("serialize")).expect("write");
        let id = ContainerId::new(format!("plttysh{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let Err(err) = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) else {
            panic!("a shared /dev must refuse the init console")
        };
        assert_eq!(
            err.code(),
            ErrorCode::FailedPrecondition,
            "{}",
            err.message()
        );
        let records = sink
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let refused: Vec<_> = records
            .iter()
            .filter(|r| r.contains("target_on_shared_mount"))
            .collect();
        assert_eq!(refused.len(), 1, "{} / {records:?}", err.message());
        assert!(refused[0].contains("create_devices"), "{records:?}");
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after a refused console"
        );
        println!(
            "production_launcher: init pty refused on a shared /dev and recorded (scenario=pty-init-shared-dev)"
        );
    }

    /// シナリオ N(NET-6・CORE-6・SEC-1): `Loopback` モードの起動で、コンテナがホストと別の netns に入り、
    /// `lo`(とカーネルのフォールバックトンネル)だけを持ち、`lo` が up で 127.0.0.1 の自己宛て UDP が届くことを
    /// 具体値で照合する(`lo` が down だと受信が期限切れになる)。コンテナの終了後に netns の pin
    /// (nsfs のマウント・自 uid で読める他プロセスの `ns/net`)が残らないことも照合する。
    /// `subordinate` が真なら範囲写像(holder の user namespace へ `setns` した後の unshare)の経路で回す。
    fn scenario_n_network_loopback(env: &Env, tag: u32, subordinate: bool) {
        let mut tmpfs = TmpfsMountSet::new();
        tmpfs.ensure_default_dev_shm().expect("default dev shm");
        let options = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
            .expect("launch options")
            .with_network(LaunchNetworkMode::Loopback);
        let mut builder = ProductionLauncher::builder();
        builder = if subordinate {
            builder
                .privilege(IsolationPrivilege::RootlessSubordinateIds)
                .subordinate_ids(
                    SubordinateIdSource::system(std::env::var("USER").ok())
                        .expect("subordinate ids"),
                )
        } else {
            builder.privilege(IsolationPrivilege::RootlessSingleId)
        };
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            builder
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .build()
                .expect("build launcher for loopback network"),
        );
        let host_netns = std::fs::read_link("/proc/self/ns/net")
            .expect("host net ns")
            .display()
            .to_string();

        let bundle = Bundle::new(if subordinate { "ns" } else { "n" });
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--net-loopback"], json!([]));
        // 他シナリオの id(`pl{name}{tag}`。例: working-dir-refused の `pln{tag}`)と衝突しない固有の接頭辞にする。
        let id = ContainerId::new(format!(
            "plnet{}{tag}",
            if subordinate { "sub" } else { "own" }
        ))
        .expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let mut container_netns = String::new();
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let output = started.process().take_output().expect("container output");
            let (rx, reader) = spawn_reader(output.stdout.expect("container stdout"));
            reader_slot = Some((rx, reader));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            container_netns = value_of(&lines, "NETNS").to_string();
            assert!(
                container_netns.starts_with("net:["),
                "container netns: {container_netns}"
            );
            assert_ne!(container_netns, host_netns, "must not share the host netns");
            assert_eq!(value_of(&lines, "NETDEV_LO"), "true");
            assert_eq!(value_of(&lines, "NETDEV_EXTRA"), "none");
            assert_eq!(value_of(&lines, "UDP_SELF"), "ok");
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
        // pin が残らない: nsfs のマウントも、自 uid で読める他プロセスの ns/net も、コンテナの netns を指さない。
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
        assert!(
            !mountinfo
                .lines()
                .any(|l| l.contains("nsfs") && l.contains(&container_netns)),
            "no nsfs mount may pin the container netns"
        );
        let held = std::fs::read_dir("/proc")
            .expect("read /proc")
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .bytes()
                    .all(|b| b.is_ascii_digit())
            })
            .filter(|e| {
                std::fs::read_link(e.path().join("ns/net"))
                    .is_ok_and(|p| p.display().to_string() == container_netns)
            })
            .count();
        assert_eq!(held, 0, "no process may keep the container netns alive");
        // 成功行は固定文言(CI の照合が試験ソースの文字列リテラルから期待行を導出するため、プレースホルダを持たせない)。
        if subordinate {
            println!(
                "production_launcher: network loopback isolated lo up and self delivery ok; no netns pin after terminate (scenario=N-subordinate)"
            );
        } else {
            println!(
                "production_launcher: network loopback isolated lo up and self delivery ok; no netns pin after terminate (scenario=N)"
            );
        }
    }

    /// シナリオ Z(NET-6・SEC-1・SEC-4): `Host` モードの起動が exec 直前の netns 素性の同期点を通る(受理。
    /// コンテナ内の netns の識別子がホストと同じ)ことと、試験用に基準を実在しない (dev, ino)
    /// へ差し替えた起動が `FailedPrecondition` (メッセージは launcher の固定文言
    /// `container launch failed in the netns_verify stage`。違反の理由は監査記録が担う)で拒否され、
    /// 監査 sink に段 `netns_verify`・理由 `netns_identity_mismatch` の記録が 1 件残り、状態が Created のまま子が
    /// 残らないことを具体値で照合する。Loopback の拒否は実機で作れない(子の netns は起動の時点まで
    /// 未知)ため、`judge` と立て替えの PID 1 を使う単体試験が受け持つ。
    fn scenario_z_network_host_netns_sync(env: &Env, tag: u32) {
        let host_netns = std::fs::read_link("/proc/self/ns/net")
            .expect("host net ns")
            .display()
            .to_string();
        let host_ino = std::fs::metadata("/proc/self/ns/net").expect("host ns meta");
        let make_launcher = |sink: Arc<MemSink>, forged: bool| -> Arc<dyn ProcessLauncher> {
            let mut tmpfs = TmpfsMountSet::new();
            tmpfs.ensure_default_dev_shm().expect("default dev shm");
            let options = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
                .expect("launch options")
                .with_network(LaunchNetworkMode::Host);
            let mut builder = ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(sink)
                .launch_options(options);
            if forged {
                use std::os::unix::fs::MetadataExt as _;
                // 実在しない inode（0）。dev は本物のままで、素性が一致しない。
                builder = builder.netns_baseline_override_for_test(host_ino.dev(), 0);
            }
            Arc::new(builder.build().expect("build launcher for host network"))
        };

        // 受理: 基準は supervisor 自身の netns（差し替えなし）。コンテナ内の netns の識別子がホストと同じ。
        let accept_sink = Arc::new(MemSink(std::sync::Mutex::new(Vec::new())));
        let launcher = make_launcher(Arc::clone(&accept_sink), false);
        let bundle = Bundle::new("z");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--net-loopback"], json!([]));
        let id = ContainerId::new(format!("plnethost{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let output = started.process().take_output().expect("container output");
            let (rx, reader) = spawn_reader(output.stdout.expect("container stdout"));
            reader_slot = Some((rx, reader));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(
                value_of(&lines, "NETNS"),
                host_netns,
                "host mode must share the host netns"
            );
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            accept_sink
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty(),
            "an accepted netns sync must record nothing"
        );
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after terminate"
        );

        // 拒否: 基準を差し替えた起動は FailedPrecondition で失敗し、監査に 1 件残り、子が残らない。
        let reject_sink = Arc::new(MemSink(std::sync::Mutex::new(Vec::new())));
        let launcher = make_launcher(Arc::clone(&reject_sink), true);
        let bundle = Bundle::new("zr");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--net-loopback"], json!([]));
        let id = ContainerId::new(format!("plnethostrej{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let err = match start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) {
            Ok(_) => panic!("a forged netns baseline must be rejected"),
            Err(e) => e,
        };
        assert_eq!(
            err.code(),
            ErrorCode::FailedPrecondition,
            "{}",
            err.message()
        );
        // launcher は ExecError を段名だけの固定文言へ写す(`to_trait_error`)。理由は下の監査記録で照合する。
        assert_eq!(
            err.message(),
            "container launch failed in the netns_verify stage"
        );
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        let records = reject_sink
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(records.len(), 1, "{records:?}");
        assert!(
            records
                .iter()
                .all(|r| r.contains("netns_identity_mismatch") && r.contains("netns_verify")),
            "{records:?}"
        );
        assert!(!launcher.last_launch_may_have_left_process());
        assert!(
            eventually(|| children_of_self().is_empty()),
            "a rejected launch must leave no process: {:?}",
            children_of_self()
        );
        println!(
            "production_launcher: network host netns sync accepted; forged baseline rejected with audit and no process (scenario=Z)"
        );
    }

    /// シナリオ A-attach の試験用フック。受け取った fd の素性と、合図の前に exec が起きていないことを記録して、`result` を返す。
    struct AttachProbeHook {
        /// 受け取った (net の ino, user の ino)。
        seen: std::sync::Mutex<Option<(u64, u64)>>,
        /// フックの中で「PID 1 がまだ exec していない」を確かめられたか。
        not_exec_yet: std::sync::atomic::AtomicBool,
        result: Result<(), ErrorCode>,
    }

    impl NetnsAttachHook for AttachProbeHook {
        fn attach(
            &self,
            namespaces: AttachableNamespaces,
            _deadline: Instant,
        ) -> Result<(), TraitError> {
            let ino_of = |fd: std::os::fd::BorrowedFd<'_>| {
                std::fs::File::from(fd.try_clone_to_owned().expect("dup ns fd"))
                    .metadata()
                    .expect("ns fd metadata")
                    .ino()
            };
            let seen = (ino_of(namespaces.net()), ino_of(namespaces.user()));
            *self
                .seen
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(seen);
            // 合図の前に PID 1 は exec していない: 子の `Name:` が exec 後のエントリ名 `probe` になるのは exec の後だけ。
            let exec_started = || {
                children_of_self().iter().any(|pid| {
                    std::fs::read_to_string(format!("/proc/{pid}/status"))
                        .ok()
                        .and_then(|s| s.lines().next().map(str::to_owned))
                        .is_some_and(|l| l.trim_end() == "Name:\tprobe")
                })
            };
            let before = exec_started();
            std::thread::sleep(Duration::from_millis(200));
            let after = exec_started();
            self.not_exec_yet
                .store(!before && !after, std::sync::atomic::Ordering::SeqCst);
            self.result
                .map_err(|code| TraitError::new(code, "attach hook detail"))
        }
    }

    /// シナリオ A-attach(NET-9・CORE-6・SEC-1・REPAIR-5): `Attachable` モード（rootless の pasta 構成向け）の同期点。
    /// `LaunchNetworkMode::Attachable` とフック（`NetnsAttachHook`）の組で起動する。
    /// - 受理: フックは受け取った netns・user namespace の fd
    ///   の素性がホストと異なること（`/proc/self/ns/{net,user}` と比較）と、
    ///   合図の前（フックの中。約 200 ms 待つ）に PID 1 が exec していないこと（子の `/proc/<pid>/status` の `Name:` が
    ///   exec 後のエントリ名 `probe` でない）を確かめ、Ok を返す。
    ///   合図の後はコンテナ内プローブの `NETNS` がフックで受けた
    ///   netns と一致しホストと異なり、`NETDEV_LO=true`・`NETDEV_EXTRA=none`・`UDP_SELF=ok` を照合する
    /// - 拒否: Err を返すフックで起動し、`start` の code が保たれ、メッセージが launcher の固定文言
    ///   `container launch failed in the netns_attach stage` で、状態が Created のまま子が残らない
    ///
    /// `subordinate` が真なら範囲写像の経路で回す。
    fn scenario_attachable_network(env: &Env, tag: u32, subordinate: bool) {
        use std::sync::atomic::Ordering;
        let make_launcher = |hook: Arc<AttachProbeHook>| -> Arc<dyn ProcessLauncher> {
            let mut tmpfs = TmpfsMountSet::new();
            tmpfs.ensure_default_dev_shm().expect("default dev shm");
            let options = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
                .expect("launch options")
                .with_network(LaunchNetworkMode::Attachable);
            let builder = if subordinate {
                ProductionLauncher::builder()
                    .privilege(IsolationPrivilege::RootlessSubordinateIds)
                    .subordinate_ids(
                        SubordinateIdSource::system(std::env::var("USER").ok())
                            .expect("subordinate ids"),
                    )
            } else {
                ProductionLauncher::builder().privilege(IsolationPrivilege::RootlessSingleId)
            };
            Arc::new(
                builder
                    .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                    .launch_options(options)
                    .netns_attach_hook(hook)
                    .build()
                    .expect("build launcher for attachable network"),
            )
        };
        let host_net_ino = std::fs::metadata("/proc/self/ns/net")
            .expect("host net ns")
            .ino();
        let host_user_ino = std::fs::metadata("/proc/self/ns/user")
            .expect("host user ns")
            .ino();
        let suffix = if subordinate { "sub" } else { "own" };

        // 受理。
        let hook = Arc::new(AttachProbeHook {
            seen: std::sync::Mutex::new(None),
            not_exec_yet: std::sync::atomic::AtomicBool::new(false),
            result: Ok(()),
        });
        let launcher = make_launcher(Arc::clone(&hook));
        let bundle = Bundle::new(if subordinate { "nasub" } else { "na" });
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--net-loopback"], json!([]));
        let id = ContainerId::new(format!("plattach{suffix}{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let seen = *hook
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (hook_net, hook_user) = seen.expect("the hook must have been called once before exec");
        assert_ne!(hook_net, host_net_ino, "the handed netns must be new");
        assert_ne!(hook_user, host_user_ino, "the handed userns must be new");
        assert!(
            hook.not_exec_yet.load(Ordering::SeqCst),
            "the container must not exec before the launcher's acknowledgement"
        );
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let output = started.process().take_output().expect("container output");
            let (rx, reader) = spawn_reader(output.stdout.expect("container stdout"));
            reader_slot = Some((rx, reader));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(
                value_of(&lines, "NETNS"),
                format!("net:[{hook_net}]"),
                "the container must run in the netns handed to the hook"
            );
            assert_eq!(value_of(&lines, "NETDEV_LO"), "true");
            assert_eq!(value_of(&lines, "NETDEV_EXTRA"), "none");
            assert_eq!(value_of(&lines, "UDP_SELF"), "ok");
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after terminate"
        );

        // 拒否: フックが Err なら exec させず、code を保ち、固定文言で、状態は Created のまま子が残らない。
        let hook = Arc::new(AttachProbeHook {
            seen: std::sync::Mutex::new(None),
            not_exec_yet: std::sync::atomic::AtomicBool::new(false),
            result: Err(ErrorCode::Unavailable),
        });
        let launcher = make_launcher(Arc::clone(&hook));
        let bundle = Bundle::new(if subordinate { "narsub" } else { "nar" });
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--net-loopback"], json!([]));
        let id = ContainerId::new(format!("plattachrej{suffix}{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let err = match start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) {
            Ok(_) => panic!("a failing attach hook must reject the start"),
            Err(e) => e,
        };
        assert_eq!(err.code(), ErrorCode::Unavailable, "{}", err.message());
        assert_eq!(
            err.message(),
            "container launch failed in the netns_attach stage"
        );
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(hook.not_exec_yet.load(Ordering::SeqCst));
        assert!(!launcher.last_launch_may_have_left_process());
        assert!(
            eventually(|| children_of_self().is_empty()),
            "a rejected launch must leave no process: {:?}",
            children_of_self()
        );
        // 成功行は固定文言(CI の照合が試験ソースの文字列リテラルから期待行を導出するため、プレースホルダを持たせない)。
        if subordinate {
            println!(
                "production_launcher: network attachable netns handed over before exec; hook failure left no process (scenario=attachable-subordinate)"
            );
        } else {
            println!(
                "production_launcher: network attachable netns handed over before exec; hook failure left no process (scenario=attachable)"
            );
        }
    }

    /// シナリオ V: `linux.sysctl` の namespaced キー(IPC 系 `kernel.shmmax`)が実際の IPC namespace と procfs を通って
    /// コンテナ内で指定どおりの値になり、ホスト側の値が変わらないことを照合する(CRI-2・CORE-3・SEC-1・REPAIR-12)。
    fn scenario_v_sysctls(env: &Env, tag: u32) {
        const WANT: &str = "4194304";
        const HOST_FILE: &str = "/proc/sys/kernel/shmmax";
        let host_before = std::fs::read_to_string(HOST_FILE)
            .expect("read host shmmax")
            .trim()
            .to_string();
        assert_ne!(
            host_before, WANT,
            "host shmmax must differ from the value under test"
        );
        let bundle = Bundle::new("sysctl");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--with-sysctl"], json!([]));
        let path = bundle.dir.join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read config")).expect("json");
        config["linux"]["sysctl"] = json!({"kernel.shmmax": WANT});
        std::fs::write(&path, serde_json::to_vec(&config).expect("serialize")).expect("write");
        let id = ContainerId::new(format!("plsy{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let output = started.process().take_output().expect("container output");
            let (rx, reader) = spawn_reader(output.stdout.expect("container stdout"));
            reader_slot = Some((rx, reader));
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(
                value_of(&lines, "SYSCTL_SHMMAX"),
                WANT,
                "in-container shmmax"
            );
            let host_after = std::fs::read_to_string(HOST_FILE)
                .expect("read host shmmax")
                .trim()
                .to_string();
            assert_eq!(host_after, host_before, "host shmmax must be unchanged");
            println!(
                "production_launcher: sysctls applied (scenario=V shmmax={WANT} host_unchanged={host_before})"
            );
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// シナリオ STDIN(SUP-7・CRI-6・SEC-1): `LaunchOptions::with_stdin(Pipe)` の本番 launcher の起動で、
    /// `take_stdin` の書き込み端に書いた具体値が init の fd 0(pipe)に届き、書き込み端を drop すると EOF(0 バイト)に
    /// なること、2 回目の `take_stdin` が `None` であること、書き込み端が close-on-exec かつ fd 3 以上であることを、
    /// 期限つき (`collect_probe` の期限)で照合する。EOF はコンテナ側に書き込み端の複製が無い証拠にもなる。
    fn scenario_stdin_pipe(env: &Env, tag: u32) {
        use std::os::fd::{AsFd as _, AsRawFd as _};
        const SENT: &str = "stdin-4069-payload";
        let options = LaunchOptions::try_default()
            .expect("launch options")
            .with_stdin(LaunchStdinMode::Pipe);
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .build()
                .expect("build launcher for stdin pipe"),
        );
        let bundle = Bundle::new("stdin");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--with-stdin"], json!([]));
        let id = ContainerId::new(format!("plsi{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let output = started.process().take_output().expect("container output");
            reader_slot = Some(spawn_reader(output.stdout.expect("container stdout")));
            let mut stdin = started.process().take_stdin().expect("container stdin");
            assert!(started.process().take_stdin().is_none(), "second take");
            let fd = stdin.as_fd().as_raw_fd();
            assert!(fd >= 3, "stdin writer must not be fd 0..2: {fd}");
            // fdinfo の flags は 8 進。O_CLOEXEC(02000000)が立っていること。
            let flags = status_field(&format!("/proc/self/fdinfo/{fd}"), "flags:")
                .and_then(|v| u64::from_str_radix(v.trim(), 8).ok())
                .expect("fdinfo flags");
            assert_eq!(
                flags & 0o2_000_000,
                0o2_000_000,
                "stdin writer must be close-on-exec: {flags:o}"
            );
            stdin
                .write_all(format!("{SENT}\n").as_bytes())
                .expect("write stdin");
            stdin.flush().expect("flush stdin");
            drop(stdin);
            let lines = collect_probe(&reader_slot, &started, output.stderr);
            assert_eq!(value_of(&lines, "STDIN_KIND"), "pipe:", "{lines:?}");
            assert_eq!(value_of(&lines, "STDIN_LINE"), SENT, "{lines:?}");
            assert_eq!(value_of(&lines, "STDIN_EOF"), "bytes=0", "{lines:?}");
            println!(
                "production_launcher: stdin pipe delivered and closed with EOF (scenario=STDIN line={SENT} eof=bytes=0)"
            );
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// 起動済みコンテナの標準出力を読み、プローブの `READY` までを回収する（exec 後の状態を観測するため）。
    ///
    /// リーダースレッドは `READY` を送った時点で終了し、ここで join する。スレッドを残すと次の launch の前提
    /// （`wait_single_thread` の `Threads: 1`）に戻れないため（REPAIR-12）。`READY` の後のプローブは出力せず待つだけ。
    #[track_caller]
    fn wait_probe_ready(started: &fandhe_container_core::oci_runtime::StartedContainer) {
        let _ = wait_probe_lines(started);
    }

    /// `READY` までのプローブ出力の行を返す版（シナリオ W-shm。`wait_probe_ready` と同じく読み手を READY で畳む）。
    ///
    /// 呼び出し元は bundle を `READY` まで残すこと。先に消すと、子が共有ライブラリを読めずに終わる。
    #[track_caller]
    fn wait_probe_lines(
        started: &fandhe_container_core::oci_runtime::StartedContainer,
    ) -> Vec<String> {
        let output = started.process().take_output().expect("container output");
        let stdout = output.stdout.expect("container stdout");
        let (tx, rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let mut reader = std::io::BufReader::new(stdout);
            for _ in 0..LINES_MAX {
                let mut line = String::new();
                match (&mut reader).take(LINE_MAX).read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {
                        let line = line.trim_end().to_string();
                        let ready = line == PROBE_READY;
                        if tx.send(line).is_err() || ready {
                            return;
                        }
                    }
                }
            }
        });
        let reader = Some((rx, handle));
        let lines = collect_probe(&reader, started, output.stderr);
        if let Some((_, handle)) = reader {
            handle.join().expect("join reader");
        }
        let probe = format!("/proc/{}/root/probe", started.process().pid());
        assert!(
            Path::new(&probe).exists(),
            "the bundle must outlive the probe's READY: {probe} is gone"
        );
        lines
    }

    /// 名前空間の識別子（`/proc/<pid>/ns/<name>` のリンク先。例 `ipc:[4026531839]`）。
    fn ns_link(pid: impl std::fmt::Display, name: &str) -> String {
        std::fs::read_link(format!("/proc/{pid}/ns/{name}"))
            .unwrap_or_else(|e| panic!("read_link /proc/{pid}/ns/{name}: {e}"))
            .display()
            .to_string()
    }

    /// シナリオ W: pod の user・ipc namespace への join（CRI-2・CORE-3・SEC-1・SEC-5）。コンテナ A を start し、
    /// B の `linux.namespaces` の `user`・`ipc` に `/proc/<A の pid>/ns/{user,ipc}` の path を入れて start する。
    /// ホストから読んだ B の `ns/user`・`ns/ipc` が A と同一で、`ns/pid`・`ns/mnt`・`ns/uts` は異なる。否定として、
    /// 試験プロセス自身の namespace を指す path は fork の前に `PermissionDenied` で拒否され、
    /// 状態は Created のまま子が残らない。
    fn scenario_w_pod_ipc_join(env: &Env, tag: u32) {
        // 否定: 試験プロセス自身の namespace を指す path は、fork の前に PermissionDenied で拒否される。
        {
            let bundle = Bundle::new("w-own");
            let ld = make_rootfs(&bundle.rootfs(), true);
            write_config(&bundle, &ld, &[], json!([]));
            patch_namespaces(
                &bundle,
                json!([
                    {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
                    {"type": "ipc", "path": "/proc/self/ns/ipc"},
                    {"type": "user", "path": "/proc/self/ns/user"}
                ]),
            );
            let id = ContainerId::new(format!("plwn{tag}")).expect("id");
            do_create(env, &bundle, &id);
            wait_single_thread();
            let Err(err) = start(
                &env.store,
                &env.recorder,
                &env.launcher,
                &StartRequest::new(id.clone()),
                &timeouts(),
            ) else {
                panic!("joining the caller's own namespaces must be refused");
            };
            assert_eq!(err.code(), ErrorCode::PermissionDenied);
            assert_eq!(state_of(&env.store, &id), ContainerState::Created);
            assert!(children_of_self().is_empty(), "no child may remain");
        }

        // 正常: A の user・ipc namespace に B が join する。
        let a_bundle = Bundle::new("w-a");
        let ld = make_rootfs(&a_bundle.rootfs(), true);
        write_config(&a_bundle, &ld, &[], json!([]));
        let a_id = ContainerId::new(format!("plwa{tag}")).expect("id");
        do_create(env, &a_bundle, &a_id);
        wait_single_thread();
        let a = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(a_id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start A failed: {:?} {}", e.code(), e.message()));
        let a_pid = a.process().pid();
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            wait_probe_ready(&a);
            let b_bundle = Bundle::new("w-b");
            let ld = make_rootfs(&b_bundle.rootfs(), true);
            write_config(&b_bundle, &ld, &[], json!([]));
            patch_namespaces(
                &b_bundle,
                json!([
                    {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
                    {"type": "ipc", "path": format!("/proc/{a_pid}/ns/ipc")},
                    {"type": "user", "path": format!("/proc/{a_pid}/ns/user")}
                ]),
            );
            let b_id = ContainerId::new(format!("plwb{tag}")).expect("id");
            do_create(env, &b_bundle, &b_id);
            wait_single_thread();
            let b = start(
                &env.store,
                &env.recorder,
                &env.launcher,
                &StartRequest::new(b_id.clone()),
                &timeouts(),
            )
            .unwrap_or_else(|e| panic!("start B failed: {:?} {}", e.code(), e.message()));
            let b_pid = b.process().pid();
            let b_verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                wait_probe_ready(&b);
                for shared in ["user", "ipc"] {
                    assert_eq!(
                        ns_link(b_pid, shared),
                        ns_link(a_pid, shared),
                        "B must share A's {shared} namespace"
                    );
                }
                for own in ["pid", "mnt", "uts"] {
                    assert_ne!(
                        ns_link(b_pid, own),
                        ns_link(a_pid, own),
                        "B must have its own {own} namespace"
                    );
                }
                // B の PID 1 は自分の pid namespace の PID 1(共有しない)。
                let nspid =
                    status_field(&format!("/proc/{b_pid}/status"), "NSpid:").expect("host NSpid");
                assert_eq!(nspid.split_whitespace().last(), Some("1"));
                println!(
                    "production_launcher: pod ipc namespace joined (scenario=W user and ipc shared, pid/mnt/uts separate, join of own namespaces refused)"
                );
            }));
            finish_started(b, b_verified);
        }));
        finish_started(a, verified);
        assert!(
            children_of_self().is_empty(),
            "no child may remain after terminate"
        );
    }

    /// W-net: 記録した監査レコードのうち、結果トークンを含むものの件数。
    fn count_records(sink: &MemSink, token: &str) -> usize {
        sink.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .filter(|r| r.contains(token))
            .count()
    }

    /// W-net: pod の保持役の代わりのコンテナを `launcher` で起動する（`FromConfig` ならホストの netns、`Loopback` なら
    /// 自 user namespace 所有の新しい netns を持つ）。
    fn start_net_holder(
        env: &Env,
        launcher: &Arc<dyn ProcessLauncher>,
        label: &str,
        id: &ContainerId,
    ) -> fandhe_container_core::oci_runtime::StartedContainer {
        let bundle = Bundle::new(label);
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        do_create(env, &bundle, id);
        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start {label} failed: {:?} {}", e.code(), e.message()));
        wait_probe_ready(&started);
        started
    }

    /// W-net: B（`FromConfig`）の `linux.namespaces` に user・ipc・net の path を入れて start を試みる。
    fn try_start_pod_member(
        env: &Env,
        launcher: &Arc<dyn ProcessLauncher>,
        label: &str,
        id: &ContainerId,
        user_ipc_pid: impl std::fmt::Display,
        net_pid: impl std::fmt::Display,
    ) -> (
        Bundle,
        Result<
            fandhe_container_core::oci_runtime::StartedContainer,
            fandhe_container_core::oci_runtime::OciRuntimeError,
        >,
    ) {
        let bundle = Bundle::new(label);
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        patch_namespaces(
            &bundle,
            json!([
                {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
                {"type": "ipc", "path": format!("/proc/{user_ipc_pid}/ns/ipc")},
                {"type": "user", "path": format!("/proc/{user_ipc_pid}/ns/user")},
                {"type": "network", "path": format!("/proc/{net_pid}/ns/net")}
            ]),
        );
        do_create(env, &bundle, id);
        wait_single_thread();
        let result = start(
            &env.store,
            &env.recorder,
            launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        );
        (bundle, result)
    }

    /// シナリオ W-net: pod の user・ipc・network namespace への join（CORE-3・SEC-5・NET-3・SEC-4）。
    /// `Loopback` の launcher で起動したコンテナ A（netns は A の user namespace の所有）に対し、`FromConfig` の launcher で B の
    /// `linux.namespaces` の `user`・`ipc`・`network` に `/proc/<A の pid>/ns/{user,ipc,net}` を入れて start する。B の
    /// `ns/user`・`ns/ipc`・`ns/net` が A と同一で、`ns/pid`・`ns/mnt`・`ns/uts` は異なり、監査に `pod_join_accepted_user_ipc_net` が
    /// 1 件残る。否定: ホストの netns（HostShared のコンテナの `ns/net`）を組にした B は fork の前に `Unimplemented`
    /// （`pod_join_net_not_pod_owned`）、別の `Loopback` コンテナの netns を組にした B は `PermissionDenied`
    /// （`pod_join_net_owner_mismatch`）で拒否され、状態は Created のまま子が残らない。
    fn scenario_w_net_pod_network_join(env: &Env, tag: u32) {
        let mut tmpfs = TmpfsMountSet::new();
        tmpfs.ensure_default_dev_shm().expect("default dev shm");
        let options = LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private)
            .expect("launch options")
            .with_network(LaunchNetworkMode::Loopback);
        let loopback: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
                .launch_options(options)
                .build()
                .expect("build launcher for the pod holder"),
        );
        let sink = Arc::new(MemSink(std::sync::Mutex::new(Vec::new())));
        let sink_dyn: Arc<dyn AuditSink> = sink.clone();
        let member: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(sink_dyn)
                .build()
                .expect("build launcher for the pod member"),
        );

        let a_id = ContainerId::new(format!("plwna{tag}")).expect("id");
        let a = start_net_holder(env, &loopback, "wn-a", &a_id);
        let a_pid = a.process().pid();
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            // 正常: A の user・ipc・net に B が join する。
            let b_id = ContainerId::new(format!("plwnb{tag}")).expect("id");
            let (_b_bundle, b) = try_start_pod_member(env, &member, "wn-b", &b_id, a_pid, a_pid);
            let b = b.unwrap_or_else(|e| panic!("start B failed: {:?} {}", e.code(), e.message()));
            let b_pid = b.process().pid();
            let b_verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                wait_probe_ready(&b);
                for shared in ["user", "ipc", "net"] {
                    assert_eq!(
                        ns_link(b_pid, shared),
                        ns_link(a_pid, shared),
                        "B must share A's {shared} namespace"
                    );
                }
                for own in ["pid", "mnt", "uts"] {
                    assert_ne!(
                        ns_link(b_pid, own),
                        ns_link(a_pid, own),
                        "B must have its own {own} namespace"
                    );
                }
                assert_ne!(
                    ns_link(b_pid, "net"),
                    std::fs::read_link("/proc/self/ns/net")
                        .expect("host netns")
                        .display()
                        .to_string(),
                    "the pod netns must not be the host's"
                );
                let nspid =
                    status_field(&format!("/proc/{b_pid}/status"), "NSpid:").expect("host NSpid");
                assert_eq!(nspid.split_whitespace().last(), Some("1"));
                assert_eq!(count_records(&sink, "pod_join_accepted_user_ipc_net"), 1);
            }));
            finish_started(b, b_verified);

            // 否定 1: ホスト側の netns(HostShared のコンテナの ns/net)を組にすると fork の前に Unimplemented。
            let h_id = ContainerId::new(format!("plwnh{tag}")).expect("id");
            let h = start_net_holder(env, &env.launcher, "wn-h", &h_id);
            let h_pid = h.process().pid();
            let h_verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let id = ContainerId::new(format!("plwnr1{tag}")).expect("id");
                let (_, Err(err)) = try_start_pod_member(env, &member, "wn-r1", &id, a_pid, h_pid)
                else {
                    panic!("a host-owned netns must be refused");
                };
                assert_eq!(err.code(), ErrorCode::Unimplemented);
                assert_eq!(state_of(&env.store, &id), ContainerState::Created);
                assert_eq!(count_records(&sink, "pod_join_net_not_pod_owned"), 1);
            }));
            finish_started(h, h_verified);

            // 否定 2: 別の Loopback コンテナ(別 user namespace)の netns を組にすると PermissionDenied(取り違え)。
            let c_id = ContainerId::new(format!("plwnc{tag}")).expect("id");
            let c = start_net_holder(env, &loopback, "wn-c", &c_id);
            let c_pid = c.process().pid();
            let c_verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let id = ContainerId::new(format!("plwnr2{tag}")).expect("id");
                let (_, Err(err)) = try_start_pod_member(env, &member, "wn-r2", &id, a_pid, c_pid)
                else {
                    panic!("another pod's netns must be refused");
                };
                assert_eq!(err.code(), ErrorCode::PermissionDenied);
                assert_eq!(state_of(&env.store, &id), ContainerState::Created);
                assert_eq!(count_records(&sink, "pod_join_net_owner_mismatch"), 1);
            }));
            finish_started(c, c_verified);
            println!(
                "production_launcher: pod network namespace joined (scenario=W-net user, ipc and net shared, pid/mnt/uts separate, host and foreign netns refused)"
            );
        }));
        finish_started(a, verified);
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after terminate"
        );
    }

    /// シナリオ W-shm: pod で共有する `/dev/shm`（CRI-2・CORE-3・SEC-1・SEC-5・CORE-5）。
    ///
    /// 保持役の代わりのコンテナ A（既定の `/dev/shm`〔64 MiB の tmpfs〕を持つ）の mnt ns を元に、
    /// B の launcher へ `LaunchOptions::with_pod_shm`（A の `/dev/shm` の素性を期待値）を渡して B を start する。
    /// B の init が pivot 前に A の mnt ns へ `setns` して A の `/dev/shm` を複製し、B の rootfs へ載せる（Landlock の
    /// 暗黙規則と同じ識別子で記録される）。B のプローブが A の書いたファイルを
    /// 読め（`PODSHM_READ from-a`）・自分の書き込みが通り（`PODSHM_WRITE ok`。Landlock の暗黙規則との整合）、
    /// マウントが tmpfs の `nosuid,nodev,noexec`・`size=65536k` で、B から見た `/dev/shm` の素性が A と同じで B の
    /// 書き込みが A に見える。否定: 素性が違う期待値は init が `PermissionDenied` で拒否して起動せず、
    /// user の join と pid が違う pod shm は start が `InvalidArgument`（`pod_join_path_malformed` 1 件）で拒否し、
    /// 状態は Created のまま子が残らない。
    fn scenario_w_shm_pod_dev_shm(env: &Env, tag: u32) {
        use std::os::unix::fs::MetadataExt as _;
        // A・B の bundle は、プロセスの終了まで残す（drop すると rootfs が消え、他の mount ns から見える `/dev` などの
        // マウントが外れて、`/proc/<pid>/root` 越しの観測ができなくなる）。
        let a_bundle = Bundle::new("ws-a");
        let ld = make_rootfs(&a_bundle.rootfs(), true);
        write_config(&a_bundle, &ld, &[], json!([]));
        let a_id = ContainerId::new(format!("plwsa{tag}")).expect("id");
        do_create(env, &a_bundle, &a_id);
        wait_single_thread();
        let a = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(a_id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start A failed: {:?} {}", e.code(), e.message()));
        wait_probe_ready(&a);
        let a_pid = a.process().pid();
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let a_shm = format!("/proc/{a_pid}/root/dev/shm");
            let meta = std::fs::metadata(&a_shm).expect("A's /dev/shm");
            let (dev, ino) = (meta.dev(), meta.ino());
            std::fs::write(format!("{a_shm}/from-a"), "from-a").expect("write on A's side");
            let member = |source: PodShmSource| -> (Arc<dyn ProcessLauncher>, Arc<MemSink>) {
                let sink = Arc::new(MemSink(std::sync::Mutex::new(Vec::new())));
                let sink_dyn: Arc<dyn AuditSink> = sink.clone();
                let options = LaunchOptions::try_default()
                    .expect("default options")
                    .with_pod_shm(source)
                    .expect("pod shm options");
                let launcher: Arc<dyn ProcessLauncher> = Arc::new(
                    ProductionLauncher::builder()
                        .privilege(IsolationPrivilege::RootlessSingleId)
                        .audit_sink(sink_dyn)
                        .launch_options(options)
                        .build()
                        .expect("build launcher for the pod member"),
                );
                (launcher, sink)
            };
            let source = |pid: u32, dev: u64, ino: u64| {
                PodShmSource::new(PathBuf::from(format!("/proc/{pid}/ns/mnt")), dev, ino)
                    .expect("pod shm source")
            };
            let try_start_b =
                |launcher: &Arc<dyn ProcessLauncher>, label: &str, id: &ContainerId| {
                    let bundle = Bundle::new(label);
                    let ld = make_rootfs(&bundle.rootfs(), true);
                    write_config(&bundle, &ld, &["--with-pod-shm"], json!([]));
                    patch_namespaces(
                        &bundle,
                        json!([
                            {"type": "pid"}, {"type": "mount"}, {"type": "uts"},
                            {"type": "ipc", "path": format!("/proc/{a_pid}/ns/ipc")},
                            {"type": "user", "path": format!("/proc/{a_pid}/ns/user")}
                        ]),
                    );
                    do_create(env, &bundle, id);
                    wait_single_thread();
                    let result = start(
                        &env.store,
                        &env.recorder,
                        launcher,
                        &StartRequest::new(id.clone()),
                        &timeouts(),
                    );
                    (bundle, result)
                };

            // 正常: B は A の user・ipc に join し、A の `/dev/shm` を複製して載せる。
            let (launcher, sink) = member(source(a_pid.get(), dev, ino));
            let b_id = ContainerId::new(format!("plwsb{tag}")).expect("id");
            let (_b_bundle, b) = try_start_b(&launcher, "ws-b", &b_id);
            let b = b.unwrap_or_else(|e| panic!("start B failed: {:?} {}", e.code(), e.message()));
            let b_pid = b.process().pid();
            let b_verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let lines = wait_probe_lines(&b);
                // B の中から A の内容が見え、B の書き込みが通る。
                assert_eq!(value_of(&lines, "PODSHM_READ"), "from-a");
                assert_eq!(value_of(&lines, "PODSHM_WRITE"), "ok");
                // 載ったのは A の tmpfs の複製（nosuid,nodev,noexec・size=65536k）で、`/dev/shm` の素性は A と同じ。
                let mount = value_of(&lines, "PODSHM_MOUNT");
                let f: Vec<&str> = mount.split_whitespace().collect();
                assert_eq!(f.get(1).copied(), Some("tmpfs"), "{mount}");
                for opt in ["nosuid", "nodev", "noexec"] {
                    assert!(
                        f.first().is_some_and(|o| o.split(',').any(|x| x == opt)),
                        "{opt} missing in {mount}"
                    );
                }
                assert!(
                    f.get(2)
                        .is_some_and(|o| o.split(',').any(|x| x == "size=65536k")),
                    "size=65536k missing in {mount}"
                );
                let b_meta =
                    std::fs::metadata(format!("/proc/{b_pid}/root/dev/shm")).expect("B's /dev/shm");
                assert_eq!((b_meta.dev(), b_meta.ino()), (dev, ino));
                // B の書き込みは A にも見える（同じ tmpfs）。
                assert_eq!(
                    std::fs::read_to_string(format!("{a_shm}/from-b")).expect("A sees B's write"),
                    "from-b"
                );
                // join は user・ipc を共有し、pid・mnt は別（共有したのは `/dev/shm` だけ）。
                for shared in ["user", "ipc"] {
                    assert_eq!(ns_link(b_pid, shared), ns_link(a_pid, shared));
                }
                for own in ["pid", "mnt"] {
                    assert_ne!(ns_link(b_pid, own), ns_link(a_pid, own));
                }
                assert_eq!(count_records(&sink, "pod_join_accepted_user_ipc"), 1);
                assert_eq!(count_records(&sink, "pod_join_shm_owner_mismatch"), 0);
            }));
            finish_started(b, b_verified);

            // 否定 1: 素性が違う期待値（保持役の tmpfs ではない）は init が固定文言で拒否し、起動しない。
            let (launcher, sink) = member(source(a_pid.get(), dev, ino + 1));
            let id = ContainerId::new(format!("plwsr1{tag}")).expect("id");
            let (_r1_bundle, r1) = try_start_b(&launcher, "ws-r1", &id);
            let Err(err) = r1 else {
                panic!("a mismatched pod shm identity must be refused");
            };
            assert_eq!(err.code(), ErrorCode::PermissionDenied, "{}", err.message());
            // 拒否は監査に理由語つきで 1 件残る（SEC-4）。
            assert_eq!(count_records(&sink, "pod_shm_identity_mismatch"), 1);
            assert_eq!(state_of(&env.store, &id), ContainerState::Created);
            assert!(
                eventually(|| children_of_self().len() == 1),
                "only A may remain: {:?}",
                children_of_self()
            );

            // 否定 2: user の join の path と pid が違う pod shm（試験プロセス自身の mnt ns）は start が fork の前に拒否する。
            let (launcher, sink) = member(source(std::process::id(), dev, ino));
            let id = ContainerId::new(format!("plwsr2{tag}")).expect("id");
            let (_r2_bundle, r2) = try_start_b(&launcher, "ws-r2", &id);
            let Err(err) = r2 else {
                panic!("a pod shm of another holder must be refused");
            };
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{}", err.message());
            assert_eq!(state_of(&env.store, &id), ContainerState::Created);
            assert_eq!(count_records(&sink, "pod_join_path_malformed"), 1);
            println!(
                "production_launcher: pod shared /dev/shm mounted (scenario=W-shm content shared both ways, nosuid nodev noexec size=65536k, foreign identity and holder refused)"
            );
        }));
        finish_started(a, verified);
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after terminate"
        );
    }

    /// 書き出した `config.json` の `hostname` を差し替える（`None` は欄ごと消す。シナリオ W-uts）。
    fn patch_hostname(bundle: &Bundle, hostname: Option<&str>) {
        let path = bundle.dir.join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read config")).expect("json");
        let object = config.as_object_mut().expect("config object");
        match hostname {
            Some(h) => object.insert("hostname".to_owned(), json!(h)),
            None => object.remove("hostname"),
        };
        std::fs::write(&path, serde_json::to_vec(&config).expect("serialize")).expect("write");
    }

    /// W-uts: B の `linux.namespaces` に A の user・ipc と `uts_path` の uts を入れて start を試みる。`hostname` が偽なら
    /// config の `hostname` を消す（uts の path と併用できないため）。
    fn try_start_uts_member(
        env: &Env,
        launcher: &Arc<dyn ProcessLauncher>,
        label: &str,
        id: &ContainerId,
        user_ipc_pid: impl std::fmt::Display,
        uts_path: &str,
        hostname: bool,
    ) -> (
        Bundle,
        Result<
            fandhe_container_core::oci_runtime::StartedContainer,
            fandhe_container_core::oci_runtime::OciRuntimeError,
        >,
    ) {
        let bundle = Bundle::new(label);
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        if !hostname {
            patch_hostname(&bundle, None);
        }
        patch_namespaces(
            &bundle,
            json!([
                {"type": "pid"}, {"type": "mount"},
                {"type": "ipc", "path": format!("/proc/{user_ipc_pid}/ns/ipc")},
                {"type": "user", "path": format!("/proc/{user_ipc_pid}/ns/user")},
                {"type": "uts", "path": uts_path}
            ]),
        );
        do_create(env, &bundle, id);
        wait_single_thread();
        let result = start(
            &env.store,
            &env.recorder,
            launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        );
        (bundle, result)
    }

    /// シナリオ W-uts: pod の user・ipc・uts namespace への join（CRI-2・CORE-3・SEC-5・SEC-4）。
    ///
    /// 保持役の代わりの A は固有の hostname を持つ。B は config の `hostname` を持たないため、join しなければ自分の uts は
    /// ホストの複製で hostname はホストのものになる。B の hostname が A のものに一致することで join を判別する。
    /// B の `ns/uts` が A と同一で、監査に `pod_join_accepted_user_ipc_uts` が 1 件残る。否定: `hostname` との併用は
    /// `InvalidArgument`、uts に A の ipc を指すと `InvalidArgument`（`pod_join_not_namespace_file`）、別コンテナ（別 user
    /// namespace）の uts は `PermissionDenied`（`pod_join_uts_owner_mismatch`）で、状態は Created のまま。
    fn scenario_w_uts_pod_hostname(env: &Env, tag: u32) {
        const POD_HOSTNAME: &str = "fandhe-pod-uts";
        let sink = Arc::new(MemSink(std::sync::Mutex::new(Vec::new())));
        let sink_dyn: Arc<dyn AuditSink> = sink.clone();
        let member: Arc<dyn ProcessLauncher> = Arc::new(
            ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(sink_dyn)
                .build()
                .expect("build launcher for the pod member"),
        );
        let a_bundle = Bundle::new("wu-a");
        let ld = make_rootfs(&a_bundle.rootfs(), true);
        write_config(&a_bundle, &ld, &[], json!([]));
        patch_hostname(&a_bundle, Some(POD_HOSTNAME));
        let a_id = ContainerId::new(format!("plwua{tag}")).expect("id");
        do_create(env, &a_bundle, &a_id);
        wait_single_thread();
        let a = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(a_id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start A failed: {:?} {}", e.code(), e.message()));
        let a_pid = a.process().pid();
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let a_lines = wait_probe_lines(&a);
            assert_eq!(value_of(&a_lines, "HOSTNAME"), POD_HOSTNAME);
            let a_uts = format!("/proc/{a_pid}/ns/uts");

            // 正常: A の user・ipc・uts に B が join し、B の hostname は A のもの。
            let b_id = ContainerId::new(format!("plwub{tag}")).expect("id");
            let (_b_bundle, b) =
                try_start_uts_member(env, &member, "wu-b", &b_id, a_pid, &a_uts, false);
            let b = b.unwrap_or_else(|e| panic!("start B failed: {:?} {}", e.code(), e.message()));
            let b_pid = b.process().pid();
            let b_verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let b_lines = wait_probe_lines(&b);
                assert_eq!(value_of(&b_lines, "HOSTNAME"), POD_HOSTNAME);
                for shared in ["user", "ipc", "uts"] {
                    assert_eq!(
                        ns_link(b_pid, shared),
                        ns_link(a_pid, shared),
                        "B must share A's {shared} namespace"
                    );
                }
                for own in ["pid", "mnt"] {
                    assert_ne!(
                        ns_link(b_pid, own),
                        ns_link(a_pid, own),
                        "B must have its own {own} namespace"
                    );
                }
                assert_eq!(count_records(&sink, "pod_join_accepted_user_ipc_uts"), 1);
            }));
            finish_started(b, b_verified);

            // 否定: いずれも fork の前に拒否され、状態は Created のまま子が残らない。
            let refuse = |label: &str, uts: &str, hostname: bool, want: ErrorCode| -> String {
                let id = ContainerId::new(format!("pl{label}{tag}")).expect("id");
                let (_, Err(err)) =
                    try_start_uts_member(env, &member, label, &id, a_pid, uts, hostname)
                else {
                    panic!("{label}: the uts join must be refused");
                };
                assert_eq!(err.code(), want, "{label}: {}", err.message());
                assert_eq!(state_of(&env.store, &id), ContainerState::Created);
                err.message().to_owned()
            };
            // hostname との併用は InvalidArgument（監査なし。他の InvalidArgument と文言で区別する）。
            assert_eq!(
                refuse("wur1", &a_uts, true, ErrorCode::InvalidArgument),
                "hostname cannot be combined with a uts namespace path"
            );
            // 種別違い（uts に A の ipc）は InvalidArgument。
            refuse(
                "wur2",
                &format!("/proc/{a_pid}/ns/ipc"),
                false,
                ErrorCode::InvalidArgument,
            );
            assert_eq!(count_records(&sink, "pod_join_not_namespace_file"), 1);
            // 別のコンテナ（別 user namespace）の uts は PermissionDenied（取り違え）。
            let c_id = ContainerId::new(format!("plwuc{tag}")).expect("id");
            let c = start_net_holder(env, &env.launcher, "wu-c", &c_id);
            let c_pid = c.process().pid();
            let c_verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                refuse(
                    "wur3",
                    &format!("/proc/{c_pid}/ns/uts"),
                    false,
                    ErrorCode::PermissionDenied,
                );
                assert_eq!(count_records(&sink, "pod_join_uts_owner_mismatch"), 1);
            }));
            finish_started(c, c_verified);
            println!(
                "production_launcher: pod shared uts namespace joined (scenario=W-uts user, ipc and uts shared with the holder hostname, hostname with uts, wrong type and foreign uts refused)"
            );
        }));
        finish_started(a, verified);
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after terminate"
        );
    }

    /// 書き出した `config.json` の `linux.namespaces` を差し替える（シナリオ W）。
    fn patch_namespaces(bundle: &Bundle, namespaces: serde_json::Value) {
        let path = bundle.dir.join("config.json");
        let mut config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read config")).expect("json");
        config["linux"]["namespaces"] = namespaces;
        std::fs::write(&path, serde_json::to_vec(&config).expect("serialize")).expect("write");
    }

    /// シナリオ K: exec 後の seccomp が禁止 syscall を SIGSYS で拒否する（SEC-2・CORE-5）。
    /// コンテナ内プローブ（`--seccomp-kill <name>`）が `unshare` / `ptrace` / `kexec_load` を 1 件ずつ別の start で発行し、
    /// `ProcessExit::Signaled(31)`（SIGSYS。`SECCOMP_RET_KILL_PROCESS`）で終了する。フィルタが無ければ `unshare(0)` は成功して
    /// 戻るため識別的になる。
    fn scenario_k_seccomp_kill_after_exec(env: &Env, tag: u32) {
        // SIGSYS（x86_64・aarch64 とも 31）。`SECCOMP_RET_KILL_PROCESS` は seccomp 以外では生じない。
        const SIGSYS: i32 = 31;
        for (n, name) in ["unshare", "ptrace", "kexec_load"].into_iter().enumerate() {
            let bundle = Bundle::new(&format!("k{n}"));
            let ld = make_rootfs(&bundle.rootfs(), true);
            write_config(&bundle, &ld, &["--seccomp-kill", name], json!([]));
            let id = ContainerId::new(format!("plk{n}{tag}")).expect("id");
            do_create(env, &bundle, &id);

            wait_single_thread();
            let started = start(
                &env.store,
                &env.recorder,
                &env.launcher,
                &StartRequest::new(id.clone()),
                &timeouts(),
            )
            .unwrap_or_else(|e| panic!("start failed ({name}): {:?} {}", e.code(), e.message()));
            let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> =
                None;
            let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let probe_pid = started.process().pid();
                let output = started.process().take_output().expect("container output");
                let (rx, reader) = spawn_reader(output.stdout.expect("container stdout"));
                reader_slot = Some((rx, reader));
                let exit = started
                    .process()
                    .wait(timeout())
                    .expect("wait for the probe")
                    .unwrap_or_else(|| {
                        panic!(
                            "{name}: the probe did not exit within the timeout; {}",
                            crate::proc_status::excerpt(probe_pid.get())
                        )
                    });
                assert_eq!(
                    exit,
                    ProcessExit::Signaled(SIGSYS),
                    "{name}: a forbidden syscall must kill the process with SIGSYS"
                );
                // 出力は EOF まで読み、発行の直前の行があり、戻りの行が無いことを照合する。
                let rx = &reader_slot.as_ref().expect("reader slot").0;
                let mut lines = Vec::new();
                let deadline = Instant::now() + timeout();
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    match rx.recv_timeout(left) {
                        Ok(line) => lines.push(line),
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            panic!("{name}: the probe output did not reach EOF; got {lines:?}")
                        }
                    }
                }
                assert!(
                    lines.contains(&format!("SECCOMP_KILL_ATTEMPT {name}")),
                    "{name}: attempt line missing in {lines:?}"
                );
                assert!(
                    !lines.iter().any(|l| l.starts_with("SECCOMP_KILL_RETURNED")),
                    "{name}: the syscall returned instead of being killed: {lines:?}"
                );
                println!("production_launcher: scenario=k {name} killed with SIGSYS");
            }));
            finish_started(started, verified);
            let (rx, reader) = reader_slot.take().expect("reader slot");
            reader.join().expect("join reader");
            drop(rx);
            assert!(
                children_of_self().is_empty(),
                "no child may remain after terminate"
            );
        }
    }

    /// シナリオ Q（SEC-4・ESC-06・REPAIR-5）: SIGSYS で終了したコンテナの `exit_signal` 補助記録が、
    /// 複数スレッドのプロセスから回収しても落ちず、本番と同じ配送経路（`ControlAuditRelay` → `FileAuditSink` →
    /// `<状態ルート>/@audit.log`）にちょうど 1 件残ることを照合する。
    ///
    /// 構成: 単一スレッドの間に relay を spawn し、launcher の回収点の記録先（`exit_audit_sink`）にだけ渡す（launch の時点の
    /// 記録先は `MemSink` のまま）。start の後に補助スレッドを立てて複数スレッドにしてから `wait` する（supervisor の監視スレッドが
    /// 回収する状況の再現）。relay の helper は test プロセスと同じ cgroup に残るが、cgroup の準備（`prepare`）は済んでいる。
    /// 照合: `@audit.log` の `layer=exit_signal` かつ当コンテナの行がちょうど 1 行で、`signal` 31・`target_pid` = コンテナの
    /// 回収した PID・`syscall`/`arch` は null。再度の `wait` / `terminate` の後も 1 行のまま（二重記録なし）。
    /// 複数スレッドの直接 `FileAuditSink` との対照（主経路は `isolation_unavailable`、代替経路はホスト依存）は、結果が
    /// ホストの権限で変わるため照合しない。
    fn scenario_q_exit_signal_via_relay(env: &Env, container: &Arc<ContainerCgroup>, tag: u32) {
        const SIGSYS: i32 = 31;
        let log = env.state_dir.dir.join("state").join(AUDIT_LOG_FILE_NAME);
        wait_single_thread();
        let relay = Arc::new(
            ControlAuditRelay::spawn(FileAuditSink::in_state_store(&env.store))
                .expect("spawn the audit relay while single-threaded"),
        );
        let join_container = Arc::clone(container);
        let launcher = ProductionLauncher::builder()
            .privilege(IsolationPrivilege::RootlessSingleId)
            .audit_sink(Arc::new(MemSink(std::sync::Mutex::new(Vec::new()))))
            .exit_audit_sink(Arc::clone(&relay) as Arc<dyn AuditSink>)
            .cgroup_join_source(move || join_container.join_hook())
            .build()
            .expect("build the launcher with a relay for exit audit");
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(launcher);

        let bundle = Bundle::new("q");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &["--seccomp-kill", "unshare"], json!([]));
        let id = ContainerId::new(format!("plq{tag}")).expect("id");
        do_create(env, &bundle, &id);
        let started = start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed (q): {:?} {}", e.code(), e.message()));
        let pid = started.process().pid();
        // 以後は複数スレッド（補助スレッドは検証の終わりまで生かす）。
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let helper = std::thread::spawn(move || {
            let _ = stop_rx.recv();
        });
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let threads: u32 = status_field("/proc/self/status", "Threads:")
                .and_then(|v| v.trim().parse().ok())
                .expect("Threads");
            assert!(
                threads >= 2,
                "the reap must run in a multi-threaded process"
            );
            let output = started.process().take_output().expect("container output");
            reader_slot = Some(spawn_reader(output.stdout.expect("container stdout")));
            let exit = started
                .process()
                .wait(timeout())
                .expect("wait for the probe")
                .unwrap_or_else(|| {
                    panic!(
                        "the probe must exit within the timeout; {}",
                        crate::proc_status::excerpt(pid.get())
                    )
                });
            assert_eq!(exit, ProcessExit::Signaled(SIGSYS));
            assert_eq!(
                started.process().wait(Duration::ZERO).expect("wait again"),
                Some(ProcessExit::Signaled(SIGSYS))
            );
            // 回収済みの後の terminate でも件数は増えない（この後 `finish_started` がもう 1 回呼ぶ）。
            started
                .process()
                .terminate(timeout())
                .expect("terminate after reap");
            let text = std::fs::read_to_string(&log).expect("the audit log must exist");
            let mine: Vec<&str> = text
                .lines()
                .filter(|l| {
                    l.contains("\"layer\":\"exit_signal\"")
                        && l.contains(&format!("\"container_id\":\"{}\"", id.as_str()))
                })
                .collect();
            assert_eq!(mine.len(), 1, "exactly one exit_signal line: {text:?}");
            let line = mine[0];
            assert!(
                line.contains(&format!("\"signal\":{SIGSYS},\"target_pid\":{pid},")),
                "signal/target_pid mismatch: {line}"
            );
            assert!(
                line.contains("\"syscall\":null,\"arch\":null"),
                "no syscall may be inferred: {line}"
            );
            println!("production_launcher: exit_signal recorded once via audit relay (scenario=Q)");
        }));
        finish_started(started, verified);
        drop(stop_tx);
        helper.join().expect("join helper thread");
        if let Some((rx, reader)) = reader_slot.take() {
            reader.join().expect("join reader");
            drop(rx);
        }
        drop(launcher);
        drop(relay);
        wait_single_thread();
        assert!(eventually(|| children_of_self().is_empty()));
    }

    /// シナリオ S（SEC-4・SUP-6・SEC-1・REPAIR-3）: エントリポイントがランタイム自身のバイナリ（PID 1 の
    /// `/proc/self/exe` と同じ `(st_dev, st_ino)`）の launch は、PID 1 が exec 前に状態 pipe へ返す違反が親（この
    /// テストプロセス = C）で層 `entrypoint` に記録され、起動失敗になる。
    ///
    /// 構成: 試験バイナリ自身のディレクトリを `/host-bin` へ bind し、`args[0]` をその中の試験バイナリの絶対パスにする
    /// （bind は inode と `st_dev` を保つため、PID 1 の `/proc/self/exe` と同一になる。PID 1 は fork 子で、exec していない）。
    /// 照合: `start` が `Err`（`PermissionDenied`）、状態は Created のまま、子が残らない。launcher の記録先に層
    /// `entrypoint`・`reason=entrypoint_is_runtime_binary`・当コンテナの ID・パスなしのレコードがちょうど 1 件。
    /// 成功行は変えず、固有の行を前に出す（`ci.yml` の grep は最終行だけを見る）。
    fn scenario_s_entrypoint_violation_recorded(
        env: &Env,
        container: &Arc<ContainerCgroup>,
        tag: u32,
    ) {
        struct RecSink(std::sync::Mutex<Vec<AuditRecord>>);
        impl AuditSink for RecSink {
            fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(record.clone());
                Ok(())
            }
        }
        const HOST_BIN: &str = "/host-bin";
        let exe = std::env::current_exe().expect("current_exe");
        let exe_dir = exe.parent().expect("exe dir").to_path_buf();
        let exe_name = exe.file_name().and_then(|n| n.to_str()).expect("exe name");

        let sink = Arc::new(RecSink(std::sync::Mutex::new(Vec::new())));
        let join_container = Arc::clone(container);
        let launcher = ProductionLauncher::builder()
            .privilege(IsolationPrivilege::RootlessSingleId)
            .audit_sink(Arc::clone(&sink) as Arc<dyn AuditSink>)
            .cgroup_join_source(move || join_container.join_hook())
            .build()
            .expect("build the launcher with a recording sink");
        let launcher: Arc<dyn ProcessLauncher> = Arc::new(launcher);

        let bundle = Bundle::new("s");
        let ld = make_rootfs(&bundle.rootfs(), true);
        mkdir(&bundle.rootfs().join(HOST_BIN.trim_start_matches('/')));
        let config = json!({
            "ociVersion": "1.2.0",
            "root": {"path": "rootfs", "readonly": false},
            "hostname": HOSTNAME,
            "process": {
                "user": {"uid": 0, "gid": 0},
                "args": [format!("{HOST_BIN}/{exe_name}")],
                "env": ["PATH=/", "TERM=dumb", format!("LD_LIBRARY_PATH={ld}")],
                "cwd": "/"
            },
            "mounts": [{
                "destination": HOST_BIN,
                "type": "bind",
                "source": exe_dir.to_str().expect("utf8 exe dir"),
                "options": ["bind", "rw"]
            }],
            "linux": {"namespaces": [
                {"type": "pid"}, {"type": "mount"}, {"type": "uts"}, {"type": "ipc"}, {"type": "user"}
            ]}
        });
        std::fs::write(
            bundle.dir.join("config.json"),
            serde_json::to_vec(&config).expect("serialize config"),
        )
        .expect("write config.json");
        let id = ContainerId::new(format!("pls{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        match start(
            &env.store,
            &env.recorder,
            &launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) {
            Ok(started) => {
                let _ = started.into_parts().1.terminate(timeout());
                panic!("a launch of the runtime binary itself must be refused");
            }
            Err(e) => assert_eq!(e.code(), ErrorCode::PermissionDenied, "{}", e.message()),
        }
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        let records = sink
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(records.len(), 1, "exactly one record: {records:?}");
        assert_eq!(records[0].layer(), AuditLayer::Entrypoint);
        assert_eq!(
            records[0].reason().map(|r| r.as_str()),
            Some("entrypoint_is_runtime_binary")
        );
        assert_eq!(records[0].container_id(), Some(&id));
        assert_eq!(records[0].path(), None);
        drop(launcher);
        assert!(eventually(|| children_of_self().is_empty()));
        println!(
            "production_launcher: entrypoint violation recorded once and launch refused (scenario=S)"
        );
    }

    /// シナリオ X（SEC-4・CORE-5・REPAIR-12）: launch の entrypoint の実行失敗（ローダ欠落・0644・ゴミのバイト列）が、
    /// ErrorCode つきの起動失敗になり、何も残さず監査にも記録されない（違反ではない失敗は記録しない）。
    ///
    /// 3 ケースとも状態は Created のまま・`last_launch_may_have_left_process() == false`・`confirm_no_process` が `Ok`・子が
    /// 残らず、専用の記録先に監査の記録が 0 件。
    /// メッセージは `Exec` 段の固定文言で、`R` の前後の経路は公開 API から区別できない
    /// （成功行の `phase` は設計上の経路の表示）。
    /// - (1) ローダ欠落: rootfs 内の `PT_INTERP` のローダを消すと `NotFound`（静的リンクの試験バイナリでは、不在の
    ///   インタープリタを指すシェバン）。ローダは `R` の前の `prepare_exec_child`
    ///   （`pin_interpreter`）で `O_PATH` で開かれ、不在はそこで拒否される（`E <step> NOT_FOUND`）。実カーネルで `R` の後に
    ///   `ENOENT` を決定的に起こす手段は無く、`R` の後の `NOT_FOUND` は単体試験
    ///   `sec4_2716_launch_fails_on_execveat_failure_after_ready_and_on_silence_after_ready` が担う
    /// - (2) 0644: 実行ビットの無いエントリポイントは launch では事前検査が無く、`R` の後の `execveat` が `EACCES` →
    ///   `PermissionDenied`（`X PERMISSION_DENIED`）
    /// - (3) ゴミのバイト列: `#!` でも ELF でもない 0755 のファイルは `execveat` が `ENOEXEC` → `InvalidArgument`
    ///   （`X INVALID_ARGUMENT`）
    ///
    /// ケースごとに専用の記録先を持つ launcher を作る（`scenarios()` 共有の `MemSink` は他のシナリオの記録が溜まり、
    /// 0 件を照合できない）。cgroup の join は `container` の `join_hook` を使う（シナリオ S と同じ）。
    fn scenario_x_exec_failures(env: &Env, container: &Arc<ContainerCgroup>, tag: u32) {
        struct RecSink(std::sync::Mutex<Vec<AuditRecord>>);
        impl AuditSink for RecSink {
            fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(record.clone());
                Ok(())
            }
        }
        /// 呼び出し側（supervisor / CLI / CRI）へ返るメッセージは、`R` の前の拒否も `R` の後の `execveat` の失敗も
        /// `Exec` 段の固定文言に揃う（パス・errno を載せない。`launch_error`）。経路（`phase`）は公開 API からは
        /// 見分けられないため、設計上の経路を成功行の表示として記す（`R` の後の経路は単体試験が別に固定する）。
        const EXEC_STAGE_MESSAGE: &str = "container launch failed in the exec stage";

        // (case, 期待する ErrorCode, 設計上の経路の名前)
        let cases: [(&str, ErrorCode, &str); 3] = [
            ("loader-missing", ErrorCode::NotFound, "prepare"),
            ("not-executable", ErrorCode::PermissionDenied, "execveat"),
            ("garbage", ErrorCode::InvalidArgument, "execveat"),
        ];
        for (index, (case, expected, phase)) in cases.into_iter().enumerate() {
            let sink = Arc::new(RecSink(std::sync::Mutex::new(Vec::new())));
            let join_container = Arc::clone(container);
            let launcher = ProductionLauncher::builder()
                .privilege(IsolationPrivilege::RootlessSingleId)
                .audit_sink(Arc::clone(&sink) as Arc<dyn AuditSink>)
                .cgroup_join_source(move || join_container.join_hook())
                .build()
                .expect("build the launcher with a recording sink");
            let launcher: Arc<dyn ProcessLauncher> = Arc::new(launcher);

            let bundle = Bundle::new(&format!("x{index}"));
            let ld = make_rootfs(&bundle.rootfs(), true);
            let root = bundle.rootfs();
            let entry = match case {
                "loader-missing" => {
                    // 動的ローダを rootfs から消す。静的リンク（musl）の試験バイナリは `PT_INTERP` が無いため、
                    // 不在のインタープリタを指すシェバンで、同じ `pin_interpreter` の経路を通す。
                    let exe = std::fs::read(std::env::current_exe().expect("current_exe"))
                        .expect("read the test binary");
                    if let Some(interp) = real_entry::elf_interp(&exe) {
                        std::fs::remove_file(root.join(interp.trim_start_matches('/')))
                            .expect("remove the loader from the rootfs");
                        "/probe"
                    } else if cfg!(target_env = "musl") {
                        std::fs::write(root.join("probe-script"), b"#!/missing-loader\n")
                            .expect("write the script entrypoint");
                        std::fs::set_permissions(
                            root.join("probe-script"),
                            std::fs::Permissions::from_mode(0o755),
                        )
                        .expect("chmod 0755");
                        "/probe-script"
                    } else {
                        panic!("the test binary must be dynamically linked (PT_INTERP)");
                    }
                }
                "not-executable" => {
                    std::fs::copy(root.join("probe"), root.join("probe-noexec"))
                        .expect("copy probe");
                    std::fs::set_permissions(
                        root.join("probe-noexec"),
                        std::fs::Permissions::from_mode(0o644),
                    )
                    .expect("chmod 0644");
                    "/probe-noexec"
                }
                _ => {
                    std::fs::write(root.join("garbage"), b"this is not an executable image\n")
                        .expect("write the garbage entrypoint");
                    std::fs::set_permissions(
                        root.join("garbage"),
                        std::fs::Permissions::from_mode(0o755),
                    )
                    .expect("chmod 0755");
                    "/garbage"
                }
            };
            let config = json!({
                "ociVersion": "1.2.0",
                "root": {"path": "rootfs", "readonly": false},
                "hostname": HOSTNAME,
                "process": {
                    "user": {"uid": 0, "gid": 0},
                    "args": [entry],
                    "env": ["PATH=/", "TERM=dumb", format!("LD_LIBRARY_PATH={ld}")],
                    "cwd": "/"
                },
                "mounts": [],
                "linux": {"namespaces": [
                    {"type": "pid"}, {"type": "mount"}, {"type": "uts"}, {"type": "ipc"}, {"type": "user"}
                ]}
            });
            std::fs::write(
                bundle.dir.join("config.json"),
                serde_json::to_vec(&config).expect("serialize config"),
            )
            .expect("write config.json");
            let id = ContainerId::new(format!("plx{index}{tag}")).expect("id");
            do_create(env, &bundle, &id);
            wait_single_thread();
            let err = match start(
                &env.store,
                &env.recorder,
                &launcher,
                &StartRequest::new(id.clone()),
                &timeouts(),
            ) {
                Ok(started) => {
                    let _ = started.into_parts().1.terminate(timeout());
                    panic!("{case}: the launch must fail");
                }
                Err(e) => e,
            };
            assert_ne!(err.code(), ErrorCode::Timeout, "{case}: {}", err.message());
            assert_eq!(err.code(), expected, "{case}: {}", err.message());
            assert_eq!(err.message(), EXEC_STAGE_MESSAGE, "{case} ({phase})");
            assert_eq!(state_of(&env.store, &id), ContainerState::Created, "{case}");
            assert!(
                env.store
                    .get(&GetStateRequest::new(id.clone()))
                    .expect("get state")
                    .launch_isolation()
                    .is_none(),
                "{case}: a failed launch must leave no launch_isolation"
            );
            assert!(!launcher.last_launch_may_have_left_process(), "{case}");
            launcher
                .confirm_no_process(&id, timeout())
                .unwrap_or_else(|e| panic!("{case}: confirm_no_process: {e:?}"));
            let records = sink
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            assert!(
                records.is_empty(),
                "{case}: a non-violation failure must not be audited: {records:?}"
            );
            drop(launcher);
            assert!(
                eventually(|| children_of_self().is_empty()),
                "{case}: no process may remain: {:?}",
                children_of_self()
            );
            println!(
                "production_launcher: scenario=exec-failure case={case} code={:?} phase={phase} state=created audit=0 children=0",
                err.code()
            );
        }
    }

    /// シナリオ P（OCI-1・TASK-55 追補）: 名前だけの `process.args[0]` を、コンテナ内の `process.env` の
    /// `PATH` で pivot 後に解決して実行する。`PATH` の前方にある実行ビットの無い同名ファイルは飛ばし、後方の
    /// 実行可能な `probe` を PID 1 として起動し、コンテナ内プローブの `READY` と具体値の終了コード 7 を照合する。
    /// `PATH` のどこにも無い名前は、`start` が失敗するか子が終了コード 127 で終わる（`exec` 層の `NotFound` と
    /// 同じ。どちらでも子が残らず、成功起動には決してならない）。
    fn scenario_p_bare_name_entrypoint(env: &Env, tag: u32) {
        const EXIT_CODE: i32 = 7;
        let write_named = |bundle: &Bundle, ld: &str, path_env: &str, name: &str| {
            let config = json!({
                "ociVersion": "1.2.0",
                "root": {"path": "rootfs", "readonly": false},
                "hostname": HOSTNAME,
                "process": {
                    "user": {"uid": 0, "gid": 0},
                    "args": [name, "--container-probe", "--exit-code", EXIT_CODE.to_string()],
                    "env": [
                        format!("PATH={path_env}"),
                        "TERM=dumb",
                        format!("LD_LIBRARY_PATH={ld}"),
                    ],
                    "cwd": "/"
                },
                "mounts": [],
                "linux": {"namespaces": [
                    {"type": "pid"}, {"type": "mount"}, {"type": "uts"}, {"type": "ipc"}, {"type": "user"}
                ]}
            });
            std::fs::write(
                bundle.dir.join("config.json"),
                serde_json::to_vec(&config).expect("serialize config"),
            )
            .expect("write config.json");
        };

        // P1: 前方の非実行ファイルを飛ばして後方の実行可能ファイルを解決し、終了コード 7 で終わる。
        let bundle = Bundle::new("p1");
        let ld = make_rootfs(&bundle.rootfs(), true);
        let root = bundle.rootfs();
        mkdir(&root.join("opt/bin"));
        mkdir(&root.join("usr/local/bin"));
        std::fs::write(root.join("opt/bin/probe"), b"not executable\n").expect("decoy");
        std::fs::set_permissions(
            root.join("opt/bin/probe"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod decoy");
        std::fs::copy(root.join("probe"), root.join("usr/local/bin/probe")).expect("copy probe");
        std::fs::set_permissions(
            root.join("usr/local/bin/probe"),
            std::fs::Permissions::from_mode(0o755),
        )
        .expect("chmod probe");
        // `/probe` が絶対パスの経路で拾われないよう、名前の解決は PATH だけに頼らせる。
        std::fs::remove_file(root.join("probe")).expect("remove /probe");
        write_named(
            &bundle,
            &ld,
            "/nonexistent:/opt/bin:/usr/local/bin",
            "probe",
        );
        let id = ContainerId::new(format!("plp1{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        let started = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        )
        .unwrap_or_else(|e| panic!("start failed: {:?} {}", e.code(), e.message()));
        let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> = None;
        let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(started.record().status().state(), ContainerState::Running);
            let output = started.process().take_output().expect("container output");
            let (rx, reader) = spawn_reader(output.stdout.expect("container stdout"));
            reader_slot = Some((rx, reader));
            let exit = started
                .process()
                .wait(timeout())
                .expect("wait for the probe")
                .expect("the probe did not exit within the timeout");
            assert_eq!(exit, ProcessExit::Exited(EXIT_CODE), "resolved probe exit");
            let mut lines = Vec::new();
            let rx = &reader_slot.as_ref().expect("reader slot").0;
            let deadline = Instant::now() + timeout();
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                match rx.recv_timeout(left) {
                    Ok(line) => lines.push(line),
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        panic!("probe output did not reach EOF; got {lines:?}")
                    }
                }
            }
            assert_eq!(value_of(&lines, "PID"), "1");
            assert!(lines.contains(&PROBE_READY.to_string()), "{lines:?}");
        }));
        finish_started(started, verified);
        let (rx, reader) = reader_slot.take().expect("reader slot");
        reader.join().expect("join reader");
        drop(rx);
        assert!(eventually(|| children_of_self().is_empty()));

        // P2: PATH のどこにも無い名前は成功起動にならない（start の失敗なら Created のまま、起動後なら 127）。
        let bundle = Bundle::new("p2");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_named(&bundle, &ld, "/nonexistent:/opt/bin", "probe");
        let id = ContainerId::new(format!("plp2{tag}")).expect("id");
        do_create(env, &bundle, &id);
        wait_single_thread();
        match start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        ) {
            Err(e) => {
                println!(
                    "production_launcher: scenario=p2 start refused code={:?}",
                    e.code()
                );
                assert_eq!(state_of(&env.store, &id), ContainerState::Created);
            }
            Ok(started) => assert_started_child_exits_127(started),
        }
        assert!(eventually(|| children_of_self().is_empty()));
        println!(
            "production_launcher: scenario=bare-name resolved via PATH, exit code {EXIT_CODE}; missing name not started"
        );
    }

    /// 起動後に子が終了コード 127(`exec` 層の `NotFound` 相当)で終わることを確かめ、子と読み手を残さない。
    fn assert_started_child_exits_127(
        started: fandhe_container_core::oci_runtime::StartedContainer,
    ) {
        // 失敗の診断（子の stderr の 1 行）を終了状態の不一致の報告へ添えるため、待つ前に読み手を立てる
        // （CI だけで SIGSEGV が観測された原因の切り分け用）。
        let diag = started
            .process()
            .take_output()
            .and_then(|o| o.stderr)
            .map(spawn_reader);
        let exit = started.process().wait(timeout());
        let (_record, process) = started.into_parts();
        let _ = process.terminate(timeout());
        let mut lines: Vec<String> = Vec::new();
        if let Some((rx, reader)) = diag {
            let deadline = Instant::now() + timeout();
            while let Ok(line) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))
            {
                lines.push(line);
            }
            // 子は terminate 済みで書き込み側は閉じるため、リーダーは EOF で終わる。終了を期限つきで待ち、
            // 終わっていれば join してスレッドを残さない（後続の wait_single_thread のため）。書き込み側が
            // 開いたままの場合だけ、join が無期限になるのを避けて切り離す（REPAIR-5）。
            if eventually(|| reader.is_finished()) {
                reader.join().expect("join diagnostic reader");
            } else {
                drop(reader);
            }
        }
        assert_eq!(
            exit.expect("wait"),
            Some(ProcessExit::Exited(127)),
            "child stderr: {lines:?}"
        );
    }

    /// シナリオ R（OCI-1・OCI-4）: `/` を含む相対パスの `process.args[0]` を、pivot と `process.cwd` の適用の
    /// 後に cwd 起点で解決して実行する。R1 は非ルート cwd の `./entrypoint.sh`、R2 は `bin/app` で、いずれも
    /// 具体値の終了コード 7 と `READY` を照合する。R3（不在）と R4（`bin/app/.` が通常ファイル `bin/app` を指す。
    /// ENOTDIR 相当で拒否）は成功起動にならず（start の失敗なら Created のまま、起動後なら 127）、子が残らない。
    fn scenario_r_cwd_relative_entrypoint(env: &Env, tag: u32) {
        const EXIT_CODE: i32 = 7;
        let setup = |name: &str, cwd: &str, arg0: &str, probe_at: Option<&str>| {
            let bundle = Bundle::new(name);
            let ld = make_rootfs(&bundle.rootfs(), true);
            let root = bundle.rootfs();
            mkdir(&root.join("work/bin"));
            if let Some(rel) = probe_at {
                std::fs::copy(root.join("probe"), root.join(rel)).expect("copy probe");
                std::fs::set_permissions(root.join(rel), std::fs::Permissions::from_mode(0o755))
                    .expect("chmod probe");
            }
            // `/probe` の絶対パスで拾われないよう、cwd 相対の解決だけに頼らせる。
            std::fs::remove_file(root.join("probe")).expect("remove /probe");
            let config = json!({
                "ociVersion": "1.2.0",
                "root": {"path": "rootfs", "readonly": false},
                "hostname": HOSTNAME,
                "process": {
                    "user": {"uid": 0, "gid": 0},
                    "args": [arg0, "--container-probe", "--exit-code", EXIT_CODE.to_string()],
                    "env": ["PATH=/nonexistent", "TERM=dumb", format!("LD_LIBRARY_PATH={ld}")],
                    "cwd": cwd
                },
                "mounts": [],
                "linux": {"namespaces": [
                    {"type": "pid"}, {"type": "mount"}, {"type": "uts"}, {"type": "ipc"}, {"type": "user"}
                ]}
            });
            std::fs::write(
                bundle.dir.join("config.json"),
                serde_json::to_vec(&config).expect("serialize config"),
            )
            .expect("write config.json");
            let id = ContainerId::new(format!("plr{name}{tag}")).expect("id");
            do_create(env, &bundle, &id);
            wait_single_thread();
            (bundle, id)
        };

        for (name, cwd, arg0, at) in [
            ("r1", "/work", "./entrypoint.sh", "work/entrypoint.sh"),
            ("r2", "/work", "bin/app", "work/bin/app"),
        ] {
            let (_bundle, id) = setup(name, cwd, arg0, Some(at));
            let started = start(
                &env.store,
                &env.recorder,
                &env.launcher,
                &StartRequest::new(id.clone()),
                &timeouts(),
            )
            .unwrap_or_else(|e| panic!("{name}: start failed: {:?} {}", e.code(), e.message()));
            let mut reader_slot: Option<(mpsc::Receiver<String>, std::thread::JoinHandle<()>)> =
                None;
            let verified = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assert_eq!(started.record().status().state(), ContainerState::Running);
                let output = started.process().take_output().expect("container output");
                reader_slot = Some(spawn_reader(output.stdout.expect("container stdout")));
                let exit = started
                    .process()
                    .wait(timeout())
                    .expect("wait for the probe")
                    .expect("the probe did not exit within the timeout");
                assert_eq!(exit, ProcessExit::Exited(EXIT_CODE), "{name}: exit");
                let rx = &reader_slot.as_ref().expect("reader slot").0;
                let mut lines = Vec::new();
                let deadline = Instant::now() + timeout();
                loop {
                    let left = deadline.saturating_duration_since(Instant::now());
                    match rx.recv_timeout(left) {
                        Ok(line) => lines.push(line),
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            panic!("{name}: probe output did not reach EOF; got {lines:?}")
                        }
                    }
                }
                assert_eq!(value_of(&lines, "PID"), "1", "{name}");
                assert_eq!(value_of(&lines, "CWD"), "/work", "{name}");
                assert!(
                    lines.contains(&PROBE_READY.to_string()),
                    "{name}: {lines:?}"
                );
            }));
            finish_started(started, verified);
            let (rx, reader) = reader_slot.take().expect("reader slot");
            reader.join().expect("join reader");
            drop(rx);
            assert!(eventually(|| children_of_self().is_empty()));
        }

        // R3: 不在、R4: `bin/app/.`（bin/app は通常ファイル）。どちらも成功起動にならず、子が残らない。
        for (name, arg0, at) in [
            ("r3", "./nothere", None),
            ("r4", "bin/app/.", Some("work/bin/app")),
        ] {
            let (_bundle, id) = setup(name, "/work", arg0, at);
            match start(
                &env.store,
                &env.recorder,
                &env.launcher,
                &StartRequest::new(id.clone()),
                &timeouts(),
            ) {
                Err(e) => {
                    println!(
                        "production_launcher: scenario={name} start refused code={:?}",
                        e.code()
                    );
                    assert_eq!(state_of(&env.store, &id), ContainerState::Created);
                    assert!(!env.launcher.last_launch_may_have_left_process());
                }
                Ok(started) => assert_started_child_exits_127(started),
            }
            assert!(eventually(|| children_of_self().is_empty()));
        }
        println!(
            "production_launcher: scenario=cwd-relative resolved from cwd, exit code {EXIT_CODE}; missing and bin/app/. not started"
        );
    }

    /// root 実行: launch が拒否され、状態は Created に戻り、子が残らない（SEC-5。成功起動は試さない）。
    fn scenario_root_refused(env: &Env, tag: u32) {
        let bundle = Bundle::new("r");
        let ld = make_rootfs(&bundle.rootfs(), true);
        write_config(&bundle, &ld, &[], json!([]));
        let id = ContainerId::new(format!("plr{tag}")).expect("id");
        do_create(env, &bundle, &id);

        wait_single_thread();
        let result = start(
            &env.store,
            &env.recorder,
            &env.launcher,
            &StartRequest::new(id.clone()),
            &timeouts(),
        );
        let err = match result {
            Ok(_) => panic!("start must be refused for root (SEC-5)"),
            Err(e) => e,
        };
        assert_ne!(err.code(), ErrorCode::Timeout, "{}", err.message());
        assert_eq!(state_of(&env.store, &id), ContainerState::Created);
        assert!(!env.launcher.last_launch_may_have_left_process());
        assert!(
            eventually(|| children_of_self().is_empty()),
            "no child may remain after a refused root launch"
        );
        println!(
            "production_launcher: scenario=root-refused code={:?}",
            err.code()
        );
    }
}

//! supervisor の bin から core の本番 launcher を経て `monitor` まで通す実機シナリオ
//! （TASK-157 追補・#1819・SUP-1・SUP-3・SUP-7・CORE-1・CORE-2・CORE-3・CORE-5・SEC-1・REPAIR-3・REPAIR-12）。
//!
//! `harness = false` の単一 `main` で、同じ実行ファイルが次の役を持つ。
//! - 親（既定）: `-- --ignored` のときだけ実機シナリオを動かす（それ以外は案内を出して成功。既定のテスト集合に
//!   実機前提を混ぜないため）。
//! - コンテナ内のプローブ（`--container-probe`）: 禁止 syscall（`kcmp`）を 1 回呼んで `KCMP_ERRNO=<errno>` と `READY` を出し、約 2 秒待って
//!   LF なしの末尾 `TAIL_NO_LF` を出し、終了コード 7 で終わる。`--term-probe` を足すと SIGTERM のハンドラ（`_exit(43)` のみ）を
//!   登録して `READY_TERM` を出し、SIGTERM を待つ（シナリオ D。`term_probe` の doc）。
//! - delete の補助役（`--delete-helper --root <root> <id>`）: `systemd-run --user --scope` の委譲 cgroup の中で本番の
//!   `DelegatedCgroup::detect()` を remover にして core の `delete` を呼び、`DELETE_RESULT <OK|コード>` を 1 行出す
//!   （端末のセッション scope は root 所有で検出に失敗するため、試験プロセス自身では delete できない）。
//! - 失敗する start の役（`--hook-start --root <root> --orphan-token <値> <id>`）: 同じ包み込みの中で supervisor の `run_start` を、
//!   init の pivot 前に子を起動して戻らない処理か `--cdi-spec` の CDI の hook と、短い launch の期限で呼ぶ（シナリオ M。`hook_start` の doc）。
//! - 名前解決の役（`--cdi-resolve`）: chroot の中で、本番の start の CDI の名前解決を呼ぶ（シナリオ N。`cdi_resolve` の doc）。
//! - CUDA の実機の役（`--cuda-workload`）: 実物の GPU と CDI spec でシナリオ O と同じ試行を 5 回動かす（`cuda_workload` の doc）。
//! - 代役（環境変数 `FC_STANDIN`）: シナリオ O の `nvidia-cdi-hook create-symlinks` とワークロード（`stand_in` の doc）。
//!
//! # シナリオ（各シナリオの照合は各関数の doc）
//! - A: 正常起動 → 監視 → 記録。uid_map・gid_map の選択規則と seccomp の通知経路（SEC-4）も照合する
//! - B: 起動失敗で何も残らない（A6）
//! - C: restart の再 launch（SUP-3・CORE-1・SUP-7・SEC-4・#2043）
//! - D: SIGTERM の配送 → Stopped → 停止後の delete（SUP-4・SUP-1・CORE-2・OCI-6・#2392）
//! - E: ESC-03 を supervisor の `SeccompNotifyHub` 経由で照合（SEC-4・SEC-2・CORE-5・#2482）
//! - F〜H: pod の pid namespace を共有するコンテナの kill-all（CRI-2・SUP-1・SUP-3・SUP-9・CORE-4・#4811）。試験が supervisor の bin の
//!   `pod-holder` で pod の user・ipc namespace を作り、その中へ `nsenter` した `unshare --pid --fork` で pod の pid namespace
//!   （PID 1 は `sleep`）を作る。config の `linux.namespaces` の user・ipc は保持役の、pid は `unshare` の `pid_for_children` の
//!   `/proc/<pid>/ns/*` を path で入れる（cri の `PodNamespacePaths` と同じ形。#4815 の pod-init の代わり）。プローブは孤児になる子
//!   （`--orphan-child`）を作ってから終わる・止まる
//! - I: pid namespace の TARGET（CRI-2・CORE-3・SEC-1・SEC-5・#4819）
//! - J: `--init` の下の restart ポリシーの適用（SUP-9・SUP-8・SUP-3・#518）
//! - K: supervisor の SIGKILL で孤児になったコンテナの継続と、`terminate_orphan` での終了（SUP-8・SUP-5・SUP-9・#515）
//! - L: 次の supervisor の起動時の走査が孤児を止め、監視中のコンテナは止めない（SUP-8・SUP-9・REPAIR-4・#5510）
//! - M: pid を共有する起動が launch の期限切れで失敗したときの後始末（CRI-2・SUP-1・CORE-2・CORE-4・REPAIR-5・#5573）と、
//!   CDI の hook の計測が start・再 launch の構造化ログに出ること（REPAIR-4・GPU-2・#5573）
//! - N: 読み取り専用の rootfs で、CDI の mounts と hook が usr-merge の正規化を経て効くこと（GPU-1・GPU-2・GPU-8・#5573）
//! - O: CUDA ワークロードの試行（分離・CDI・create-symlinks の層 B・計算結果）を、GPU とフックの代役で通すこと（GPU-2・GPU-8・#5573）
//! - P: overlay の rootfs のコンテナの restart（SUP-3・OCI-2・CORE-1・SEC-1・#5468）
//! - Q: プロセス数の上限を下げたまま成功を返した start の回収と `Stopped` の記録（SUP-1・SEC-4・REPAIR-5・#5749）
//!
//! # 必要環境
//! - Linux 6.12 以上（Landlock ABI 6 以上。満たさないと launcher が起動を拒否する。CORE-5）
//! - 非特権ユーザーでの実行（root では rootful として拒否される。SEC-5）
//! - 非特権 user namespace を許可するホスト（`kernel.apparmor_restrict_unprivileged_userns=0` 等の緩和が要る場合がある）
//! - `systemd-run --user`（bin を非特権ユーザーに委譲された cgroup v2 の新しいスコープで起動するため。シナリオ D の delete の
//!   補助役も使う。試験プロセスと同じ cgroup に他プロセスがいると `DelegatedCgroup::prepare` が失敗する）。包み込みの引数は
//!   本番（CLI の `start`）と同じ `start_contract::USER_SCOPE_WRAPPER_ARGS` で、CLI 経由で CLI が居残らないことの照合は
//!   `crates/cli/tests/start_scope_real.rs` が行う（#2081・CORE-3・CORE-4）
//! - 動的リンクのためホストの共有ライブラリを rootfs へコピーする（ネットワークは不要）
//!
//! # 実機前提テストとしての分離
//! 上記の環境は既定のテスト集合では保証できないため、`-- --ignored` 指定時のみ実行する（`platform-ci` の ubuntu は #2596 で実行し成功行を照合する。ci.md「実機前提テスト」。
//! 既定集合で動くはずの試験を移したものではない。既定集合では `supervisor_bin.rs` が fail-closed の不変条件を照合する）。
//! 実行された場合は、user namespace の拒否・Landlock ABI 不足・cgroup の委譲無しを含むあらゆる失敗を失敗として扱い、
//! 検証せずに成功する分岐は持たない。
//!
//! ```text
//! cargo test -p fandhe-container-supervisor --test supervisor_bin_real --no-run
//! <target/debug/deps/supervisor_bin_real-XXXX> --ignored
//! ```
//!
//! 成功時の最終行: `supervisor_bin_real: start reported OK, NSpid ends with 1, monitor recorded Stopped(7), logs
//! captured, seccomp denial recorded once; failed start left no process; restart relaunched on the calling thread with restart_count 1 and both launches captured and audited; SIGTERM
//! via the control channel recorded Stopped(43) and the stopped container was deleted; ESC-03 mount denied via the
//! SeccompNotifyHub and recorded once`。
//!
//! CI（ubuntu-latest）以外の環境・root の分岐の実行と結果の記録は人間担当（#499・#485・#491・#219 のうち該当するもの、または PR）。Linux 限定。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("supervisor_bin_real: Linux only, not applicable on this OS");
}

#[cfg(all(
    target_os = "linux",
    not(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
fn main() {
    println!("supervisor_bin_real: x86_64/aarch64 only, not applicable on this architecture");
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn main() {
    if let Some(value) = std::env::var_os("FC_STANDIN") {
        return linux::stand_in(std::path::Path::new(&value));
    }
    // 子（コンテナ内）は同じバイナリを `--container-probe` で再実行したもの。
    let has = |flag: &str| std::env::args().any(|a| a == flag);
    if has("--container-probe") {
        if has("--orphan-child") {
            linux::orphan_child();
        } else if has("--orphan-probe") {
            linux::orphan_probe();
        } else if has("--orphan-term-probe") {
            linux::orphan_term_probe();
        } else if has("--pidns-is") {
            linux::pidns_probe();
        } else if has("--term-probe") {
            linux::term_probe();
        } else if has("--mount-probe") {
            linux::mount_probe();
        } else if has("--cdi-rootfs-probe") {
            linux::cdi_rootfs_probe();
        } else if has("--overlay-restart-probe") {
            linux::overlay_restart_probe();
        } else {
            linux::probe();
        }
    } else if has("--delete-helper") {
        linux::delete_helper();
    } else if has("--hook-start") {
        linux::hook_start();
    } else if has("--cdi-resolve") {
        linux::cdi_resolve();
    } else {
        // 前提欠如の分類の自己照合（既定のテスト集合でも常に走る。#2788・REPAIR-12）。
        linux::self_check_precondition();
        linux::self_check_judgements();
        if has("--cuda-workload") {
            linux::cuda_workload();
        } else if has("--ignored") {
            linux::run();
        } else {
            println!(
                "supervisor_bin_real: ignored (real-machine test; run with `-- --ignored`, see AGENTS.md)"
            );
        }
    }
}

// 最小 rootfs の組み立て部品は `exec_subordinate_e2e` と共有する（REPAIR-1・#2889）。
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
#[path = "../../core/tests/support/nproc_limit.rs"]
mod nproc_limit;

// CUDA ワークロードの判定と create-symlinks の層 B の検証器は gpu の試験と共有する（REPAIR-1・GPU-2）。
#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "../../gpu/tests/support/cuda_check.rs"]
mod cuda_check;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "../../gpu/tests/support/symlink_coverage_check.rs"]
mod symlink_coverage_check;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod linux {
    use std::cell::OnceCell;
    use std::io::{BufRead as _, Read, Write as _};
    use std::os::unix::fs::{
        FileTypeExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
    };
    use std::path::{Component, Path, PathBuf};
    use std::process::{Child, Command, Output, Stdio};
    use std::sync::Arc;
    use std::sync::mpsc;
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{AuditRecord, AuditSink, ControlAuditRelay};
    use fandhe_container_core::cgroups::{CgroupName, DelegatedCgroup};
    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::oci_runtime::{
        KillTimeout, PrePivotHook, ProcessSignaler, StartTimeouts, create, delete, exit_code_for,
        kill,
    };
    use fandhe_container_core::traits::{
        Annotations, ContainerId, ContainerState, ContainerStatus, CreateRequest,
        CreateStateRequest, DeleteRequest, ErrorCode, ExplicitStop, GetStateRequest, KillRequest,
        RootfsOverlayRecord, Signal, StartRequest, StateRecord, StateStore, TraitError,
    };
    use fandhe_container_gpu::cdi_apply::hooks::validate_create_container_hooks;
    use fandhe_container_gpu::cdi_apply::mounts::cdi_bind_mounts;
    use fandhe_container_gpu::cdi_edits::{AggregatedEdits, aggregate_container_edits};
    use fandhe_container_gpu::cdi_paths::{
        UsrMergeLayout, detect_usr_merge_layout, normalize_cdi_spec_paths,
    };
    use fandhe_container_gpu::cdi_spec::{CDI_SPEC_MAX_INPUT_BYTES, CdiSpec, Hook, parse_cdi_spec};
    use fandhe_container_supervisor::audit_relay::open_control_audit_relay;
    use fandhe_container_supervisor::cdi_start::{CdiStartPlan, usr_merge_layouts};
    use fandhe_container_supervisor::container_options::document::ContainerOptionsDocument;
    use fandhe_container_supervisor::container_options::store::{GENERATION_ANNOTATION, write_new};
    use fandhe_container_supervisor::container_options::{CdiEnv, ContainerOptions};
    use fandhe_container_supervisor::control::ControlSignaler;
    use fandhe_container_supervisor::exec::default_audit_sink;
    use fandhe_container_supervisor::run::StopToken;
    use fandhe_container_supervisor::seccomp_notify::{NotifyConfig, SeccompNotifyHub};
    use fandhe_container_supervisor::start_contract::StartReport;
    use fandhe_container_supervisor::start_entry::{
        ProductionStartDeps, run_start, run_supervised,
    };
    use fandhe_container_supervisor::state::open_default_store;
    use fandhe_container_supervisor::stderr_sink::install_stderr_writer;
    use fandhe_container_supervisor::stream_exec::channel::{
        HelperMessage, StdioSend, recv_from_helper, send_stdio_handover,
    };
    use fandhe_container_supervisor::stream_exec::helper::{StreamExecArgs, stream_exec_command};
    use fandhe_container_supervisor::stream_exec::wire::{StdioMask, StreamExecOutcome};

    use super::cuda_check::{
        MAX_REL_ERR, NsIdent, check_isolation, cpu_reference_rows, f32s_to_le, gen_matrix,
        le_to_f32s, max_rel_err, parse_mountinfo, sample_rows,
    };
    use super::symlink_coverage_check::{
        HookWindowCoverage, LayerBReport, per_hook_expected, per_hook_repeated,
    };

    const BIN: &str = env!("CARGO_BIN_EXE_fandhe-container-supervisor");
    /// プローブの終了コード（状態の `Stopped` の終了コードと照合する）。
    const PROBE_EXIT: i32 = 7;
    /// プローブが `READY` を出してから終了するまでの時間。
    const PROBE_LIFETIME: Duration = Duration::from_secs(2);
    /// 報告 1 行を待つ上限と、bin の終了を待つ上限（REPAIR-5）。
    const REPORT_TIMEOUT: Duration = Duration::from_secs(60);
    const EXIT_TIMEOUT: Duration = Duration::from_secs(90);
    /// 報告 1 行の長さの上限（契約の最大長に十分な余裕。無制限確保を避ける）。
    const LINE_MAX: u64 = 1024;
    /// SIGTERM 用プローブの寿命の上限（`EXIT_TIMEOUT` より短く、無期限に待たない。REPAIR-5）と、その終了コード。
    const TERM_PROBE_LIFETIME: Duration = Duration::from_secs(60);
    const TERM_PROBE_TIMEOUT_EXIT: i32 = 8;
    /// SIGTERM のハンドラが `_exit` へ渡す終了コード（core の試験用の口と同じ値。`Stopped` の終了コードと照合する）。
    const TERM_HANDLER_EXIT: i32 = fandhe_container_core::exec::SIGTERM_HANDLER_EXIT_CODE_FOR_TEST;
    /// `/proc/<pid>/status` の `SigCgt`（捕捉中シグナルのマスク）で SIGTERM（15）に当たるビット（1 << 14）。
    const SIGTERM_CAUGHT_BIT: u64 = 1 << 14;
    /// ハンドラ登録の待ちの上限（REPAIR-5）。
    const HANDLER_WAIT: Duration = Duration::from_secs(30);

    /// シナリオ M の launch の期限（混んだ runner でも、期限の前に子を見つけられる長さ）。
    const HOOK_LAUNCH_TIMEOUT: Duration = Duration::from_secs(8);
    /// hook の間で rootfs の写しを採る start（シナリオ O・CUDA の実機）の launch の期限。`REPORT_TIMEOUT` より短くする。
    const COPIES_LAUNCH_TIMEOUT: Duration = Duration::from_secs(45);

    /// コンテナ内で動く SIGTERM 用プローブ（シナリオ D）。SIGTERM のハンドラ（`_exit(43)` のみ）を登録してから
    /// `READY_TERM` を出し、SIGTERM を待つ（寿命の上限 60 秒を過ぎたら終了コード 8）。`kcmp` は呼ばない（シナリオ A の
    /// 監査レコード件数を崩さないため）。PID 1 は `SIG_DFL` のシグナルをカーネルが配送しないため、ハンドラ無しでは SIGTERM が
    /// 黙って捨てられ、寿命切れの終了を「SIGTERM で止まった」と取り違える（REPAIR-3）。
    pub fn term_probe() {
        let mut out = std::io::stdout();
        if let Err(e) = fandhe_container_core::exec::exit_on_sigterm_for_test() {
            let _ = writeln!(out, "TERM_HANDLER_FAILED {e}");
            let _ = out.flush();
            std::process::exit(9);
        }
        let _ = writeln!(out, "READY_TERM");
        let _ = out.flush();
        let deadline = Instant::now() + TERM_PROBE_LIFETIME;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        std::process::exit(TERM_PROBE_TIMEOUT_EXIT);
    }

    /// 孤児になる子の寿命（シナリオ F〜H。親より長く生きる。REPAIR-5 のため有限）。
    const ORPHAN_LIFETIME: Duration = Duration::from_secs(120);
    /// 孤児を作るプローブが終わるまでの時間（シナリオ H は `cgroup.kill` を書けなくする時間に使う）。
    const ORPHAN_PROBE_LIFETIME: Duration = Duration::from_secs(4);

    /// 孤児になる子（`--orphan-child`）。親の終了後は pod の PID 1 へ付け替わる（#4811）。
    pub fn orphan_child() {
        std::thread::sleep(ORPHAN_LIFETIME);
        std::process::exit(0);
    }

    /// 親が config で渡した実行ごとのトークン（`--orphan-token <値>`）。孤児の argv に載せ、親が今回の実行の孤児だけを数える。
    fn orphan_token_arg() -> String {
        let args: Vec<String> = std::env::args().collect();
        args.iter()
            .position(|a| a == "--orphan-token")
            .and_then(|i| args.get(i + 1))
            .cloned()
            .unwrap_or_default()
    }

    /// 孤児になる子を起動する（stdio はつながない。wait しない）。
    fn spawn_orphan() -> bool {
        Command::new("/probe")
            .args(["--container-probe", "--orphan-child"])
            .arg(orphan_token_arg())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .is_ok()
    }

    /// 孤児を作ってから `ORPHAN_PROBE_LIFETIME` 後に終了コード 7 で終わるプローブ（シナリオ F・H）。
    pub fn orphan_probe() {
        let mut out = std::io::stdout();
        if !spawn_orphan() {
            let _ = writeln!(out, "ORPHAN_SPAWN_FAILED");
            let _ = out.flush();
            std::process::exit(9);
        }
        let _ = writeln!(out, "READY");
        let _ = out.flush();
        std::thread::sleep(ORPHAN_PROBE_LIFETIME);
        std::process::exit(PROBE_EXIT);
    }

    /// exec で動かすプローブ（シナリオ G。#4813）: 自分の `/proc/self/ns/pid` が `--pidns-is` の値と一致すれば 0、
    /// 違えば `PIDNS_MISMATCH_EXIT`、読めなければ 9 で終わる。
    pub fn pidns_probe() {
        let args: Vec<String> = std::env::args().collect();
        let want = args
            .windows(2)
            .find(|w| w[0] == "--pidns-is")
            .map(|w| w[1].clone());
        let got = std::fs::read_link("/proc/self/ns/pid").ok();
        let code = match (want, got) {
            (Some(w), Some(g)) if g.to_string_lossy() == w => 0,
            (Some(_), Some(_)) => PIDNS_MISMATCH_EXIT,
            _ => 9,
        };
        std::process::exit(code);
    }

    /// `pidns_probe` の不一致の終了コード。
    const PIDNS_MISMATCH_EXIT: i32 = 3;
    /// シナリオ G の exec 全体の期限（REPAIR-5）。
    const EXEC_TIMEOUT: Duration = Duration::from_secs(30);

    /// SIGTERM のハンドラを登録し、孤児を作ってから SIGTERM を待つプローブ（シナリオ G）。
    pub fn orphan_term_probe() {
        let mut out = std::io::stdout();
        if fandhe_container_core::exec::exit_on_sigterm_for_test().is_err() || !spawn_orphan() {
            let _ = writeln!(out, "ORPHAN_TERM_PROBE_FAILED");
            let _ = out.flush();
            std::process::exit(9);
        }
        let _ = writeln!(out, "READY_TERM");
        let _ = out.flush();
        let deadline = Instant::now() + TERM_PROBE_LIFETIME;
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        std::process::exit(TERM_PROBE_TIMEOUT_EXIT);
    }

    /// コンテナ内で動く mount プローブ（シナリオ E。ESC-03 と同じ攻撃。SEC-2・SEC-4・#2482）。core の
    /// `escape_probe_mount`（PID 1 かつ `Seccomp: 2` のときだけ `mount(NULL, "/", NULL, MS_REC|MS_PRIVATE, NULL)` を
    /// 1 回発行。新しいマウントは作らない）の結果を `MOUNT_ERRNO=<errno>` で出す。`kcmp` は呼ばない（シナリオ A の
    /// 件数の契約を崩さないため）。前提の不成立は終了コード 9 にして親の Stopped(7) の照合で落とす。
    pub fn mount_probe() {
        use fandhe_container_core::exec::{ProbeOutcome, escape_probe_mount};
        let mut out = std::io::stdout();
        let mut exit = PROBE_EXIT;
        match escape_probe_mount() {
            Ok(ProbeOutcome::Errno(n)) => {
                let _ = writeln!(out, "MOUNT_ERRNO={n}");
            }
            Ok(ProbeOutcome::Ok) => {
                let _ = writeln!(out, "MOUNT_ERRNO=0");
            }
            Ok(other) => {
                let _ = writeln!(out, "MOUNT_PROBE_FAILED {other:?}");
            }
            Err(e) => {
                let _ = writeln!(out, "MOUNT_PRECONDITION_FAILED {}", e.code.as_str());
                exit = 9;
            }
        }
        let _ = writeln!(out, "READY");
        let _ = out.flush();
        std::thread::sleep(PROBE_LIFETIME);
        std::process::exit(exit);
    }

    /// シナリオ P の lower に置くファイル: ハードリンクの組と、コンテナが消すファイル。
    const OV_LINK_A: &str = "ov-link-a";
    const OV_LINK_B: &str = "ov-link-b";
    const OV_GONE: &str = "ov-gone";
    const OV_FROM_LOWER: &str = "lower\n";

    /// overlay の `/` を書き換えて終了コード 7 で終わるプローブ（シナリオ P）。書けなければ 9。
    /// 起動のたびにハードリンクの片方へ 1 行足し（初回は copy-up でリンクが切れる）、lower のファイルを消す
    /// （2 回目は前の起動の whiteout で、もう見えない）。
    pub fn overlay_restart_probe() {
        let gone = match std::fs::remove_file(format!("/{OV_GONE}")) {
            Ok(()) => "removed",
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => "absent",
            Err(_) => "failed",
        };
        let appended = std::fs::OpenOptions::new()
            .append(true)
            .open(format!("/{OV_LINK_A}"))
            .and_then(|mut f| writeln!(f, "{gone}"));
        std::process::exit(if appended.is_ok() { PROBE_EXIT } else { 9 });
    }

    /// CDI の mount の元（ホストの `/lib` は usr-merge の symlink）と、コンテナ側の宛先（シナリオ N）。
    const CDI_HOST_FILE: &str = "/lib/os-release";
    const CDI_CONTAINER_FILE: &str = "/lib/cdi-n/os-release";

    /// コンテナから見た rootfs を 1 行 1 事実で出すプローブ（シナリオ N）。期待値は親が持つ。
    /// 再 launch されないよう終了コード 0 で終わる。
    pub fn cdi_rootfs_probe() {
        let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
        for line in info.lines() {
            let mut f = line.split(' ').skip(4);
            let (Some(target), Some(options)) = (f.next(), f.next()) else {
                println!("MALFORMED mountinfo line {line:?}");
                continue;
            };
            // `/` の nosuid・nodev はホスト側のマウントから引き継ぐため、ro / rw だけを出す。
            let known: &[&str] = match target {
                "/" => &["ro", "rw"],
                p if p.ends_with("/os-release") => &["ro", "rw", "nosuid", "nodev", "noexec"],
                _ => continue,
            };
            let opts: Vec<&str> = options.split(',').filter(|o| known.contains(o)).collect();
            println!("MOUNT {target} {}", opts.join(","));
        }
        for path in [
            "/lib",
            "/usr/lib/x86_64-linux-gnu/gbm/nvidia-drm_gbm.so",
            "/usr/lib/x86_64-linux-gnu/libcuda.so",
            "/usr/lib/x86_64-linux-gnu/vdpau/libvdpau_nvidia.so",
            "/dev/dri/by-path/pci-0000:01:00.0-card",
        ] {
            println!("LINK {path} {:?}", std::fs::read_link(path).ok());
        }
        for path in [
            "/etc/ld.so.conf.d/00-nvcr-1.conf",
            "/run/nvidia-ctk-hooku2/nvct-params",
            "/etc/nvidia/nvidia-application-profiles-rc.d/10-container.conf",
            CDI_CONTAINER_FILE,
        ] {
            println!("FILE {path} {:?}", std::fs::read_to_string(path).ok());
        }
        for path in ["/usr/lib/x86_64-linux-gnu/workload", "/etc/ld.so.cache"] {
            let errno = std::fs::write(path, b"x").map_err(|e| e.raw_os_error());
            println!("WRITE {path} {errno:?}");
        }
        std::process::exit(0);
    }

    /// delete の補助役。委譲 cgroup（`systemd-run --user --scope`）の中で、本番の remover（`DelegatedCgroup::detect()`）を
    /// 使って core の `delete` を呼び、結果を `DELETE_RESULT <OK|コード>` の 1 行で出す。失敗は非 0 で終わる。
    pub fn delete_helper() {
        let args: Vec<String> = std::env::args().collect();
        let value_after = |flag: &str| {
            args.iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1))
                .cloned()
        };
        let (Some(root), Some(id)) = (value_after("--root"), args.last().cloned()) else {
            println!("DELETE_RESULT BAD_ARGS");
            std::process::exit(2);
        };
        let Ok(id) = ContainerId::new(id) else {
            println!("DELETE_RESULT BAD_ID");
            std::process::exit(2);
        };
        let store = match open_default_store(Some(PathBuf::from(root))) {
            Ok(s) => s,
            Err(e) => {
                println!("DELETE_RESULT STORE_{}", e.code().as_str());
                std::process::exit(2);
            }
        };
        let delegated = match DelegatedCgroup::detect() {
            Ok(d) => d,
            Err(e) => {
                println!("DELETE_RESULT DETECT_{}", e.code.as_str());
                std::process::exit(2);
            }
        };
        match delete(
            store.as_ref(),
            &OpRecorder::new(),
            &delegated,
            &DeleteRequest::new(id),
        ) {
            Ok(_) => println!("DELETE_RESULT OK"),
            Err(e) => {
                println!("DELETE_RESULT {}", e.code().as_str());
                std::process::exit(i32::from(e.exit_code().get()));
            }
        }
    }

    /// init の pivot 前に子を 1 つ起動し、その終了を待って戻らない処理（シナリオ M。#5573 の hook の代わり）。
    struct HangingHook(String);

    impl PrePivotHook for HangingHook {
        fn run(&self, _rootfs: &Path) -> Result<(), TraitError> {
            let failed = |_| TraitError::new(ErrorCode::Internal, "the test hook failed");
            Command::new("/proc/self/exe")
                .args(["--container-probe", "--orphan-child", &self.0])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .and_then(|mut child| child.wait())
                .map(|_| ())
                .map_err(failed)
        }
    }

    /// 記録の前に自プロセスの `RLIMIT_NPROC` の soft を 1 へ下げる記録先（#4930）。
    struct LimitSelfFirst(ControlAuditRelay);

    impl AuditSink for LimitSelfFirst {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            super::nproc_limit::lower_own_nproc();
            self.0.record(record)
        }
    }

    /// hook つきの start の役（シナリオ M）。本番の `run_start`・`ProductionStartDeps` に launch の期限 `HOOK_LAUNCH_TIMEOUT` と、
    /// `--cdi-spec <path>` があればそのファイルの CDI の計画（usr-merge の検出と正規化は本番の `resolve_for_start` と同じ順）、無ければ
    /// [`HangingHook`] を渡す。報告を stdout へ、構造化ログを stderr へ出す。
    ///
    /// `--cdi-devices` は CDI のデバイス名（カンマ区切り。既定は `0`）、`--copies <dir>` は [`interleave_copies`] を使う指定。
    ///
    /// `--limited-rejection-audit` は、拒否の記録先に helper の `RLIMIT_NPROC` の soft を 1 にした relay を渡す指定（#4931）。
    /// `--no-writer` を足すと、最初の拒否の記録の直前に自プロセスの上限も下げ、ログの出口の専用スレッドを作れなくする（#4930）。
    ///
    /// `--no-hook` は [`HangingHook`] を渡さない指定（#5735）。
    ///
    /// 起動できたら `on-failure:1` で監視する。終了コードは `run_start` の失敗のものか、監視の結果。
    pub fn hook_start() {
        let args: Vec<String> = std::env::args().collect();
        let value = |flag: &str| {
            args.windows(2)
                .find(|w| w[0] == flag)
                .map(|w| w[1].as_str())
        };
        let root = value("--root").map(PathBuf::from).expect("--root");
        let id = cid(args.last().expect("<id>"));
        let store: Arc<dyn StateStore> =
            open_default_store(Some(root.clone())).expect("open the state store");
        let copies = value("--copies").map(Path::new);
        let timeouts = StartTimeouts::new(
            copies.map_or(HOOK_LAUNCH_TIMEOUT, |_| COPIES_LAUNCH_TIMEOUT),
            StartTimeouts::DEFAULT_TERMINATE,
            StartTimeouts::DEFAULT_CONFIRM,
        )
        .expect("timeouts");
        // 監査の記録先と seccomp の応答ハブが無い start は拒否される（SEC-4）。本番の入口と同じ部品を渡す。
        let relay = open_control_audit_relay(Some(root.clone())).expect("open the audit relay");
        let mut helpers = vec![relay.pid()];
        let audit: Arc<dyn AuditSink> = Arc::new(relay);
        let limited = args
            .iter()
            .any(|a| a == "--limited-rejection-audit")
            .then(|| {
                let sink = default_audit_sink(Some(root.clone())).expect("open the audit log");
                ControlAuditRelay::spawn_with_helper_nproc_soft_for_test(sink, 1)
                    .expect("spawn the limited audit relay")
            });
        helpers.extend(limited.as_ref().map(ControlAuditRelay::pid));
        let hub = SeccompNotifyHub::new(Arc::clone(&audit), id.clone(), NotifyConfig::default());
        let deps = ProductionStartDeps::new(root)
            .with_companions(helpers)
            .with_exit_audit_sink(audit)
            .with_seccomp_hub(Arc::new(hub));
        let deps = match limited {
            Some(relay) if args.iter().any(|a| a == "--no-writer") => {
                install_stderr_writer(Box::new(std::io::stderr())).expect("install the log writer");
                deps.with_rejection_audit_sink(Arc::new(LimitSelfFirst(relay)))
            }
            Some(relay) => deps.with_rejection_audit_sink(Arc::new(relay)),
            None => deps,
        };
        let deps = match value("--cdi-spec") {
            Some(path) => {
                let text = read_text_capped(path, CDI_SPEC_MAX_INPUT_BYTES).expect("read the spec");
                let record = store
                    .get(&GetStateRequest::new(id.clone()))
                    .expect("get state");
                let devices = value("--cdi-devices").unwrap_or("0");
                let (mut spec, mut edits) = cdi_edits(&text, devices, record.bundle());
                if let Some(copies) = copies {
                    let rootfs = record.bundle().join("rootfs");
                    let hooks = interleave_copies(edits.hooks(), &rootfs, copies);
                    spec.devices
                        .iter_mut()
                        .for_each(|d| d.container_edits.hooks.clear());
                    spec.container_edits.hooks = hooks;
                    edits = aggregate(&spec, devices);
                }
                deps.with_cdi_plan_for_test(CdiStartPlan::from_edits(&edits).expect("CDI plan"))
            }
            None if args.iter().any(|a| a == "--no-hook") => deps,
            None => deps.with_pre_pivot_hook_for_test(Arc::new(HangingHook(orphan_token_arg()))),
        };
        let outcome = run_start(
            Box::new(deps),
            &store,
            &Arc::new(OpRecorder::new()),
            &StartRequest::new(id.clone()),
            &timeouts,
            &mut std::io::stdout(),
        );
        let code = match outcome {
            Ok(running) => {
                let restart = "on-failure:1".parse().expect("restart policy");
                run_supervised(store, id, running, restart, &timeouts, &StopToken::new())
            }
            Err(code) => code.get(),
        };
        // 構造化ログは常駐の書き手が出すため、終わる前に書き終わりを待つ。
        fandhe_container_supervisor::stderr_sink::flush_stderr(Duration::from_secs(5));
        std::process::exit(i32::from(code));
    }

    /// `FANDHE_CONTAINER_GPU_TEST_CDI_DEVICES` の値から空の要素を除く。1 件も残らなければ `PRECONDITION:` の `Err`。
    fn cuda_devices(value: &str) -> Result<String, String> {
        let names: Vec<&str> = value.split(',').filter(|n| !n.trim().is_empty()).collect();
        if names.is_empty() {
            return Err(format!(
                "PRECONDITION: FANDHE_CONTAINER_GPU_TEST_CDI_DEVICES names no device: {value:?}"
            ));
        }
        Ok(names.join(","))
    }

    fn aggregate(spec: &CdiSpec, devices: &str) -> AggregatedEdits {
        let names: Vec<&str> = devices.split(',').collect();
        aggregate_container_edits(spec, &names).expect("CDI edits")
    }

    /// CDI の spec を、本番の `resolve_for_start` と同じ順（解析 → usr-merge の検出 → 正規化 → 集計）で読む。
    fn cdi_edits(text: &str, devices: &str, bundle: &Path) -> (CdiSpec, AggregatedEdits) {
        let mut spec = parse_cdi_spec(text).expect("CDI spec");
        let layouts = usr_merge_layouts(Path::new("/"), bundle, None).expect("usr-merge layouts");
        normalize_cdi_spec_paths(&mut spec, &layouts);
        let edits = aggregate(&spec, devices);
        (spec, edits)
    }

    /// rootfs（`$1`）の構造を `$2` へ写す。`-x` で rootfs の上のマウント（/proc・CDI の bind）へは入らない。`/dev` は別の tmpfs だが
    /// hook が symlink を作る（`/dev/dri/by-path`）ので、ディレクトリと symlink だけを足す（デバイスは写さない）。
    const COPY_ROOTFS: &str = r#"set -e; cp -dRx --attributes-only "$1" "$2"; cd "$1"
find dev -xdev -type d -exec sh -c 'cd "$0" && mkdir -p "$@"' "$2" {} +
find dev -xdev -type l -exec cp -P --parents -t "$2" {} +"#;

    /// 最初の hook の前と各 hook の後に、rootfs の構造（ディレクトリと symlink。ファイルは空）を `<copies>/<番号>` へ写す hook を
    /// 挟む。本番の経路の hook の間の状態を、起動の後で層 B の検証器に見せるため（GPU-2・REPAIR-12）。
    fn interleave_copies(hooks: &[Hook], rootfs: &Path, copies: &Path) -> Vec<Hook> {
        let path = |p: PathBuf| p.into_os_string().into_string().expect("UTF-8");
        let copy = |n: usize| Hook {
            hook_name: "createContainer".to_owned(),
            path: "/bin/sh".to_owned(),
            args: ["sh", "-c", COPY_ROOTFS, "sh"]
                .map(str::to_owned)
                .into_iter()
                .chain([path(rootfs.into()), path(copies.join(n.to_string()))])
                .collect(),
            env: Default::default(),
            timeout: None,
        };
        let mut out = vec![copy(0)];
        for (i, hook) in hooks.iter().enumerate() {
            out.extend([hook.clone(), copy(i + 1)]);
        }
        out
    }

    /// 拒否される syscall 番号（アーキテクチャごとに別。流用しない）。kcmp は x86_64 = 312 / aarch64 = 272、
    /// mount は x86_64 = 165 / aarch64 = 40。aarch64 の値は CI の型検査でだけ確認され、実行はされない。
    #[cfg(target_arch = "x86_64")]
    const KCMP_NR: u32 = 312;
    #[cfg(target_arch = "aarch64")]
    const KCMP_NR: u32 = 272;
    #[cfg(target_arch = "x86_64")]
    const MOUNT_NR: u32 = 165;
    #[cfg(target_arch = "aarch64")]
    const MOUNT_NR: u32 = 40;

    /// コンテナ内で動くプローブ。`READY` を出して一定時間待ち、`PROBE_EXIT` で終わる。
    pub fn probe() {
        let mut out = std::io::stdout();
        // ERRNO 側の禁止 syscall(kcmp)を 1 回呼ぶ。本番の launcher は USER_NOTIF 版の filter を載せ、supervisor の応答ハブが
        // 記録して EPERM(1) で応答する(SEC-4・#2025)。出力はログ sink に捕捉され、親が errno を照合する。
        let errno = fandhe_container_core::exec::kcmp_self_errno_for_test();
        let _ = writeln!(out, "KCMP_ERRNO={}", errno.unwrap_or(0));
        let _ = writeln!(out, "READY");
        let _ = out.flush();
        std::thread::sleep(PROBE_LIFETIME);
        // LF なしの末尾。EOF で終わる行として捕捉され、書き手を経て記録先へ届くかを親が照合する（#4946）。
        let _ = write!(out, "{TAIL_NO_LF}");
        let _ = out.flush();
        std::process::exit(PROBE_EXIT);
    }

    /// プローブが終了直前に出す LF なしの末尾（#4946・SUP-7）。
    const TAIL_NO_LF: &str = "TAIL_NO_LF";

    /// `@container-logs` のコンテナ `id` のファイルにある末尾 `TAIL_NO_LF` の行数（`RotatingFileSink` の形式 `stdout <行>`）。
    fn tail_records(env: &Env, id: &str) -> usize {
        let want = format!("stdout {TAIL_NO_LF}");
        let logs = fandhe_container_supervisor::logs::container_log_dir(&env.root());
        std::fs::read_dir(&logs)
            .expect("log directory")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(id))
            .map(|e| {
                std::fs::read_to_string(e.path())
                    .map(|t| t.lines().filter(|l| *l == want).count())
                    .unwrap_or(0)
            })
            .sum()
    }

    /// CRI ログ（`--cri-log-path`）の置き場所を 0750 で作り、ログのパスを返す（親ディレクトリの検査を通すため）。
    fn cri_log_path(env: &Env) -> PathBuf {
        use std::os::unix::fs::DirBuilderExt as _;
        let dir = env.dir.join("cri");
        std::fs::DirBuilder::new()
            .mode(0o750)
            .create(&dir)
            .expect("cri log dir");
        dir.join("0.log")
    }

    /// CRI ログ（`<ts> <stream> <tag> <本文>`）にある stdout の末尾 `TAIL_NO_LF` の行数（CRI-2・#4946）。
    fn cri_tail_records(path: &Path) -> usize {
        std::fs::read_to_string(path)
            .expect("cri log")
            .lines()
            .filter(|l| {
                let f: Vec<&str> = l.splitn(4, ' ').collect();
                f.get(1) == Some(&"stdout") && f.get(3) == Some(&TAIL_NO_LF)
            })
            .count()
    }

    /// 出力先の書き手スレッドの comm。捕捉のスレッド `supervisor-log-stdout` 等は `supervisor-log-` になり一致しない
    /// （#4946・SUP-7）。
    const LOG_WRITER_COMM: &str = "supervisor-logw";
    /// 結果の 1 行を書くスレッド `supervisor-write` の comm（15 文字で切れる。#5749）。
    const REPORT_WRITER_COMM: &str = "supervisor-writ";

    /// supervisor（`systemd-run --scope` は exec で置き換わるため子の pid がそのまま supervisor）に `comm` のスレッドが
    /// `n` 本以上居ることを `limit` まで待つ。comm（15 文字）の完全一致で見る。
    fn wait_threads(supervisor_pid: u32, comm: &str, n: usize, limit: Duration) {
        let deadline = Instant::now() + limit;
        loop {
            let found = std::fs::read_dir(format!("/proc/{supervisor_pid}/task"))
                .map(|tasks| {
                    tasks
                        .flatten()
                        .filter(|t| {
                            std::fs::read_to_string(t.path().join("comm"))
                                .is_ok_and(|c| c.trim_end() == comm)
                        })
                        .count()
                })
                .unwrap_or(0);
            if found >= n {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{found} of {n} {comm} threads in supervisor pid {supervisor_pid} after {limit:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// euid の前提の分類（#2788・SEC-4・REPAIR-12。純関数で自己照合する）。
    #[derive(Debug, PartialEq)]
    enum EuidCheck {
        NonRoot,
        /// root で実行されている（rootful start は拒否されるため前提欠如。試験環境の問題）。
        Root,
        /// 判定不能。前提欠如とは断定しない（fail-closed）。
        Unknown,
    }

    /// `/proc/self/status` の内容から euid（`Uid:` の 2 列目）を分類する。
    fn classify_euid(status: Option<&str>) -> EuidCheck {
        let euid = status
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("Uid:")))
            .and_then(|v| v.split_whitespace().nth(1));
        match euid {
            Some("0") => EuidCheck::Root,
            Some(v) if v.parse::<u32>().is_ok() => EuidCheck::NonRoot,
            _ => EuidCheck::Unknown,
        }
    }

    /// 前提欠如の panic メッセージ（1 行目で前提欠如と回帰を判別できる）。
    fn precondition_message() -> String {
        "supervisor_bin_real: PRECONDITION FAILED (test environment, not a supervisor launch regression): \
         must run as a non-root user (euid=0); rootful start is refused (SEC-5).\n\
         hint: run it as an unprivileged user (see AGENTS.md supervisor_bin_real for the --no-run and systemd-run --user --scope steps)."
            .to_string()
    }

    pub fn self_check_precondition() {
        assert_eq!(
            classify_euid(Some("Uid:\t1000\t1000\t1000\t1000\n")),
            EuidCheck::NonRoot
        );
        assert_eq!(
            classify_euid(Some("Uid:\t1000\t0\t0\t0\n")),
            EuidCheck::Root
        );
        assert_eq!(classify_euid(Some("Name:\tx\n")), EuidCheck::Unknown);
        assert_eq!(classify_euid(Some("Uid:\t0\tx\n")), EuidCheck::Unknown);
        assert_eq!(classify_euid(None), EuidCheck::Unknown);
        assert_eq!(
            precondition_message().lines().next(),
            Some(
                "supervisor_bin_real: PRECONDITION FAILED (test environment, not a supervisor launch regression): must run as a non-root user (euid=0); rootful start is refused (SEC-5)."
            )
        );
    }

    /// [`read_capped`] の判定の照合（既定のテスト集合でも常に走る。REPAIR-5）。
    pub fn self_check_judgements() {
        const SIX_BYTES: &str = "/proc/sys/kernel/ostype";
        assert_eq!(read_capped(SIX_BYTES, 6).as_deref(), Ok(&b"Linux\n"[..]));
        assert!(read_capped(SIX_BYTES, 5).is_err(), "over the cap");
        assert!(read_capped("/dev/null", 5).is_err(), "not a regular file");
        assert_eq!(cuda_devices(",0,,1,").as_deref(), Ok("0,1"));
        for empty in ["", ",", " , "] {
            let e = cuda_devices(empty).expect_err("no device");
            assert!(e.starts_with("PRECONDITION: "), "{e}");
        }
    }

    fn status_field(path: &str, key: &str) -> Option<String> {
        std::fs::read_to_string(path)
            .ok()?
            .lines()
            .find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_string()))
    }

    /// 一時ディレクトリ（bundle と状態ルート。drop で削除）。
    struct Env {
        dir: PathBuf,
        store: Arc<dyn StateStore>,
    }

    /// コンテナ内で動かすプローブの種類。
    #[derive(Clone, Copy)]
    enum Probe {
        /// 約 2 秒後に終了コード 7 で自ら終わる（シナリオ A〜C）。
        Exit7,
        /// SIGTERM を待ち、ハンドラ経由で終了コード 43 で終わる（シナリオ D）。
        Term,
        /// `mount(2)` を 1 回試行して終了コード 7 で終わる（シナリオ E。ESC-03）。
        Mount,
        /// コンテナから見た rootfs を出して終了コード 0 で終わる（シナリオ N）。
        CdiRootfs,
        /// 孤児を作ってから終了コード 7 で終わる（シナリオ F・H。#4811）。
        Orphan,
        /// 孤児を作ってから SIGTERM を待つ（シナリオ G。#4811）。
        OrphanTerm,
        /// overlay の `/` を書き換えて終了コード 7 で終わる（シナリオ P。#5468）。
        OverlayRestart,
    }

    impl Env {
        fn new(tag: &str, with_proc: bool, probe: Probe) -> Self {
            Self::with_pod(tag, with_proc, probe, None)
        }

        /// `pod` があれば config の user・ipc・pid を pod の namespace への join（path つき）にする（#4811）。
        fn with_pod(tag: &str, with_proc: bool, probe: Probe, pod: Option<&Pod>) -> Self {
            Self::build(tag, with_proc, probe, pod, true)
        }

        /// pod の user・ipc だけを path つきで join し、pid は path なし（自分の新しい pid ns。#4819 の TARGET の対象と、
        /// TARGET で参加する側の config）にする。
        fn with_pod_user_ipc(tag: &str, probe: Probe, pod: &Pod) -> Self {
            Self::build(tag, true, probe, Some(pod), false)
        }

        /// `with_pod` の本体。`pid_path` が偽なら pid の entry に path を付けない。
        fn build(
            tag: &str,
            with_proc: bool,
            probe: Probe,
            pod: Option<&Pod>,
            pid_path: bool,
        ) -> Self {
            let dir = Self::scratch_dir(tag);
            let bundle = dir.join("bundle");
            Self::write_bundle(&bundle, with_proc, probe, pod, pid_path);
            let root = dir.join("state");
            std::fs::create_dir(&root).expect("create state root");
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                .expect("chmod state root");
            let store = open_default_store(Some(root)).expect("open the state store");
            Self { dir, store }
        }

        /// 一時ディレクトリ（`fandhe-supbinreal-<tag>-<pid>-<ns>`）を排他的に作る。
        fn scratch_dir(tag: &str) -> PathBuf {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let dir =
                super::scratch_root::scratch_root("fandhe-supbinreal-scratch", REPORT_TIMEOUT)
                    .join(format!(
                        "fandhe-supbinreal-{tag}-{}-{nanos}",
                        std::process::id()
                    ));
            std::fs::create_dir(&dir).expect("exclusively create the work dir");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod work dir");
            dir
        }

        /// 同じ状態ルートに 2 つ目以降の bundle（`<dir>/<name>`）を足す（#4819。TARGET の対象と参加する側は同じ状態ルートを使う）。
        fn add_bundle(&self, name: &str, probe: Probe, pod: &Pod) {
            Self::write_bundle(&self.dir.join(name), true, probe, Some(pod), false);
        }

        /// `<dir>/<bundle_name>` の bundle で create する。
        fn create_in(&self, id: &str, bundle_name: &str) {
            let req =
                CreateRequest::new(cid(id), self.dir.join(bundle_name)).expect("create request");
            create(self.store.as_ref(), &OpRecorder::new(), &req).expect("create");
        }

        /// rootfs と config.json を持つ bundle を作る。
        fn write_bundle(
            bundle: &Path,
            with_proc: bool,
            probe: Probe,
            pod: Option<&Pod>,
            pid_path: bool,
        ) {
            let probe_args = match probe {
                Probe::Exit7 => r#""/probe","--container-probe""#,
                Probe::Term => r#""/probe","--container-probe","--term-probe""#,
                Probe::Mount => r#""/probe","--container-probe","--mount-probe""#,
                Probe::CdiRootfs => r#""/probe","--container-probe","--cdi-rootfs-probe""#,
                Probe::OverlayRestart => {
                    r#""/probe","--container-probe","--overlay-restart-probe""#
                }
                Probe::Orphan => {
                    r#""/probe","--container-probe","--orphan-probe","--orphan-token","TOKEN""#
                }
                Probe::OrphanTerm => {
                    r#""/probe","--container-probe","--orphan-term-probe","--orphan-token","TOKEN""#
                }
            }
            .replace("TOKEN", run_token());
            let pid_entry = match (pod, pid_path) {
                (Some(p), true) => {
                    format!(r#"{{"type":"pid","path":"{}"}}"#, p.ns("pid_for_children"))
                }
                _ => r#"{"type":"pid"}"#.to_owned(),
            };
            let namespaces = match pod {
                None => r#"{"type":"pid"},{"type":"mount"},{"type":"uts"},{"type":"ipc"},{"type":"user"}"#
                    .to_owned(),
                Some(p) => format!(
                    r#"{pid_entry},{{"type":"mount"}},{{"type":"uts"}},{{"type":"ipc","path":"{}"}},{{"type":"user","path":"{}"}}"#,
                    p.ns("ipc"),
                    p.ns("user")
                ),
            };
            std::fs::create_dir(bundle).expect("create bundle");
            let proc_dir = if with_proc {
                super::rootfs::ProcDir::Create
            } else {
                super::rootfs::ProcDir::Omit
            };
            let ld = super::rootfs::make_rootfs(&bundle.join("rootfs"), proc_dir);
            let config = format!(
                r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs","readonly":false}},"hostname":"fandhe-supbin",
"process":{{"user":{{"uid":0,"gid":0}},"args":[{probe_args}],
"env":["PATH=/","TERM=dumb","LD_LIBRARY_PATH={ld}"],"cwd":"/"}},
"linux":{{"namespaces":[{namespaces}]}}}}"#
            );
            std::fs::write(bundle.join("config.json"), config).expect("write config.json");
        }

        fn root(&self) -> PathBuf {
            self.dir.join("state")
        }

        fn create(&self, id: &str) {
            let req = CreateRequest::new(cid(id), self.dir.join("bundle")).expect("create request");
            create(self.store.as_ref(), &OpRecorder::new(), &req).expect("create");
        }

        fn record(&self, id: &str) -> StateRecord {
            self.store
                .get(&GetStateRequest::new(cid(id)))
                .expect("get state")
        }
    }

    impl Drop for Env {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn cid(id: &str) -> ContainerId {
        ContainerId::new(id).expect("container id")
    }

    /// 起動中の supervisor（`systemd-run --user --scope` 経由。stdout が結果チャネルの pipe）。
    struct Supervisor {
        child: Child,
        report: mpsc::Receiver<Vec<u8>>,
        /// 報告を受けた時点の委譲 scope（[`delegated_scope`]）。supervisor が先に終わっても、残ったコンテナを止められるように持つ。
        scope: OnceCell<PathBuf>,
        /// 止めきれなかったときに残す作業場所（[`Env`]）。
        dir: PathBuf,
    }

    /// 照合の失敗で巻き戻るとき、委譲 scope の中（supervisor・コンテナ・補助の子）を止めて回収する（REPAIR-5・SUP-5）。
    /// `Env` より後に作るので、作業場所が消えるのは回収の後になる。正常な経路では各シナリオが終了を照合するので何もしない。
    /// 子の回収か scope が空になったことを確かめられなければ、生きているコンテナの作業場所を消さないよう、デストラクタを
    /// 走らせずに終了コード 1 で終わる。
    impl Drop for Supervisor {
        fn drop(&mut self) {
            if !std::thread::panicking() {
                return;
            }
            let scope = self.scope.take();
            let scope = scope.or_else(|| delegated_scope(self.child.id()));
            if let Some(scope) = &scope {
                let _ = std::fs::write(scope.join("cgroup.kill"), "1");
            }
            reap_bounded(&mut self.child, Duration::ZERO);
            let stopped = |child: &mut Child| {
                matches!(child.try_wait(), Ok(Some(_)))
                    && scope.as_ref().is_some_and(|scope| {
                        scope_is_empty(&std::fs::read_to_string(scope.join("cgroup.events")))
                    })
            };
            let deadline = Instant::now() + Duration::from_secs(10);
            while !stopped(&mut self.child) {
                if scope.is_none() || Instant::now() >= deadline {
                    eprintln!(
                        "supervisor_bin_real: could not confirm the stop after a failure: scope={scope:?} child={} leftover work dir: {}",
                        self.child.id(),
                        self.dir.display()
                    );
                    std::process::exit(1);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// `cgroup.events` の読み取り結果から、cgroup が空だと確かめられたか。消えた cgroup（`NotFound`・`ENODEV`）も空とし、
    /// ほかの読み取りエラーは空と見なさない。
    fn scope_is_empty(events: &std::io::Result<String>) -> bool {
        const ENODEV: i32 = 19;
        match events {
            Ok(text) => text.lines().any(|l| l == "populated 0"),
            Err(e) => e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(ENODEV),
        }
    }

    /// `pid` が居る systemd の scope の cgroup。まだ試験プロセスと同じ scope に居る（移る前の）ときは `None`。
    fn delegated_scope(pid: u32) -> Option<PathBuf> {
        let scope_of = |pid: &str| {
            let text = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
            let path = text.lines().find_map(|l| l.strip_prefix("0::/"))?;
            // 回収前の子の cgroup が先に消えると、末尾に ` (deleted)` が付く。
            let path = path.trim_end_matches(" (deleted)");
            let is_scope = |p: &&Path| p.extension().is_some_and(|e| e == "scope");
            Some(Path::new("/sys/fs/cgroup").join(Path::new(path).ancestors().find(is_scope)?))
        };
        scope_of(&pid.to_string()).filter(|s| scope_of("self").as_ref() != Some(s))
    }

    /// bin を非特権ユーザーに委譲された新しい cgroup スコープで起動する（CLI の契約と同じ argv・stdout は pipe）。
    fn spawn_supervisor(env: &Env, id: &str, restart: Option<&str>) -> Supervisor {
        spawn_supervisor_with(env, id, restart, &[])
    }

    /// [`spawn_supervisor`] に追加の argv（`<id>` の前に置くオプション。例: `--pid-target <ID>`）を足す版。
    fn spawn_supervisor_with(
        env: &Env,
        id: &str,
        restart: Option<&str>,
        extra: &[&str],
    ) -> Supervisor {
        spawn_reporting(env, &mut supervisor_command(env, id, restart, extra))
    }

    /// [`spawn_supervisor_with`] が起動するコマンド（stdin・stdout は未設定）。
    fn supervisor_command(env: &Env, id: &str, restart: Option<&str>, extra: &[&str]) -> Command {
        let mut cmd = Command::new("systemd-run");
        cmd.args(fandhe_container_supervisor::start_contract::USER_SCOPE_WRAPPER_ARGS)
            .arg(BIN)
            .arg("start")
            .arg("--root")
            .arg(env.root());
        if let Some(policy) = restart {
            cmd.args(["--restart", policy]);
        }
        cmd.args(extra).stderr(Stdio::inherit()).arg(id);
        cmd
    }

    /// 結果の 1 行を stdout に出す `cmd` を起動する（stderr は呼び出し側が決める）。
    fn spawn_reporting(env: &Env, cmd: &mut Command) -> Supervisor {
        let mut sup = spawn_unread(env, cmd.stdout(Stdio::piped()));
        let stdout = sup.child.stdout.take().expect("piped stdout");
        sup.report = read_report(stdout, 0);
        sup
    }

    /// `cmd` を起動する。結果の行はまだ読まない（呼び出し側が [`read_report`] の受け口を `report` へ入れる）。
    fn spawn_unread(env: &Env, cmd: &mut Command) -> Supervisor {
        let child = cmd
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn systemd-run (is `systemd-run --user` available?)");
        Supervisor {
            child,
            report: mpsc::channel().1,
            scope: OnceCell::new(),
            dir: env.dir.clone(),
        }
    }

    /// `stdout` の先頭 `skip` バイトを捨て、続く 1 行を別スレッドで読む（待つ側は `Supervisor::report` で期限を付ける）。
    fn read_report(stdout: impl Read + Send + 'static, skip: u64) -> mpsc::Receiver<Vec<u8>> {
        let (tx, report) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = Vec::new();
            let mut reader = std::io::BufReader::new(stdout);
            let _ = std::io::copy(&mut (&mut reader).take(skip), &mut std::io::sink());
            let _ = (&mut reader).take(LINE_MAX).read_until(b'\n', &mut line);
            let _ = tx.send(line);
        });
        report
    }

    impl Supervisor {
        /// 結果の 1 行を期限つきで待って復号する。
        fn report(&self) -> StartReport {
            let line = self
                .report
                .recv_timeout(REPORT_TIMEOUT)
                .unwrap_or_else(|e| {
                    let pid = self.child.id();
                    panic!("supervisor pid {pid} must report within {REPORT_TIMEOUT:?}: {e}")
                });
            if let Some(scope) = delegated_scope(self.child.id()) {
                let _ = self.scope.set(scope);
            }
            StartReport::decode(&line)
                .unwrap_or_else(|e| panic!("invalid report {line:?}: {}", e.message()))
        }

        /// bin の終了を期限つきで待ち、終了コードを返す（超過したら kill して失敗させる）。
        fn exit_code(&mut self) -> i32 {
            let deadline = Instant::now() + EXIT_TIMEOUT;
            loop {
                if let Some(status) = self.child.try_wait().expect("try_wait") {
                    return status.code().expect("exit code (not a signal)");
                }
                if Instant::now() >= deadline {
                    let killed = self.child.kill();
                    // 回収も有限期限まで try_wait で確かめる（kill の失敗・終了しない子で無期限に止まらない。REPAIR-5）。
                    let reap_until = Instant::now() + Duration::from_secs(10);
                    let mut reaped = false;
                    while Instant::now() < reap_until {
                        if matches!(self.child.try_wait(), Ok(Some(_))) {
                            reaped = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    panic!(
                        "supervisor pid {} did not exit within {EXIT_TIMEOUT:?} (kill: {killed:?}, reaped: {reaped})",
                        self.child.id()
                    );
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    /// `/proc` の全プロセスのうち、プローブ（`/probe --container-probe`）の数。
    fn probe_processes() -> usize {
        let Ok(dir) = std::fs::read_dir("/proc") else {
            return 0;
        };
        dir.flatten()
            .filter(|e| {
                std::fs::read(e.path().join("cmdline"))
                    .is_ok_and(|c| c.windows(17).any(|w| w == b"--container-probe"))
                    && e.file_name()
                        .to_str()
                        .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
            })
            // 自プロセス自体（`--container-probe` を引数に持たない）は除外される。
            .count()
    }

    /// プローブが消えるまで期限つきで待つ。
    fn no_probe_remains() -> bool {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if probe_processes() == 0 {
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        probe_processes() == 0
    }

    fn require_non_root() {
        let status = std::fs::read_to_string("/proc/self/status").ok();
        match classify_euid(status.as_deref()) {
            EuidCheck::NonRoot => {}
            EuidCheck::Root => panic!("{}", precondition_message()),
            EuidCheck::Unknown => {
                panic!("supervisor_bin_real: could not determine euid from /proc/self/status")
            }
        }
    }

    pub fn run() {
        // 一時領域の親ディレクトリ（tmpfiles の掃除と flock 競合の回避）を panic でも消す（#2887）。
        let _scratch_cleanup = super::scratch_root::ScratchRootCleanup;
        require_non_root();
        scenario_a_start_monitor_record();
        scenario_b_failed_start_leaves_nothing();
        scenario_c_restart_relaunch_succeeds();
        scenario_d_sigterm_stop_delete();
        scenario_e_esc03_mount_via_hub();
        scenario_f_pid_shared_natural_exit();
        scenario_g_pid_shared_stop();
        scenario_h_pid_shared_kill_all_failure();
        scenario_i_pid_target();
        scenario_j_restart_under_init();
        scenario_k_orphan_continues_then_terminates();
        scenario_l_startup_scan_terminates_orphan();
        scenario_m_pid_shared_failed_start();
        scenario_n_cdi_on_read_only_rootfs();
        scenario_o_cuda_trial_with_stand_ins();
        scenario_p_overlay_restart();
        scenario_q_start_ok_at_process_limit();
        println!(
            "supervisor_bin_real: the CUDA workload was NOT run on a GPU (pass --cuda-workload on a machine with an NVIDIA GPU)"
        );
        println!(
            "supervisor_bin_real: start reported OK, NSpid ends with 1, monitor recorded Stopped({PROBE_EXIT}), logs captured, seccomp denial recorded once; failed start left no process; restart relaunched on the calling thread with restart_count 1 and both launches captured and audited; SIGTERM via the control channel recorded Stopped({TERM_HANDLER_EXIT}) and the stopped container was deleted; ESC-03 mount denied via the SeccompNotifyHub and recorded once"
        );
    }

    /// ホストの実効 uid・gid（`/proc/self/status`）。
    fn host_ids() -> (u32, u32) {
        let field = |key: &str| -> u32 {
            status_field("/proc/self/status", key)
                .and_then(|v| v.split_whitespace().nth(1).map(str::to_owned))
                .and_then(|v| v.parse().ok())
                .unwrap_or_else(|| panic!("cannot read {key} of this process"))
        };
        (field("Uid:"), field("Gid:"))
    }

    /// `/etc/subuid` 形式のファイルから、名前か数値 uid が一致する行の (start, count) を集める（試験側の独立実装）。
    fn owner_ranges(path: &str, name: Option<&str>, uid: u32) -> Vec<(u64, u64)> {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Vec::new();
        };
        text.lines()
            .filter_map(|l| {
                let mut f = l.trim().split(':');
                let who = f.next()?;
                if Some(who) != name && who != uid.to_string() {
                    return None;
                }
                Some((f.next()?.parse().ok()?, f.next()?.parse().ok()?))
            })
            .collect()
    }

    /// 起動した PID 1 の `uid_map`・`gid_map` が supervisor の選択規則どおりか照合する（CORE-6・SEC-5・#2243）。
    /// subuid / subgid の両方に自分の行があれば「0 → 実効 ID × 1」と範囲の連結、どちらも無ければ 1 対 1 の 1 行。
    /// `FANDHE_CONTAINER_TEST_ID_HELPER=1` のときは範囲写像を必須にする（設定や uidmap が無ければ失敗）。
    fn verify_id_mapping(pid: u32) {
        let (uid, gid) = host_ids();
        let name = std::fs::read_to_string("/etc/passwd").ok().and_then(|t| {
            t.lines().find_map(|l| {
                let f: Vec<&str> = l.split(':').collect();
                (f.get(2).and_then(|u| u.parse::<u32>().ok()) == Some(uid))
                    .then(|| f.first().map(|n| (*n).to_owned()))
                    .flatten()
            })
        });
        let su = owner_ranges("/etc/subuid", name.as_deref(), uid);
        let sg = owner_ranges("/etc/subgid", name.as_deref(), uid);
        let subordinate = !su.is_empty() && !sg.is_empty();
        if std::env::var("FANDHE_CONTAINER_TEST_ID_HELPER").as_deref() == Ok("1") {
            assert!(
                subordinate,
                "FANDHE_CONTAINER_TEST_ID_HELPER=1 needs subuid and subgid rows for this user"
            );
        }
        let read = |file: &str| -> Vec<(u64, u64, u64)> {
            std::fs::read_to_string(format!("/proc/{pid}/{file}"))
                .unwrap_or_else(|e| panic!("cannot read {file}: {e}"))
                .lines()
                .map(|l| {
                    let n: Vec<u64> = l.split_whitespace().map(|x| x.parse().unwrap()).collect();
                    (n[0], n[1], n[2])
                })
                .collect()
        };
        for (file, host, ranges) in [("uid_map", uid, &su), ("gid_map", gid, &sg)] {
            let map = read(file);
            if subordinate {
                // 期待する全行: (0, 実効 ID, 1) の後に、設定の範囲を順に container id 1.. へ連結（rootless_mapping と同じ規則）。
                let mut want = vec![(0u64, u64::from(host), 1u64)];
                let mut next = 1u64;
                for &(start, count) in ranges.iter() {
                    want.push((next, start, count));
                    next += count;
                }
                assert_eq!(map, want, "{file}: every extent (container, host, count)");
            } else {
                assert_eq!(
                    map,
                    vec![(0, u64::from(host), 1)],
                    "{file}: single id mapping"
                );
            }
        }
        println!(
            "supervisor_bin_real: id mapping verified (model={}, uid extents={}, gid extents={})",
            if subordinate { "subordinate" } else { "single" },
            read("uid_map").len(),
            read("gid_map").len()
        );
    }

    /// シナリオ A: 起動 → 報告 → 監視 → Stopped の記録。
    ///
    /// 照合項目: 起動直後、PID 1 の `uid_map`・`gid_map` が選択規則（subuid / subgid の自分の行が両方あれば範囲写像、無ければ 1 対 1。
    /// CORE-6・SEC-5・#2243）どおりであること。成功行の前に `id mapping verified (model=...)` を出す。
    /// `FANDHE_CONTAINER_TEST_ID_HELPER=1` では範囲写像を必須にする（設定・`uidmap` が無ければ失敗）。
    /// bin が `FCSUP1 OK <pid>` を報告し、状態が Running（pid 一致）で、ホストの `/proc/<pid>/status` の `NSpid` 末尾が 1。
    /// プローブの終了を `monitor` が回収して状態が Stopped（終了コード 7）になり、bin が終了コード 0 で終わり、`/proc/<pid>` が
    /// 消え、コンテナの出力（`READY`）がログ sink のファイルに残る。`@container-logs` と CRI ログ（`--cri-log-path`）の書き手
    /// スレッド（`supervisor-logw`）が 2 本稼働中の supervisor に居て、LF なしの末尾 `TAIL_NO_LF` が書き手を経て終了時の最終停止で
    /// 両方のファイルへ 1 行ずつ届く（SUP-7・CRI-2・REPAIR-5・#4946）。
    ///
    /// あわせて seccomp の通知経路を照合する（SEC-4・REPAIR-5・#2025）: プローブが呼んだ `kcmp` が `EPERM`（ログ sink の
    /// `KCMP_ERRNO=1`）で返り、`<状態ルート>/@audit.log` に seccomp 層の行がちょうど 1 行（syscall 番号・arch・pid=1・コンテナ ID）
    /// 届く。成功行の前に `seccomp denial returned EPERM and left exactly 1 record in @audit.log` を出す。
    fn scenario_a_start_monitor_record() {
        let env = Env::new("a", true, Probe::Exit7);
        let id = format!("sba{}", std::process::id());
        env.create(&id);
        let cri = cri_log_path(&env);
        let mut sup =
            spawn_supervisor_with(&env, &id, None, &["--cri-log-path", cri.to_str().unwrap()]);
        let pid = match sup.report() {
            StartReport::Started { pid } => pid,
            other => panic!("expected OK, got {other:?}"),
        };
        let running = env.record(&id);
        assert_eq!(running.status().state(), ContainerState::Running);
        assert_eq!(running.status().pid(), Some(pid));
        assert!(running.cgroup().is_some(), "the cgroup scope is recorded");
        let nspid = status_field(&format!("/proc/{pid}/status"), "NSpid:").expect("host NSpid");
        let parts: Vec<&str> = nspid.split_whitespace().collect();
        assert_eq!(parts.len(), 2, "NSpid must have two levels: {nspid:?}");
        assert_eq!(parts.first().copied(), Some(pid.to_string().as_str()));
        assert_eq!(parts.last().copied(), Some("1"));
        verify_id_mapping(pid.get());
        // `@container-logs` と CRI ログの 2 つの出力先に書き手が 1 本ずつ居る。
        wait_threads(sup.child.id(), LOG_WRITER_COMM, 2, PROBE_LIFETIME);

        assert_eq!(sup.exit_code(), 0, "monitor must finish cleanly");
        let stopped = env.record(&id);
        assert_eq!(stopped.status().state(), ContainerState::Stopped);
        assert_eq!(stopped.status().exit_code(), Some(PROBE_EXIT));
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the container process must be reaped"
        );
        assert!(no_probe_remains(), "no probe process may remain");
        // コンテナの出力が捕捉されてログ sink のファイルに残る（SUP-7）。
        let logs = fandhe_container_supervisor::logs::container_log_dir(&env.root());
        let captured = std::fs::read_dir(&logs)
            .expect("log directory")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(&id))
            .any(|e| {
                std::fs::read_to_string(e.path())
                    .is_ok_and(|t| t.lines().any(|l| l.contains("READY")))
            });
        assert!(captured, "READY must be captured in the log sink");
        // 末尾は書き手を経て、終了時の最終停止で書き切られる（#4946）。
        assert_eq!(
            tail_records(&env, &id),
            1,
            "the tail without LF must reach the log file"
        );
        assert_eq!(cri_tail_records(&cri), 1, "the tail must reach the CRI log");
        verify_seccomp_audit(&env, &id, "KCMP_ERRNO=1", KCMP_NR, "kcmp");
        println!("supervisor_bin_real: scenario=A ok pid={pid} nspid={nspid:?}");
    }

    /// seccomp の拒否の end-to-end(SEC-4・REPAIR-5・#2025): プローブが呼んだ `kcmp` が EPERM(1) で返り(ログ sink の
    /// `KCMP_ERRNO=1`)、`<状態ルート>/@audit.log` に seccomp 層の行がちょうど 1 行(コンテナ ID つき・pid はコンテナ内の 1)
    /// 届くことを具体値で照合する。
    /// `errno_marker` はプローブが出す EPERM の印、`nr` は拒否された syscall 番号、`label` は成功行に出す syscall 名。
    fn verify_seccomp_audit(env: &Env, id: &str, errno_marker: &str, nr: u32, label: &str) {
        let logs = fandhe_container_supervisor::logs::container_log_dir(&env.root());
        let denied = std::fs::read_dir(&logs)
            .expect("log directory")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(id))
            .any(|e| {
                std::fs::read_to_string(e.path())
                    .is_ok_and(|t| t.lines().any(|l| l.contains(errno_marker)))
            });
        assert!(
            denied,
            "the denied {label} must return EPERM ({errno_marker} in the log sink)"
        );
        let audit = std::fs::read_to_string(env.root().join("@audit.log")).unwrap_or_default();
        let lines: Vec<&str> = audit
            .lines()
            .filter(|l| l.contains("\"layer\":\"seccomp\""))
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "exactly one seccomp record expected: {audit:?}"
        );
        let line = lines.first().copied().unwrap_or_default();
        #[cfg(target_arch = "x86_64")]
        let arch = 0xC000_003Eu32;
        #[cfg(target_arch = "aarch64")]
        let arch = 0xC000_00B7u32;
        for needle in [
            format!("\"syscall\":{nr}"),
            format!("\"arch\":{arch}"),
            "\"pid\":1,".to_string(),
            format!("\"container_id\":\"{id}\""),
        ] {
            assert!(line.contains(&needle), "{needle} missing: {line}");
        }
        if label == "kcmp" {
            println!(
                "supervisor_bin_real: seccomp denial returned EPERM and left exactly 1 record in @audit.log"
            );
        } else {
            println!(
                "supervisor_bin_real: ESC-03 {label} denied with EPERM via the supervisor SeccompNotifyHub and left exactly 1 record in @audit.log"
            );
        }
    }

    /// シナリオ B: pre-pivot 段の失敗で、子を残さず、Created のまま、作った cgroup を消す（A6）。
    ///
    /// rootfs から `proc/` を除いて pre-pivot 段で失敗させ、報告が ERR・bin の終了コードが非 0・状態が Created（pid なし）・
    /// 作った cgroup が消え・プローブのプロセスが残らないことを照合する。
    fn scenario_b_failed_start_leaves_nothing() {
        let env = Env::new("b", false, Probe::Exit7);
        let id = format!("sbb{}", std::process::id());
        env.create(&id);
        let mut sup = spawn_supervisor(&env, &id, None);
        let (code, exit_code) = match sup.report() {
            StartReport::Failed {
                code, exit_code, ..
            } => (code, exit_code),
            other => panic!("expected ERR, got {other:?}"),
        };
        let bin_exit = sup.exit_code();
        assert_ne!(bin_exit, 0);
        assert_eq!(bin_exit, i32::from(exit_code.get()));
        assert_ne!(code, ErrorCode::Unimplemented, "must reach the launcher");
        let rec = env.record(&id);
        assert_eq!(rec.status().state(), ContainerState::Created);
        assert!(rec.status().pid().is_none());
        assert!(no_probe_remains(), "no probe process may remain");
        // 作った cgroup は消えている（スコープの記録は残るが、`fc-<id>@...` のディレクトリは無い）。
        let placement = rec.cgroup().expect("the scope stays recorded");
        let scope_dir = PathBuf::from("/sys/fs/cgroup")
            .join(placement.scope().as_str().trim_start_matches('/'));
        let leftover = container_cgroup_leftover(&scope_dir, &id);
        assert!(!leftover, "the container cgroup must be removed");
        // pid を共有しない起動の後始末は kill-all を通さない（#5573 の対照）。
        assert_eq!(kill_all_lines(&env, &id), Vec::<String>::new());
        println!("supervisor_bin_real: scenario=B ok code={}", code.as_str());
    }

    /// シナリオ C: restart の再 launch が本番 launcher で成り立つ(SUP-3・CORE-1・SUP-7・SEC-4・#2043)。
    ///
    /// `--restart on-failure:1` でプローブが終了コード 7 で終わると、supervisor は stderr・制御チャネル・捕捉・seccomp 通知の
    /// 常駐スレッドを止めて監視ループのスレッドで直接再 launch する。`restart_count` が 1 に進み、新しい pid で Running に戻り、
    /// 2 回目の終了(上限)で Stopped(7)・bin の終了コード 0 で終わる。ログ sink に READY が 2 回、`@audit.log` に seccomp の
    /// 行がちょうど 2 行(各起動の listener がハブへ渡り直っている)届く。書き手は再 launch の前に止まり（`Threads: 1` の確認を
    /// 通る）、後に再開して、各起動の末尾 `TAIL_NO_LF` が `@container-logs` と CRI ログのそれぞれにちょうど 2 行届く（#4946）。
    fn scenario_c_restart_relaunch_succeeds() {
        let env = Env::new("c", true, Probe::Exit7);
        let id = format!("sbc{}", std::process::id());
        env.create(&id);
        let cri = cri_log_path(&env);
        let mut sup = spawn_supervisor_with(
            &env,
            &id,
            Some("on-failure:1"),
            &["--cri-log-path", cri.to_str().unwrap()],
        );
        let first_pid = match sup.report() {
            StartReport::Started { pid } => pid,
            other => panic!("expected OK, got {other:?}"),
        };
        // 再 launch の後の Running(restart_count = 1・別の pid)を期限つきで待つ。
        let deadline = Instant::now() + Duration::from_secs(30);
        let relaunched_pid = loop {
            let rec = env.record(&id);
            if rec.restart_count() == 1
                && rec.status().state() == ContainerState::Running
                && let Some(pid) = rec.status().pid()
            {
                break pid;
            }
            assert!(
                Instant::now() < deadline,
                "the restart did not reach Running with restart_count 1: {:?}",
                rec.status()
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_ne!(
            relaunched_pid, first_pid,
            "the relaunch must create a new process"
        );
        // 上限(1 回)に達しているので、2 回目の終了で再起動せずに終わる。
        assert_eq!(
            sup.exit_code(),
            0,
            "the supervisor must finish cleanly after the restart limit"
        );
        let rec = env.record(&id);
        assert_eq!(rec.status().state(), ContainerState::Stopped);
        assert_eq!(rec.status().exit_code(), Some(PROBE_EXIT));
        assert_eq!(rec.restart_count(), 1);
        for pid in [first_pid, relaunched_pid] {
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "pid {pid} must be reaped"
            );
        }
        assert!(no_probe_remains(), "no probe process may remain");
        // 再起動をまたいで、両方の起動の出力が同じログ sink に残る(SUP-7)。
        let logs = fandhe_container_supervisor::logs::container_log_dir(&env.root());
        let ready_lines: usize = std::fs::read_dir(&logs)
            .expect("log directory")
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(&id))
            .map(|e| {
                std::fs::read_to_string(e.path())
                    .map(|t| t.lines().filter(|l| l.contains("READY")).count())
                    .unwrap_or(0)
            })
            .sum();
        assert_eq!(ready_lines, 2, "READY must be captured once per launch");
        // 書き手は再 launch の前に止まり、後に再開して、各起動の末尾を書く（#4946）。
        assert_eq!(
            tail_records(&env, &id),
            2,
            "the tail must be written once per launch"
        );
        assert_eq!(
            cri_tail_records(&cri),
            2,
            "the CRI log must get the tail once per launch"
        );
        // seccomp の通知は各起動の listener で応答され、拒否が 2 行届く(SEC-4)。
        let audit = std::fs::read_to_string(env.root().join("@audit.log")).unwrap_or_default();
        let seccomp_lines = audit
            .lines()
            .filter(|l| l.contains("\"layer\":\"seccomp\""))
            .count();
        assert_eq!(seccomp_lines, 2, "one seccomp record per launch: {audit:?}");
        println!(
            "supervisor_bin_real: scenario=C ok first_pid={first_pid} relaunched_pid={relaunched_pid}"
        );
    }

    /// シナリオ P: overlay の rootfs のコンテナを `--restart on-failure:1` で再 launch する（SUP-3・OCI-2・SEC-1・#5468）。
    ///
    /// - `restart_count` が 1 に進み、上限で Stopped(7)・bin の終了コード 0 で終わる（再 launch の拒否・失敗なら 0 のまま）
    /// - 2 回の起動の書き込みが同じ upper に順に残る。lower のハードリンクの組と、消したファイルは変わらない
    /// - 終わった後、bundle の所有ロックは残らない
    fn scenario_p_overlay_restart() {
        let env = Env::new("p", true, Probe::OverlayRestart);
        let id = format!("sbp{}", std::process::id());
        let bundle = env.dir.join("bundle");
        let lower = env.dir.join("lower");
        std::fs::rename(bundle.join("rootfs"), &lower).expect("move the rootfs to lower");
        for dir in ["rootfs", "ov/upper", "ov/work"] {
            std::fs::create_dir_all(bundle.join(dir)).expect("create the bundle layers");
        }
        std::fs::write(lower.join(OV_LINK_A), OV_FROM_LOWER).expect("write lower");
        std::fs::hard_link(lower.join(OV_LINK_A), lower.join(OV_LINK_B)).expect("link lower");
        std::fs::write(lower.join(OV_GONE), OV_FROM_LOWER).expect("write lower");
        let overlay = RootfsOverlayRecord::new(lower.clone(), "ov/upper".into(), "ov/work".into())
            .expect("overlay record");
        let created =
            CreateStateRequest::new(ContainerStatus::created(cid(&id), None), bundle.clone())
                .expect("state request")
                .with_rootfs_overlay(overlay);
        env.store.create(&created).expect("create state");

        let mut sup = spawn_supervisor(&env, &id, Some("on-failure:1"));
        let report = sup.report();
        assert!(matches!(report, StartReport::Started { .. }), "{report:?}");
        let exit_code = sup.exit_code();
        // カーネルが作る `work/work`（モード 0）を開け、照合で落ちても `Env` の削除を通す。
        let _ = std::fs::set_permissions(
            bundle.join("ov/work/work"),
            std::fs::Permissions::from_mode(0o700),
        );
        let rec = env.record(&id);
        assert_eq!(
            (
                exit_code,
                rec.restart_count(),
                rec.status().state(),
                rec.status().exit_code()
            ),
            (0, 1, ContainerState::Stopped, Some(PROBE_EXIT))
        );
        let read =
            |p: PathBuf| std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"));
        assert_eq!(
            read(bundle.join("ov/upper").join(OV_LINK_A)),
            format!("{OV_FROM_LOWER}removed\nabsent\n"),
            "both launches must write to the same upper"
        );
        for name in [OV_LINK_A, OV_LINK_B, OV_GONE] {
            assert_eq!(
                read(lower.join(name)),
                OV_FROM_LOWER,
                "lower must not change"
            );
        }
        std::fs::File::open(&bundle)
            .expect("open the bundle")
            .try_lock()
            .expect("the bundle lock must be released");
        assert!(no_probe_remains(), "no probe process may remain");
        println!(
            "supervisor_bin_real: scenario=P ok overlay relaunched on the same upper, lower unchanged, bundle unlocked"
        );
    }

    /// 空き容量の無い pipe の両端と、詰めたバイト数。
    ///
    /// 詰めるときだけ別に開いた書き込み端を non-blocking で使い、返す書き込み端は blocking のまま渡す（#5749）。
    fn full_pipe() -> (std::io::PipeReader, std::io::PipeWriter, u64) {
        use std::os::fd::AsRawFd as _;
        let (reader, writer) = std::io::pipe().expect("pipe");
        let mut filler = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(format!("/proc/self/fd/{}", writer.as_raw_fd()))
            .expect("reopen the pipe");
        let mut filled = 0;
        loop {
            match filler.write(&[b'x'; 4096]) {
                Ok(n) => filled += n as u64,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("fill the pipe after {filled} bytes: {e}"),
            }
        }
        (reader, writer, filled)
    }

    /// シナリオ Q（SUP-1・SEC-4・REPAIR-5・#5749）: launch の後にプロセス数の上限へ達しても start は成功を報告し、
    /// 出力の捕捉を始められない supervisor がコンテナを回収して `Stopped` を記録し、非 0 で終わる。
    ///
    /// 満杯の pipe で結果の書き込みを止め、その間に上限を下げてから読み出すので、監視の準備は必ず上限の下で始まる。
    /// 止めておけるのは supervisor の `REPORT_WRITE_DEADLINE`（5 秒）まで。遅れれば監視に入り、終了の待ちで失敗する。
    /// 上限は supervisor の 1 プロセスだけに掛かり、終了とともに消えるため戻さない（コンテナは下げる前に作られている）。
    fn scenario_q_start_ok_at_process_limit() {
        super::nproc_limit::require_not_exempt();
        super::nproc_limit::require_prlimit();
        let env = Env::new("q", true, Probe::Term);
        let id = format!("sbq{}", std::process::id());
        env.create(&id);
        let (reader, writer, filled) = full_pipe();
        // `Command` の一時値はこの文の終わりで消え、書き込み端は supervisor だけに残る。
        let mut sup = spawn_unread(
            &env,
            supervisor_command(&env, &id, None, &[]).stdout(writer),
        );
        let sup_pid = sup.child.id();
        wait_threads(sup_pid, REPORT_WRITER_COMM, 1, REPORT_TIMEOUT);
        let blocked = Instant::now();
        // 報告の後は supervisor がすぐ終わり得るため、scope は止まっている間に控える。
        let scope = delegated_scope(sup_pid)
            .unwrap_or_else(|| panic!("supervisor pid {sup_pid} must run in its own scope"));
        let _ = sup.scope.set(scope.clone());
        run_bounded(
            &mut super::nproc_limit::lower_nproc(sup_pid),
            Duration::from_secs(10),
        );
        sup.report = read_report(reader, filled);
        let report = sup.report();
        let StartReport::Started { pid } = report else {
            panic!(
                "supervisor pid {sup_pid}: expected OK {:?} after the report was blocked, got {report:?}",
                blocked.elapsed()
            )
        };
        let exit_code = sup.exit_code();
        let at = || {
            let waited = blocked.elapsed();
            format!(
                "supervisor pid {sup_pid}, container pid {pid}, {waited:?} after the report was blocked"
            )
        };
        assert_ne!(exit_code, 0, "the supervisor must fail: {}", at());
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the container process must be reaped: {}",
            at()
        );
        assert!(no_probe_remains(), "no probe process may remain: {}", at());
        let events = || std::fs::read_to_string(scope.join("cgroup.events"));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !scope_is_empty(&events()) {
            assert!(
                Instant::now() < deadline,
                "the scope must be empty: {:?}: {}",
                events(),
                at()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        // 終了コードなし = supervisor による回収。プローブの SIGTERM のハンドラ（43）でも寿命切れ（8）でもない。
        let rec = env.record(&id);
        assert_eq!(
            (
                rec.status().state(),
                rec.status().exit_code(),
                rec.supervisor_pid()
            ),
            (ContainerState::Stopped, None, None),
            "{}",
            at()
        );
        println!(
            "supervisor_bin_real: scenario=Q ok (process limit: start reported OK, then the supervisor reclaimed the container, recorded Stopped and exited non-zero)"
        );
    }

    /// delete の補助役の結果。
    struct DeleteOutcome {
        exit_code: i32,
        /// `DELETE_RESULT` 行の値（`OK` かエラーコード）。
        result: String,
    }

    /// 同じ実行ファイルを `--delete-helper` で、supervisor と同じ委譲 scope の包みの中で動かす。出力の読み取りは行長の
    /// 上限つき、終了待ちは期限つきで、超過したら kill して回収し失敗にする（REPAIR-5）。
    fn run_delete_helper(env: &Env, id: &str) -> DeleteOutcome {
        let exe = std::env::current_exe().expect("current_exe");
        let mut child = Command::new("systemd-run")
            .args(fandhe_container_supervisor::start_contract::USER_SCOPE_WRAPPER_ARGS)
            .arg(exe)
            .arg("--delete-helper")
            .arg("--root")
            .arg(env.root())
            .arg(id)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("spawn the delete helper (is `systemd-run --user` available?)");
        let stdout = child.stdout.take().expect("piped stdout");
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut line = Vec::new();
            let mut reader = std::io::BufReader::new(stdout);
            let _ = (&mut reader).take(LINE_MAX).read_until(b'\n', &mut line);
            let _ = tx.send(line);
        });
        let deadline = Instant::now() + EXIT_TIMEOUT;
        let exit_code = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                break status.code().expect("exit code (not a signal)");
            }
            if Instant::now() >= deadline {
                let killed = child.kill();
                // 回収も有限期限まで try_wait で確かめる（kill の失敗・終了しない子で無期限に止まらない。REPAIR-5）。
                let reap_until = Instant::now() + Duration::from_secs(10);
                let mut reaped = false;
                while Instant::now() < reap_until {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        reaped = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                panic!(
                    "the delete helper did not exit within the deadline (kill: {killed:?}, reaped: {reaped})"
                );
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let line = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the delete helper must print its result line");
        let text = String::from_utf8_lossy(&line);
        let result = text
            .trim()
            .strip_prefix("DELETE_RESULT ")
            .unwrap_or_else(|| panic!("unexpected delete helper output: {text:?}"))
            .to_string();
        DeleteOutcome { exit_code, result }
    }

    /// ホストの `/proc/<pid>/status` の `SigCgt` に SIGTERM のビットが立つまで期限つきで待つ（ハンドラ登録前に送ると
    /// PID 1 では黙って捨てられる）。起動の OK 報告は制御ソケットの bind より前に出るが、`ControlSignaler` が
    /// `ENOENT`・`ECONNREFUSED` を短時間再試行するうえ、この待ちが先に入るので送信は bind 後になる。
    fn wait_sigterm_handler(pid: u32) {
        let deadline = Instant::now() + HANDLER_WAIT;
        while Instant::now() < deadline {
            let caught = status_field(&format!("/proc/{pid}/status"), "SigCgt:")
                .and_then(|v| u64::from_str_radix(&v, 16).ok())
                .unwrap_or(0);
            if caught & SIGTERM_CAUGHT_BIT != 0 {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("the probe did not install its SIGTERM handler within the deadline");
    }

    /// シナリオ D: 制御チャネルの SIGTERM の配送 → monitor が Stopped を記録 → 停止後の delete の成功（SUP-4・#2392）。
    ///
    /// SUP-1・CORE-2・OCI-6 も照合する。Running の間の delete は FAILED_PRECONDITION で拒否され記録が残る。プローブの SIGTERM
    /// ハンドラ登録を待ってから、CLI `stop` と同じ `ControlSignaler::for_stop` 経由で core の `kill`（SIGTERM）を送る。monitor が
    /// Stopped を記録し、終了コードはハンドラの 43（寿命切れの 8・`Signaled(15)` の 143・SIGKILL の 137 ではない）。bin は終了
    /// コード 0 で終わり、プロセスが残らない。その後の delete は補助役（本番の remover）で成功し、状態が消え、2 回目は NOT_FOUND に
    /// なる。
    fn scenario_d_sigterm_stop_delete() {
        let env = Env::new("d", true, Probe::Term);
        let id = format!("sbd{}", std::process::id());
        env.create(&id);
        let mut sup = spawn_supervisor(&env, &id, None);
        let pid = match sup.report() {
            StartReport::Started { pid } => pid,
            other => panic!("expected OK, got {other:?}"),
        };
        let running = env.record(&id);
        assert_eq!(running.status().state(), ContainerState::Running);
        assert_eq!(running.status().pid(), Some(pid));
        let placement = running
            .cgroup()
            .expect("the cgroup scope is recorded")
            .clone();

        // 停止前の delete は状態の判定で拒否され（cgroup に触れる前）、記録は Running のまま残る（OCI-6）。
        let early = run_delete_helper(&env, &id);
        assert_eq!(
            early.result, "FAILED_PRECONDITION",
            "delete of a running container"
        );
        assert_eq!(
            early.exit_code,
            i32::from(exit_code_for(ErrorCode::FailedPrecondition).get())
        );
        assert_eq!(env.record(&id).status().state(), ContainerState::Running);

        // CLI `stop` と同じ経路: for_stop の signaler で core の kill（SIGTERM）を制御チャネルへ送る。
        wait_sigterm_handler(pid.get());
        let signaler: Arc<dyn ProcessSignaler> = Arc::new(ControlSignaler::for_stop(env.root()));
        let killed = kill(
            env.store.as_ref(),
            &OpRecorder::new(),
            &signaler,
            &KillRequest::new(cid(&id), Signal::SIGTERM),
            &KillTimeout::default(),
        )
        .unwrap_or_else(|e| panic!("kill(SIGTERM) via the control channel failed: {e:?}"));
        // kill は状態を更新しない契約。照合した時点の状態は Running で pid が一致する。
        assert_eq!(killed.state(), ContainerState::Running);
        assert_eq!(killed.pid(), Some(pid));

        assert_eq!(sup.exit_code(), 0, "monitor must finish cleanly");
        let stopped = env.record(&id);
        assert_eq!(stopped.status().state(), ContainerState::Stopped);
        assert_eq!(
            stopped.status().exit_code(),
            Some(TERM_HANDLER_EXIT),
            "must stop through the SIGTERM handler (not lifetime expiry 8, Signaled(15) 143 or SIGKILL 137)"
        );
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the container process must be reaped"
        );
        assert!(no_probe_remains(), "no probe process may remain");
        println!(
            "supervisor_bin_real: SIGTERM delivered via the control channel, monitor recorded Stopped({TERM_HANDLER_EXIT})"
        );

        // 停止後の delete: 本番の remover（委譲 scope の中の `DelegatedCgroup`）で成功し、状態が消え、2 回目は NOT_FOUND。
        let deleted = run_delete_helper(&env, &id);
        assert_eq!(deleted.result, "OK", "delete of the stopped container");
        assert_eq!(deleted.exit_code, 0);
        let gone = env.store.get(&GetStateRequest::new(cid(&id)));
        assert!(
            matches!(gone, Err(ref e) if e.code() == ErrorCode::NotFound),
            "the state record must be gone: {gone:?}"
        );
        let again = run_delete_helper(&env, &id);
        assert_eq!(again.result, "NOT_FOUND", "second delete");
        let scope_dir = PathBuf::from("/sys/fs/cgroup")
            .join(placement.scope().as_str().trim_start_matches('/'));
        let leftover = container_cgroup_leftover(&scope_dir, &id);
        assert!(!leftover, "the container cgroup must be removed");
        println!(
            "supervisor_bin_real: scenario=D ok pid={pid} (stopped delete succeeded; second delete NOT_FOUND)"
        );
    }

    // ---- シナリオ F〜H（pod の pid namespace の共有と kill-all。CRI-2・SUP-1・SUP-3・SUP-9・CORE-4・#4811） ----

    /// 試験が作る pod の user・ipc・pid namespace（cri の保持役の代わり）。
    ///
    /// user・ipc は supervisor の bin の `pod-holder`（start と同じ規則で写像を決める。#2874）が作り、pid は保持役の
    /// user・ipc へ `nsenter` した `unshare --pid --fork` が作る（pid ns の所有者が pod の userns になる。PID 1 は `sleep`）。
    /// core は参加先の userns の写像が起動の写像と完全一致することを要求するため、写像は保持役に任せる。
    /// drop で `unshare` を止め（`--kill-child` で PID 1 も止まる）、保持役の stdin を閉じて終わらせる。
    struct Pod {
        holder: Child,
        pid_owner: Child,
    }

    impl Pod {
        #[allow(
            clippy::zombie_processes,
            reason = "返した Pod の drop が kill と wait を行う"
        )]
        fn new() -> Self {
            use std::os::fd::AsFd as _;
            let mut holder = Command::new(BIN)
                .arg("pod-holder")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn the pod holder");
            let out = holder.stdout.take().expect("holder stdout");
            let ready = fandhe_container_supervisor::pod_holder::read_ready(
                out.as_fd(),
                Instant::now() + Duration::from_secs(30),
            );
            drop(out);
            let h = holder.id();
            if let Err(e) = ready {
                reap_bounded(&mut holder, Duration::ZERO);
                panic!("the pod holder did not report READY: {e:?}");
            }
            let mut pid_owner = Command::new("nsenter")
                .arg(format!("--user=/proc/{h}/ns/user"))
                .arg(format!("--ipc=/proc/{h}/ns/ipc"))
                .args([
                    "unshare",
                    "--pid",
                    "--fork",
                    "--kill-child",
                    "/bin/sleep",
                    "600",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("spawn nsenter (util-linux)");
            let pid = pid_owner.id();
            // `unshare` へ exec して PID 1 を fork し終えるまで期限つきで待つ（REPAIR-5）。
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let forked = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children"))
                    .is_ok_and(|c| !c.trim().is_empty());
                let own = ns_link("/proc/self/ns/pid");
                let pod = ns_link(&format!("/proc/{pid}/ns/pid_for_children"));
                if forked && !pod.is_empty() && pod != own {
                    return Self { holder, pid_owner };
                }
                if Instant::now() >= deadline {
                    reap_bounded(&mut pid_owner, Duration::ZERO);
                    reap_bounded(&mut holder, Duration::ZERO);
                    panic!("the pod pid namespace was not ready within 10s");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }

        /// user・ipc は保持役、pid（`pid_for_children`）は `unshare` のパス。
        fn ns(&self, kind: &str) -> String {
            let pid = if kind == "pid_for_children" {
                self.pid_owner.id()
            } else {
                self.holder.id()
            };
            format!("/proc/{pid}/ns/{kind}")
        }

        /// pod の pid ns の識別子（`pid:[<inode>]`）。
        fn pid_ns(&self) -> String {
            ns_link(&self.ns("pid_for_children"))
        }
    }

    impl Drop for Pod {
        fn drop(&mut self) {
            reap_bounded(&mut self.pid_owner, Duration::ZERO);
            // 停止の合図は stdin の EOF。期限内に終わらなければ kill する。
            drop(self.holder.stdin.take());
            reap_bounded(&mut self.holder, Duration::from_secs(10));
        }
    }

    fn ns_link(path: &str) -> String {
        std::fs::read_link(path)
            .map(|l| l.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    /// 実行ごとのトークン（pid と起動時刻）。孤児の argv に載せ、並行実行・以前の実行の残りと区別する。
    fn run_token() -> &'static str {
        static TOKEN: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        TOKEN.get_or_init(|| {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!("sbr{}x{nanos}", std::process::id())
        })
    }

    /// 今回の実行の孤児（argv が `--orphan-child <トークン>` を含む）のホストの pid（ゾンビは cmdline が空なので数えない）。
    fn orphan_pids() -> Vec<u32> {
        let Ok(dir) = std::fs::read_dir("/proc") else {
            return Vec::new();
        };
        dir.flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
            .filter(|pid| {
                std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| {
                    let args: Vec<&[u8]> = c.split(|b| *b == 0).collect();
                    args.windows(2)
                        .any(|w| w[0] == b"--orphan-child" && w[1] == run_token().as_bytes())
                })
            })
            .collect()
    }

    /// 子を期限つきで回収する。`grace` の間に終わらなければ kill し、さらに 10 秒まで回収を確かめる（REPAIR-5）。
    fn reap_bounded(child: &mut Child, grace: Duration) {
        let wait_until = |limit: Duration, child: &mut Child| {
            let deadline = Instant::now() + limit;
            while Instant::now() < deadline {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            false
        };
        if wait_until(grace, child) {
            return;
        }
        let _ = child.kill();
        if !wait_until(Duration::from_secs(10), child) {
            eprintln!(
                "supervisor_bin_real: child {} was not reaped within 10s after kill",
                child.id()
            );
        }
    }

    /// `cmd` を `limit` まで待って出力を返す。超えたら孫ごと止め、失敗した終了と同じく試験を落とす（REPAIR-5）。
    fn run_bounded(cmd: &mut Command, limit: Duration) -> Output {
        let out = super::reap::output_within(cmd, limit).unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{cmd:?}: {}: {stderr}", out.status);
        out
    }

    /// ログと mountinfo の読み取りの上限。
    const TEXT_MAX: usize = 4 * 1024 * 1024;

    /// 試験の外（コンテナ・利用者）が中身を決めるファイルを読む。通常ファイルでないか `cap` バイトを超えれば、切り詰めずに `Err`
    /// （FIFO で止まらず、全量を確保しない。REPAIR-5）。書き手は終わっているか信頼できるので、確かめてから開く間の差し替えは扱わない。
    fn read_capped(path: impl AsRef<Path>, cap: usize) -> Result<Vec<u8>, String> {
        let path = path.as_ref();
        let fail = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        if !std::fs::metadata(path).map_err(|e| fail(&e))?.is_file() {
            return Err(fail(&"not a regular file"));
        }
        let file = std::fs::File::open(path).map_err(|e| fail(&e))?;
        let mut data = Vec::new();
        file.take(cap as u64 + 1)
            .read_to_end(&mut data)
            .map_err(|e| fail(&e))?;
        if data.len() > cap {
            return Err(fail(&format!("larger than {cap} bytes")));
        }
        Ok(data)
    }

    /// [`read_capped`] の UTF-8 の文字列版。
    fn read_text_capped(path: impl AsRef<Path>, cap: usize) -> Result<String, String> {
        String::from_utf8(read_capped(path, cap)?).map_err(|e| e.to_string())
    }

    /// 孤児の数が `want` になるまで期限つきで待ち、最後の観測を返す。
    fn wait_orphans(want: usize, limit: Duration) -> Vec<u32> {
        let deadline = Instant::now() + limit;
        loop {
            let now = orphan_pids();
            if now.len() == want || Instant::now() >= deadline {
                return now;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// supervisor の構造化ログのうち、`pid_shared_kill_all` の行（1 行 1 JSON）だけを取り出す。
    fn kill_all_lines(env: &Env, id: &str) -> Vec<String> {
        log_lines(env, id, r#""event":"pid_shared_kill_all""#)
    }

    /// supervisor の構造化ログ（bin の入口が `<状態ルート>/@supervisor-logs/<id>.log*` へ差し替える。#2067）のうち、
    /// `needle` を含む行だけを取り出す。
    fn log_lines(env: &Env, id: &str, needle: &str) -> Vec<String> {
        let dir = env
            .root()
            .join(fandhe_container_supervisor::supervisor_log::SUPERVISOR_LOG_DIR_NAME);
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Vec::new();
        };
        entries
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{id}.log"))
            })
            .flat_map(|e| {
                std::fs::read_to_string(e.path())
                    .unwrap_or_default()
                    .lines()
                    .filter(|l| l.contains(needle))
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// pod の pid ns を共有する起動で、孤児が pod の pid ns に居ることを確かめて pid を返す。
    fn shared_orphan(pod: &Pod) -> u32 {
        let orphans = wait_orphans(1, Duration::from_secs(30));
        let [orphan] = orphans.as_slice() else {
            panic!("exactly one orphan must appear: {orphans:?}");
        };
        assert_eq!(
            ns_link(&format!("/proc/{orphan}/ns/pid")),
            pod.pid_ns(),
            "the orphan must live in the pod pid namespace"
        );
        *orphan
    }

    /// シナリオ F: 共有では init の自然終了の後に kill-all が孤児を止める。対照（pid の path なし）は pid ns ごと消え、
    /// kill-all の行が出ない（#4811）。
    ///
    /// 共有では supervisor の構造化ログ（`@supervisor-logs`）に `pid_shared_kill_all` の `killed` が 1 件出る。対照は孤児が
    /// pid ns ごと消え、`pid_shared_kill_all` の行が出ない。
    fn scenario_f_pid_shared_natural_exit() {
        // 対照: pid を共有しない。
        let env = Env::new("f0", true, Probe::Orphan);
        let id = format!("sbf0{}", std::process::id());
        env.create(&id);
        let mut sup = spawn_supervisor(&env, &id, None);
        assert!(matches!(sup.report(), StartReport::Started { .. }));
        assert_eq!(wait_orphans(1, Duration::from_secs(30)).len(), 1);
        assert_eq!(sup.exit_code(), 0, "monitor must finish cleanly");
        assert_eq!(env.record(&id).status().exit_code(), Some(PROBE_EXIT));
        assert_eq!(wait_orphans(0, Duration::from_secs(10)), Vec::<u32>::new());
        assert_eq!(kill_all_lines(&env, &id), Vec::<String>::new());

        // 共有: pod の pid ns へ join する。
        let pod = Pod::new();
        let env = Env::with_pod("f1", true, Probe::Orphan, Some(&pod));
        let id = format!("sbf1{}", std::process::id());
        env.create(&id);
        let mut sup = spawn_supervisor(&env, &id, None);
        let pid = match sup.report() {
            StartReport::Started { pid } => pid,
            other => panic!("expected OK, got {other:?}"),
        };
        assert_eq!(
            ns_link(&format!("/proc/{pid}/ns/pid")),
            pod.pid_ns(),
            "the init must join the pod pid namespace"
        );
        shared_orphan(&pod);
        assert_eq!(sup.exit_code(), 0, "monitor must finish cleanly");
        let rec = env.record(&id);
        assert_eq!(rec.status().state(), ContainerState::Stopped);
        assert_eq!(rec.status().exit_code(), Some(PROBE_EXIT));
        // kill-all は終了の記録の前に走るため、記録を見た時点で孤児は居ない。
        assert_eq!(orphan_pids(), Vec::<u32>::new());
        let lines = kill_all_lines(&env, &id);
        assert!(
            lines
                .iter()
                .any(|l| l.contains(r#""outcome":"killed","killed":1,"#)),
            "kill-all must report one killed process: {lines:?}"
        );
        println!(
            "supervisor_bin_real: scenario=F ok (pid shared: the orphan was killed by kill-all after the init exited; not shared: it ended with the pid namespace and no kill-all ran)"
        );
    }

    /// シナリオ G: 共有で launch pidfd の経路の exec が pod の pid ns で動き（#4813）、制御チャネルの SIGTERM による停止の後に
    /// 孤児が消える（#4811）。
    fn scenario_g_pid_shared_stop() {
        let pod = Pod::new();
        let env = Env::with_pod("g", true, Probe::OrphanTerm, Some(&pod));
        let id = format!("sbg{}", std::process::id());
        env.create(&id);
        let mut sup = spawn_supervisor(&env, &id, None);
        let pid = match sup.report() {
            StartReport::Started { pid } => pid,
            other => panic!("expected OK, got {other:?}"),
        };
        shared_orphan(&pod);
        wait_sigterm_handler(pid.get());
        // pod の pid ns の PID 1 ではない init へ、本番の exec の経路（CRI の Exec と同じ stream-exec helper。launch pidfd で
        // 対象を固定する）が入り、コマンドが pod の pid ns で動く。対照は期待をホストの pid ns にした不一致（#4813）。
        let nspid = status_field(&format!("/proc/{pid}/status"), "NSpid:").unwrap_or_default();
        assert_ne!(
            nspid.split_whitespace().last(),
            Some("1"),
            "the shared init must not be PID 1 of the pod pid namespace: NSpid={nspid}"
        );
        let outcome = exec_pidns_probe(&env, &id, pid, &pod.pid_ns());
        if outcome != StreamExecOutcome::Exited(0) {
            dump_exec_diag(&env, &id);
        }
        assert_eq!(
            outcome,
            StreamExecOutcome::Exited(0),
            "exec into the shared container must run in the pod pid namespace"
        );
        assert_eq!(
            exec_pidns_probe(&env, &id, pid, &ns_link("/proc/self/ns/pid")),
            StreamExecOutcome::Exited(PIDNS_MISMATCH_EXIT as u8),
            "the probe must tell the host pid namespace apart"
        );
        let signaler: Arc<dyn ProcessSignaler> = Arc::new(ControlSignaler::for_stop(env.root()));
        kill(
            env.store.as_ref(),
            &OpRecorder::new(),
            &signaler,
            &KillRequest::new(cid(&id), Signal::SIGTERM),
            &KillTimeout::default(),
        )
        .unwrap_or_else(|e| panic!("kill(SIGTERM) via the control channel failed: {e:?}"));
        assert_eq!(sup.exit_code(), 0, "monitor must finish cleanly");
        let rec = env.record(&id);
        assert_eq!(rec.status().state(), ContainerState::Stopped);
        assert_eq!(rec.status().exit_code(), Some(TERM_HANDLER_EXIT));
        assert_eq!(orphan_pids(), Vec::<u32>::new());
        let lines = kill_all_lines(&env, &id);
        assert!(
            lines
                .iter()
                .any(|l| l.contains(r#""outcome":"killed","killed":1,"#)),
            "kill-all must report one killed process: {lines:?}"
        );
        println!(
            "supervisor_bin_real: scenario=G ok (pid shared: exec via the launch pidfd ran in the pod pid namespace; stopping via the control channel left no orphan)"
        );
    }

    /// 起動に失敗する `--pid-target` の対照: 報告が `Failed`（`code`・固定文言の完全一致）で、bin が非 0 で終わり、状態は Created のまま
    /// pid を持たない（#4819。固定文言に ID・pid・パスを含めない）。
    fn assert_pid_target_refused(
        env: &Env,
        id: &str,
        target: &str,
        want_code: ErrorCode,
        want_message: &str,
    ) {
        let mut sup = spawn_supervisor_with(env, id, None, &["--pid-target", target]);
        match sup.report() {
            StartReport::Failed {
                code,
                exit_code,
                message,
            } => {
                assert_eq!(code, want_code, "{target}");
                assert_eq!(message.as_str(), want_message, "{target}");
                assert_eq!(sup.exit_code(), i32::from(exit_code.get()));
            }
            other => panic!("expected ERR for target {target}, got {other:?}"),
        }
        let rec = env.record(id);
        assert_eq!(rec.status().state(), ContainerState::Created);
        assert!(rec.status().pid().is_none());
    }

    /// シナリオ I: pid namespace の TARGET（`--pid-target <ID>`）で、対象コンテナの pid ns へ参加して起動する
    /// （CRI-2・CORE-3・SEC-1・SEC-5・#4819）。
    ///
    /// 対象 T を起動した後、N を `--pid-target <T>` で起動する。T 自身の記録の `pod_pid_ns` は `None` のまま。対照の拒否の文言は
    /// 存在しない対象が `NOT_FOUND`（`the pid namespace target does not exist`）、稼働中でない対象が `FAILED_PRECONDITION`
    /// （`the pid namespace target is not running`）で、状態は Created のまま pid を持たない。最後に N・T の順に SIGTERM を送り、
    /// どちらもハンドラの終了コードで Stopped になる。成功行: `supervisor_bin_real: scenario=I ok (pid target: ...)`。
    ///
    /// 同じ pod の user・ipc（保持役の path）に join し pid は path なしの 2 コンテナを同じ状態ルートで作る。対象 T は自分の新しい
    /// pid ns の PID 1、N は `--pid-target T` で T の pid ns へ参加する（対象の launch pidfd は T の supervisor の制御チャネルから受け取る）。
    /// 照合: N の init が T の pid ns に居て PID 1 でない・N の記録の `pod_pid_ns` が T の pid ns の素性と一致する（exec・kill-all の
    /// 下流は #4813・#4811 の経路）。対照: 存在しない対象と、稼働中でない（Created の）対象は固定文言で拒否される。
    fn scenario_i_pid_target() {
        use std::os::unix::fs::MetadataExt as _;
        let pod = Pod::new();
        let env = Env::with_pod_user_ipc("i", Probe::Term, &pod);
        env.add_bundle("bundle-n", Probe::Term, &pod);
        let pid = std::process::id();
        let (target_id, joiner_id) = (format!("sbit{pid}"), format!("sbin{pid}"));
        env.create(&target_id);
        env.create_in(&joiner_id, "bundle-n");
        let mut target_sup = spawn_supervisor(&env, &target_id, None);
        let t_pid = match target_sup.report() {
            StartReport::Started { pid } => pid.get(),
            other => panic!("expected OK for the target, got {other:?}"),
        };
        wait_sigterm_handler(t_pid);
        let t_ns = ns_link(&format!("/proc/{t_pid}/ns/pid"));
        assert_ne!(t_ns, ns_link("/proc/self/ns/pid"));
        assert_ne!(t_ns, pod.pid_ns(), "the target owns a new pid namespace");
        let t_nspid = status_field(&format!("/proc/{t_pid}/status"), "NSpid:").unwrap_or_default();
        assert_eq!(
            t_nspid.split_whitespace().last(),
            Some("1"),
            "NSpid={t_nspid}"
        );

        // 参加する側（N）。
        let mut joiner_sup =
            spawn_supervisor_with(&env, &joiner_id, None, &["--pid-target", &target_id]);
        let n_pid = match joiner_sup.report() {
            StartReport::Started { pid } => pid.get(),
            other => panic!("expected OK for the joiner, got {other:?}"),
        };
        wait_sigterm_handler(n_pid);
        assert_eq!(
            ns_link(&format!("/proc/{n_pid}/ns/pid")),
            t_ns,
            "the joiner init must live in the target pid namespace"
        );
        let n_nspid = status_field(&format!("/proc/{n_pid}/status"), "NSpid:").unwrap_or_default();
        assert_ne!(
            n_nspid.split_whitespace().last(),
            Some("1"),
            "the joiner init must not be PID 1 of the target pid namespace: NSpid={n_nspid}"
        );
        let meta =
            std::fs::metadata(format!("/proc/{t_pid}/ns/pid")).expect("stat the target pid ns");
        let rec = env.record(&joiner_id);
        assert_eq!(
            rec.launch_isolation().and_then(|i| i.pod_pid_ns()),
            Some((meta.dev(), meta.ino())),
            "the launch record must hold the target pid namespace identity"
        );
        assert_eq!(
            env.record(&target_id)
                .launch_isolation()
                .and_then(|i| i.pod_pid_ns()),
            None,
            "the target keeps its own pid namespace"
        );

        // 対照: 存在しない対象・稼働中でない対象は、固定文言で拒否される。
        let missing = format!("sbim{pid}");
        let refused_a = format!("sbia{pid}");
        let refused_b = format!("sbib{pid}");
        env.add_bundle("bundle-a", Probe::Term, &pod);
        env.add_bundle("bundle-b", Probe::Term, &pod);
        env.create_in(&refused_a, "bundle-a");
        env.create_in(&refused_b, "bundle-b");
        assert_pid_target_refused(
            &env,
            &refused_a,
            &missing,
            ErrorCode::NotFound,
            "the pid namespace target does not exist",
        );
        // `refused_b` は Created のまま。`refused_a`（Created に戻った）を稼働中でない対象として指す。
        assert_pid_target_refused(
            &env,
            &refused_b,
            &refused_a,
            ErrorCode::FailedPrecondition,
            "the pid namespace target is not running",
        );

        // 停止: 参加した側 → 対象の順に SIGTERM を送り、どちらもハンドラの終了コードで Stopped になる。
        let signaler: Arc<dyn ProcessSignaler> = Arc::new(ControlSignaler::for_stop(env.root()));
        for (id, sup) in [(&joiner_id, &mut joiner_sup), (&target_id, &mut target_sup)] {
            kill(
                env.store.as_ref(),
                &OpRecorder::new(),
                &signaler,
                &KillRequest::new(cid(id), Signal::SIGTERM),
                &KillTimeout::default(),
            )
            .unwrap_or_else(|e| panic!("kill(SIGTERM) via the control channel failed: {e:?}"));
            assert_eq!(sup.exit_code(), 0, "monitor must finish cleanly");
            let rec = env.record(id);
            assert_eq!(rec.status().state(), ContainerState::Stopped);
            assert_eq!(rec.status().exit_code(), Some(TERM_HANDLER_EXIT));
        }
        println!(
            "supervisor_bin_real: scenario=I ok (pid target: the joiner init lived in the target pid namespace as a non-PID-1 process and recorded its identity; a missing target and a not-running target were refused with fixed messages)"
        );
    }

    /// `--init` の PID 1 の唯一の子（PID 2 のプローブ）を返す。子の TERM ハンドラと init のブロックを待ってから返す（SUP-8）。
    /// init の待ちの判定は `start_stop_delete_real.rs` の `wait_init_blocking` と同じ（`rt_sigtimedwait` の間は `SigBlk` に出ない）。
    fn wait_init_ready(init: u32) -> u32 {
        let deadline = Instant::now() + HANDLER_WAIT;
        let child = loop {
            let kids = std::fs::read_to_string(format!("/proc/{init}/task/{init}/children"))
                .unwrap_or_default();
            if let [one] = kids.split_whitespace().collect::<Vec<_>>()[..] {
                break one.parse::<u32>().expect("child pid");
            }
            assert!(
                Instant::now() < deadline,
                "init {init} has no single child: {kids:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        };
        let nspid = |pid: u32| status_field(&format!("/proc/{pid}/status"), "NSpid:");
        assert!(
            nspid(init).is_some_and(|v| v.ends_with("\t1")),
            "init: {:?}",
            nspid(init)
        );
        assert!(
            nspid(child).is_some_and(|v| v.ends_with("\t2")),
            "child: {:?}",
            nspid(child)
        );
        wait_sigterm_handler(child);
        while !(status_field(&format!("/proc/{init}/status"), "SigBlk:")
            .and_then(|v| u64::from_str_radix(&v, 16).ok())
            .is_some_and(|m| m & SIGTERM_CAUGHT_BIT != 0)
            || status_field(&format!("/proc/{init}/status"), "State:")
                .is_some_and(|s| s.starts_with('S')))
        {
            assert!(
                Instant::now() < deadline,
                "init {init} did not block signals"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        child
    }

    /// core の `kill`（SIGTERM）を制御チャネルへ送る。
    fn send_term(env: &Env, id: &str, signaler: ControlSignaler) {
        let signaler: Arc<dyn ProcessSignaler> = Arc::new(signaler);
        kill(
            env.store.as_ref(),
            &OpRecorder::new(),
            &signaler,
            &KillRequest::new(cid(id), Signal::SIGTERM),
            &KillTimeout::default(),
        )
        .unwrap_or_else(|e| panic!("kill(SIGTERM) via the control channel failed: {e:?}"));
    }

    /// シナリオ J: `--init` の下での restart ポリシーの適用（SUP-9・SUP-8・SUP-3。#518）。
    ///
    /// 起動オプション文書と状態記録の世代を CLI の `create --init` と同じ形で書き、`--restart always` で起動する。意図なしの
    /// SIGTERM は init が PID 2 へ転送し、ハンドラの 43 で終わって再 launch され、再 launch も init を持つ。明示 stop
    /// （`for_stop`）の SIGTERM では再 launch せず Stopped(43)・restart_count 1・明示 stop の記録で終わる。
    /// 猶予の後の SIGKILL はここでは突かない（CLI の stop の分は `crates/cli/tests/stop_control_channel.rs`）。
    fn scenario_j_restart_under_init() {
        let env = Env::new("j", true, Probe::Term);
        let id = format!("sbj{}", std::process::id());
        let generation = "sbj518";
        let doc = ContainerOptionsDocument::new(vec![], vec![], None, None, vec![])
            .and_then(|d| d.with_init(true))
            .and_then(|d| d.with_generation(generation.to_owned()))
            .expect("options document");
        write_new(&env.root(), &cid(&id), &doc).expect("write the options document");
        let ann = Annotations::new([(GENERATION_ANNOTATION.to_owned(), generation.to_owned())])
            .expect("annotations");
        let req = CreateRequest::new(cid(&id), env.dir.join("bundle"))
            .expect("create request")
            .with_annotations(ann);
        create(env.store.as_ref(), &OpRecorder::new(), &req).expect("create");

        let mut sup = spawn_supervisor(&env, &id, Some("always"));
        let first_init = match sup.report() {
            StartReport::Started { pid } => pid.get(),
            other => panic!("expected OK, got {other:?}"),
        };
        let first_child = wait_init_ready(first_init);
        send_term(&env, &id, ControlSignaler::new(env.root()));
        let deadline = Instant::now() + Duration::from_secs(30);
        let second_init = loop {
            let rec = env.record(&id);
            if rec.restart_count() == 1
                && rec.status().state() == ContainerState::Running
                && let Some(pid) = rec.status().pid()
                && pid.get() != first_init
            {
                break pid.get();
            }
            assert!(Instant::now() < deadline, "no relaunch: {:?}", rec.status());
            std::thread::sleep(Duration::from_millis(20));
        };
        let second_child = wait_init_ready(second_init);
        send_term(&env, &id, ControlSignaler::for_stop(env.root()));

        assert_eq!(
            sup.exit_code(),
            0,
            "an explicit stop must end the restart loop"
        );
        let rec = env.record(&id);
        assert_eq!(rec.status().state(), ContainerState::Stopped);
        assert_eq!(rec.status().exit_code(), Some(TERM_HANDLER_EXIT));
        assert_eq!(rec.restart_count(), 1);
        assert_eq!(rec.explicit_stop(), ExplicitStop::Recorded);
        for pid in [first_init, first_child, second_init, second_child] {
            assert!(
                !Path::new(&format!("/proc/{pid}")).exists(),
                "pid {pid} must be reaped"
            );
        }
        assert!(no_probe_remains(), "no probe process may remain");
        println!(
            "supervisor_bin_real: scenario=J ok (init: an unrequested SIGTERM was forwarded to PID 2 and restart always relaunched under a new init; an explicit stop recorded Stopped({TERM_HANDLER_EXIT}) with restart_count 1)"
        );
    }

    /// シナリオ K: 孤児になったコンテナの継続と、明示の契機での終了（SUP-8・SUP-5・SUP-9・SEC-1。#515）。
    ///
    /// supervisor だけを SIGKILL する（TASK-162 の独立性シナリオ）。PID 1 は生き続け、`detect_orphan` は `Orphaned` と判定する
    /// （孤児になっただけでは止めない。`docs/design/init-mechanism.md` の D3）。CLI の `stop` が制御チャネルの
    /// `UNAVAILABLE` で呼ぶ `terminate_orphan` は、記録済みの scope へ `cgroup.kill` を書いて 1 件止め、記録を明示 stop 済みの
    /// `Stopped`（終了コードなし・`supervisor_pid` なし）にする。re-adopt（#5508）は扱わない。
    fn scenario_k_orphan_continues_then_terminates() {
        use fandhe_container_supervisor::init::{
            OrphanCheck, OrphanTermination, OrphanTrigger, detect_orphan, terminate_orphan,
        };
        use std::os::unix::process::ExitStatusExt as _;

        let env = Env::new("k", true, Probe::Term);
        let id = format!("sbk{}", std::process::id());
        env.create(&id);
        let mut sup = spawn_supervisor(&env, &id, None);
        let pid = match sup.report() {
            StartReport::Started { pid } => pid.get(),
            other => panic!("expected OK, got {other:?}"),
        };
        wait_sigterm_handler(pid);
        let deadline = || Instant::now() + Duration::from_secs(30);
        let try_detect = || detect_orphan(env.store.as_ref(), &env.root(), &cid(&id), deadline());
        let detect = || try_detect().expect("detect_orphan");
        // 制御ソケットの bind と記録の更新は OK 報告より後に起こり得るので、`Supervised` になるまで期限つきで待つ。
        let bound_by = deadline();
        loop {
            let seen = try_detect();
            if matches!(seen, Ok(OrphanCheck::Supervised)) {
                break;
            }
            assert!(Instant::now() < bound_by, "never supervised: {seen:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
        let sup_pid = sup.child.id();
        assert_eq!(
            env.record(&id).supervisor_pid().map(|p| p.get()),
            Some(sup_pid),
            "systemd-run --scope must exec the supervisor in place"
        );

        sup.child.kill().expect("SIGKILL the supervisor");
        reap_bounded(&mut sup.child, Duration::from_secs(10));
        let status = sup.child.try_wait().expect("try_wait");
        assert_eq!(status.and_then(|s| s.signal()), Some(9), "{status:?}");

        // 継続: supervisor の回収の後も PID 1 は同じプローブのまま動き、記録は Running のまま孤児と判定される。
        assert_eq!(
            detect(),
            OrphanCheck::Orphaned {
                supervisor_pid: std::num::NonZeroU32::new(sup_pid).expect("non-zero pid"),
            }
        );
        let state = status_field(&format!("/proc/{pid}/status"), "State:");
        assert!(
            state.as_deref().is_some_and(|s| s.starts_with(['R', 'S'])),
            "the orphaned PID 1 must keep running: {state:?}"
        );
        assert_eq!(probe_processes(), 1, "only the orphaned probe may run");
        assert_eq!(env.record(&id).status().state(), ContainerState::Running);

        // 終了: CLI の stop と同じ入口。止めるのは記録済みの scope の中の PID 1 だけ。
        let done = terminate_orphan(
            env.store.as_ref(),
            &env.root(),
            &cid(&id),
            deadline(),
            OrphanTrigger::ExplicitStop,
        )
        .unwrap_or_else(|e| panic!("terminate_orphan failed: {e:?}"));
        assert_eq!(done, OrphanTermination::Terminated { killed: Some(1) });
        assert!(no_probe_remains(), "no probe process may remain");
        let rec = env.record(&id);
        assert_eq!(rec.status().state(), ContainerState::Stopped);
        assert_eq!(rec.status().exit_code(), None);
        assert_eq!(rec.supervisor_pid(), None);
        assert_eq!(rec.explicit_stop(), ExplicitStop::Recorded);
        assert_eq!(detect(), OrphanCheck::NotSupervised);
        println!(
            "supervisor_bin_real: scenario=K ok (orphan: after SIGKILL of the supervisor the container kept running and was detected as orphaned; terminate_orphan killed 1 process via cgroup.kill and recorded an explicit Stopped without an exit code)"
        );
    }

    /// `id` の判定。
    fn orphan_check(
        env: &Env,
        id: &str,
    ) -> Result<
        fandhe_container_supervisor::init::OrphanCheck,
        fandhe_container_core::traits::TraitError,
    > {
        let deadline = Instant::now() + HANDLER_WAIT;
        fandhe_container_supervisor::init::detect_orphan(
            env.store.as_ref(),
            &env.root(),
            &cid(id),
            deadline,
        )
    }

    /// 制御ソケットの bind と記録の更新は OK 報告より後に起こり得るので、`Supervised` になるまで期限つきで待つ。
    fn wait_supervised(env: &Env, id: &str) {
        let bound_by = Instant::now() + HANDLER_WAIT;
        loop {
            let seen = orphan_check(env, id);
            if matches!(
                seen,
                Ok(fandhe_container_supervisor::init::OrphanCheck::Supervised)
            ) {
                return;
            }
            assert!(Instant::now() < bound_by, "never supervised: {seen:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// supervisor だけを SIGKILL して孤児を作る（シナリオ K と同じ）。監視中になるのを待ってから kill し、回収する。
    fn orphan_by_sigkill(env: &Env, id: &str, sup: &mut Supervisor) {
        use std::os::unix::process::ExitStatusExt as _;
        wait_supervised(env, id);
        sup.child.kill().expect("SIGKILL the supervisor");
        reap_bounded(&mut sup.child, Duration::from_secs(10));
        let status = sup.child.try_wait().expect("try_wait");
        assert_eq!(status.and_then(|s| s.signal()), Some(9), "{status:?}");
        let seen = orphan_check(env, id);
        assert!(
            matches!(
                seen,
                Ok(fandhe_container_supervisor::init::OrphanCheck::Orphaned { .. })
            ),
            "the container must be orphaned: {seen:?}"
        );
    }

    /// `id` の supervisor の起動時の走査の 1 行（`scan_orphans`）が出るまで待って返す。
    fn wait_scan_line(env: &Env, id: &str) -> String {
        let needle = r#""operation":"scan_orphans""#;
        let bound_by = Instant::now() + HANDLER_WAIT;
        loop {
            if let Some(l) = log_lines(env, id, needle).pop() {
                return l;
            }
            assert!(Instant::now() < bound_by, "no scan_orphans line from {id}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// シナリオ L: 起動時の走査での孤児の終了（D3・SUP-8・SUP-9・REPAIR-4。#5510）。
    ///
    /// A・B を起動し、A の supervisor だけを SIGKILL して孤児にする。C の supervisor の起動時の走査は A を `cgroup.kill` で止めて
    /// `Stopped`（終了コードなし・明示 stop は記録しない。unless-stopped の再開を妨げない）にし、監視中の B と自分の C は止めない。
    /// 走査の 1 行 1 JSON（`scan_orphans`）の件数で、B を判定した後であることを確かめる。最後に B・C を制御チャネルで止める。
    fn scenario_l_startup_scan_terminates_orphan() {
        let env = Env::new("l", true, Probe::Term);
        let ids = ["a", "b", "c"].map(|n| format!("sbl{n}{}", std::process::id()));
        let [a, b, c] = &ids;
        for id in &ids {
            env.create(id);
        }
        let start = |id: &str| {
            let sup = spawn_supervisor(&env, id, None);
            match sup.report() {
                StartReport::Started { pid } => wait_sigterm_handler(pid.get()),
                other => panic!("expected OK, got {other:?}"),
            }
            sup
        };
        let mut sup_a = start(a);
        let mut sup_b = start(b);
        // B の起動時の走査が終わってから A を孤児にする（走査は start の報告の後に走るので、先に kill すると B が A を止める）。
        wait_scan_line(&env, b);
        orphan_by_sigkill(&env, a, &mut sup_a);
        // B の supervisor が監視中と記録されてから C を起動する（走査が B を見て残すことを照合するため）。
        wait_supervised(&env, b);
        assert_eq!(probe_processes(), 2, "A and B must be running");

        let mut sup_c = start(c);
        let line = wait_scan_line(&env, c);
        assert!(
            line.contains(
                r#""result":"ok","code":"","terminated":1,"kept":1,"failed":0,"truncated":false"#
            ),
            "{line}"
        );
        let rec = env.record(a);
        assert_eq!(rec.status().state(), ContainerState::Stopped);
        assert_eq!(rec.status().exit_code(), None);
        assert_eq!(rec.supervisor_pid(), None);
        assert_eq!(rec.explicit_stop(), ExplicitStop::NotRecorded);
        for id in [b, c] {
            assert_eq!(
                env.record(id).status().state(),
                ContainerState::Running,
                "{id}"
            );
        }
        assert_eq!(probe_processes(), 2, "only B and C may run");

        for (id, sup) in [(b, &mut sup_b), (c, &mut sup_c)] {
            send_term(&env, id, ControlSignaler::for_stop(env.root()));
            assert_eq!(sup.exit_code(), 0, "{id}");
        }
        assert!(no_probe_remains(), "no probe process may remain");
        println!(
            "supervisor_bin_real: scenario=L ok (startup scan: the next supervisor terminated the orphan via cgroup.kill and recorded Stopped without an explicit stop; the supervised container and itself kept running)"
        );
    }

    /// exec の失敗の診断として、supervisor の構造化ログと `@audit.log` の末尾を stderr へ出す（#4813）。
    fn dump_exec_diag(env: &Env, id: &str) {
        let logs = env
            .root()
            .join(fandhe_container_supervisor::supervisor_log::SUPERVISOR_LOG_DIR_NAME);
        let mut files: Vec<PathBuf> = std::fs::read_dir(&logs)
            .map(|d| d.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        files.push(env.root().join("@audit.log"));
        for f in files {
            let text = std::fs::read_to_string(&f).unwrap_or_default();
            let lines: Vec<&str> = text.lines().collect();
            let tail = &lines[lines.len().saturating_sub(40)..];
            eprintln!(
                "supervisor_bin_real: diag {} ({id}, last {} lines)",
                f.display(),
                tail.len()
            );
            for l in tail {
                eprintln!("supervisor_bin_real: diag | {l}");
            }
        }
    }

    /// stream-exec helper（supervisor の bin の再実行。plugin-cri の Exec と同じ経路。委譲 scope で包む）で
    /// `/probe --pidns-is <want>` を実行し、`Result` の値を返す。stdio は渡さない（mask 0）。helper は期限つきで回収する（REPAIR-5・#4813）。
    fn exec_pidns_probe(
        env: &Env,
        id: &str,
        pid: std::num::NonZeroU32,
        want: &str,
    ) -> StreamExecOutcome {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        let args = StreamExecArgs::new(
            env.root().to_path_buf(),
            cid(id),
            pid,
            EXEC_TIMEOUT,
            StdioMask::new(0).expect("empty stdio mask"),
            vec![
                "/probe".into(),
                "--container-probe".into(),
                "--pidns-is".into(),
                want.into(),
            ],
        )
        .expect("stream-exec args");
        let (plugin, helper_end) = UnixStream::pair().expect("socketpair");
        // helper は exec の子 cgroup へ自分を移すため、supervisor と同じ委譲 scope の包みの中で動かす（委譲の外からでは
        // 移動元と移動先の共通祖先の `cgroup.procs` に書けず EACCES になる。本番では plugin-cri が委譲 scope に居る）。
        // 引数は本番の `stream_exec_command` が組んだものをそのまま使う。
        let helper = stream_exec_command(Path::new(BIN), &args);
        let mut command = Command::new("systemd-run");
        command
            .args(fandhe_container_supervisor::start_contract::USER_SCOPE_WRAPPER_ARGS)
            .arg(BIN)
            .args(helper.get_args())
            .stdin(Stdio::from(OwnedFd::from(helper_end)))
            .stdout(Stdio::null())
            .stderr(Stdio::inherit());
        let mut child = command
            .spawn()
            .expect("spawn the stream-exec helper (is `systemd-run --user` available?)");
        // `command` が持つ子側の端は親に残さない（helper の終了で EOF になるように）。
        drop(command);
        let deadline = Instant::now() + EXEC_TIMEOUT;
        if let Err(e) = send_stdio_handover(&plugin, &StdioSend::default(), deadline) {
            reap_bounded(&mut child, Duration::ZERO);
            panic!("send the stdio handover: {e:?}");
        }
        let outcome = loop {
            match recv_from_helper(&plugin, deadline) {
                Ok(HelperMessage::Result(o)) => break o,
                Ok(_) => {}
                Err(e) => {
                    reap_bounded(&mut child, Duration::ZERO);
                    panic!("the exec channel failed before the result: {e:?}");
                }
            }
        };
        reap_bounded(&mut child, Duration::from_secs(10));
        outcome
    }

    /// シナリオ H: 共有で `cgroup.kill` を書けなくすると kill-all が失敗し、`--restart on-failure:3` でも再 launch しない
    /// （旧い世代の孤児が残る cgroup に新しい init を起動しない。#4811）。
    ///
    /// `cgroup.kill` を書けなくする（0444）と、`restart_count` 0・Stopped(7) のまま bin が非 0 で終わり、孤児が残る
    /// （後始末で試験が止める）。
    fn scenario_h_pid_shared_kill_all_failure() {
        let pod = Pod::new();
        let env = Env::with_pod("h", true, Probe::Orphan, Some(&pod));
        let id = format!("sbh{}", std::process::id());
        env.create(&id);
        let mut sup = spawn_supervisor(&env, &id, Some("on-failure:3"));
        let pid = match sup.report() {
            StartReport::Started { pid } => pid,
            other => panic!("expected OK, got {other:?}"),
        };
        let orphan = shared_orphan(&pod);
        // init のコンテナ cgroup（cgroup v2 の 1 行 `0::<path>`）の `cgroup.kill` を書けなくする。
        let rel = std::fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .expect("read the init cgroup")
            .lines()
            .find_map(|l| l.strip_prefix("0::").map(str::to_owned))
            .expect("cgroup v2 path");
        let kill_file = PathBuf::from("/sys/fs/cgroup")
            .join(rel.trim_start_matches('/'))
            .join("cgroup.kill");
        std::fs::set_permissions(&kill_file, std::fs::Permissions::from_mode(0o444))
            .expect("make cgroup.kill read-only");
        let code = sup.exit_code();
        let rec = env.record(&id);
        let remaining = orphan_pids();
        // 後始末: 書き込みを戻して試験自身が止める（照合の前に行い、失敗でも孤児を残さない）。
        let _ = std::fs::set_permissions(&kill_file, std::fs::Permissions::from_mode(0o644));
        let _ = std::fs::write(&kill_file, "1");
        let after = wait_orphans(0, Duration::from_secs(10));
        assert_ne!(code, 0, "the supervisor must report the kill-all failure");
        assert_eq!(rec.status().state(), ContainerState::Stopped);
        assert_eq!(rec.status().exit_code(), Some(PROBE_EXIT));
        assert_eq!(
            rec.restart_count(),
            0,
            "no relaunch after a kill-all failure"
        );
        assert_eq!(
            remaining,
            vec![orphan],
            "the orphan remains when kill-all fails"
        );
        assert_eq!(after, Vec::<u32>::new(), "cleanup must stop the orphan");
        let lines = kill_all_lines(&env, &id);
        assert!(
            lines.iter().any(|l| l.contains(r#""outcome":"failed""#)),
            "kill-all must report the failure: {lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.contains(r#""outcome":"killed""#)),
            "nothing may be killed: {lines:?}"
        );
        println!(
            "supervisor_bin_real: scenario=H ok (pid shared: a kill-all failure stopped the restart loop with restart_count 0)"
        );
    }

    /// シナリオ E: ESC-03 の `mount(2)` 拒否を、本番 supervisor bin の `SeccompNotifyHub` 経由で記録させて照合する
    /// （SEC-4・SEC-2・CORE-5・#2482）。証拠はコンテナの外（この親）が状態ルートの `@audit.log` から回収した記録だけで、
    /// プローブの出力 `MOUNT_ERRNO=1` は攻撃結果の観測にとどめる。
    ///
    /// コンテナ内のプローブ（`--mount-probe`）が core の `escape_probe_mount` で `mount(2)` を 1 回試行する（専用の状態ルートで
    /// `kcmp` は呼ばない）。拒否が `EPERM`（ログ sink の `MOUNT_ERRNO=1`。listener が閉じていれば `ENOSYS`）で返り、`@audit.log` の
    /// seccomp 層の行がちょうど 1 行（mount の syscall 番号・arch・pid=1・コンテナ ID）届くことを、コンテナの外で回収した記録で
    /// 具体値照合する。
    fn scenario_e_esc03_mount_via_hub() {
        let env = Env::new("e", true, Probe::Mount);
        let id = format!("sbe{}", std::process::id());
        env.create(&id);
        let mut sup = spawn_supervisor(&env, &id, None);
        let pid = match sup.report() {
            StartReport::Started { pid } => pid,
            other => panic!("expected OK, got {other:?}"),
        };
        let running = env.record(&id);
        assert_eq!(running.status().state(), ContainerState::Running);
        assert_eq!(running.status().pid(), Some(pid));
        assert_eq!(sup.exit_code(), 0, "monitor must finish cleanly");
        let stopped = env.record(&id);
        assert_eq!(stopped.status().state(), ContainerState::Stopped);
        assert_eq!(
            stopped.status().exit_code(),
            Some(PROBE_EXIT),
            "the mount probe must pass its precondition (PID 1, Seccomp: 2) and exit 7"
        );
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "the container process must be reaped"
        );
        assert!(no_probe_remains(), "no probe process may remain");
        verify_seccomp_audit(&env, &id, "MOUNT_ERRNO=1", MOUNT_NR, "mount");
        println!("supervisor_bin_real: scenario=E ok pid={pid}");
    }

    /// シナリオ M: pid を共有する起動が、init の pivot 前の処理が子を起動したまま launch の期限切れで失敗したとき、後始末が
    /// その子を止めて cgroup を消す（CRI-2・SUP-1・CORE-2・CORE-4・REPAIR-5・#5573）。
    ///
    /// - init は pod の PID 1 ではないため、親が init を kill しても子は pod の PID 1 へ付け替わって残る。init は処理の直前に
    ///   コンテナの cgroup へ入るので、子もその中に居る
    /// - 報告と終了コードは元の `TIMEOUT` のまま（後始末の失敗の INTERNAL ではない）で、状態は Created へ戻る
    /// - 同じ pod の別コンテナの init と pod の PID 1 は生きたまま（止める相手は自分の cgroup の中だけ）
    fn scenario_m_pid_shared_failed_start() {
        let pod = Pod::new();
        let sibling_env = Env::with_pod("m0", true, Probe::Term, Some(&pod));
        let sibling_id = format!("sbm0{}", std::process::id());
        sibling_env.create(&sibling_id);
        let mut sibling = spawn_supervisor(&sibling_env, &sibling_id, None);
        let sibling_pid = match sibling.report() {
            StartReport::Started { pid } => pid.get(),
            other => panic!("expected OK, got {other:?}"),
        };
        wait_sigterm_handler(sibling_pid);

        let env = Env::with_pod("m1", true, Probe::Exit7, Some(&pod));
        let id = format!("sbm1{}", std::process::id());
        env.create(&id);
        let log = env.dir.join("hook-start.log");
        let mut cmd = Command::new("systemd-run");
        cmd.args(fandhe_container_supervisor::start_contract::USER_SCOPE_WRAPPER_ARGS)
            .arg(std::env::current_exe().expect("current_exe"))
            .args(["--hook-start", "--orphan-token", run_token(), "--root"])
            .arg(env.root())
            .stderr(std::fs::File::create(&log).expect("create the log file"));
        let mut sup = spawn_reporting(&env, cmd.arg(&id));
        // 処理が起動した子が pod の pid ns に居ることを、期限が切れる前に確かめる（空振りの成功を防ぐ）。
        if wait_orphans(1, Duration::from_secs(30)).is_empty() {
            panic!("the hook never ran: {:?}", sup.report());
        }
        shared_orphan(&pod);
        match sup.report() {
            StartReport::Failed { code, .. } => assert_eq!(code, ErrorCode::Timeout),
            other => panic!("expected ERR, got {other:?}"),
        }
        let exit_code = sup.exit_code();
        // 残った子の cgroup は、kill する前に読む（失敗の文言で、止める対象の cgroup の外に居たのかを見分ける）。
        let left: Vec<(u32, String)> = orphan_pids()
            .into_iter()
            .map(|pid| {
                let cgroup = std::fs::read_to_string(format!("/proc/{pid}/cgroup"));
                (pid, cgroup.unwrap_or_else(|e| e.to_string()))
            })
            .collect();
        for (pid, _) in &left {
            // 照合が失敗しても、試験が作った子を残さない。
            let _ = Command::new("kill")
                .args(["-KILL", &pid.to_string()])
                .status();
        }
        let text = std::fs::read_to_string(&log).expect("read the log file");
        eprint!("{text}");
        let rec = env.record(&id);
        let placement = rec.cgroup().expect("the scope stays recorded");
        assert!(
            left.is_empty(),
            "the child of the hook must be gone: left={left:?}, recorded cgroup={}/{}",
            placement.scope().as_str(),
            CgroupName::for_instance(&cid(&id), placement.instance())
                .expect("cgroup name")
                .as_str()
        );
        assert_eq!(
            exit_code,
            i32::from(exit_code_for(ErrorCode::Timeout).get()),
            "a clean cleanup must keep the exit code of the original error"
        );
        let kill_all: Vec<&str> = text
            .lines()
            .filter(|l| l.contains(r#""event":"pid_shared_kill_all""#))
            .collect();
        assert!(
            matches!(kill_all[..], [l] if l.contains(r#""outcome":"killed","killed":1,"#)),
            "kill-all must report one killed process: {kill_all:?}"
        );
        assert_eq!(rec.status().state(), ContainerState::Created);
        assert!(rec.status().pid().is_none());
        let scope_dir = PathBuf::from("/sys/fs/cgroup")
            .join(placement.scope().as_str().trim_start_matches('/'));
        assert!(
            !container_cgroup_leftover(&scope_dir, &id),
            "the container cgroup must be removed"
        );

        // 同じ pod の別コンテナと pod の PID 1 には届いていない。
        assert_eq!(
            sibling_env.record(&sibling_id).status().state(),
            ContainerState::Running
        );
        assert_eq!(
            ns_link(&format!("/proc/{sibling_pid}/ns/pid")),
            pod.pid_ns(),
            "the sibling init must still run in the pod pid namespace"
        );
        send_term(
            &sibling_env,
            &sibling_id,
            ControlSignaler::for_stop(sibling_env.root()),
        );
        assert_eq!(sibling.exit_code(), 0, "monitor must finish cleanly");
        assert_eq!(
            sibling_env.record(&sibling_id).status().exit_code(),
            Some(TERM_HANDLER_EXIT)
        );
        cdi_hook_metrics_reach_the_log();
        rejection_fork_again_reaches_the_log(false);
        rejection_fork_again_reaches_the_log(true);
        unrecorded_acceptance_keeps_the_start(&pod);
        println!(
            "supervisor_bin_real: scenario=M ok (pid shared: a start that timed out with a running child killed it in its own cgroup and kept TIMEOUT; the sibling container kept running; CDI hook metrics reached the start and restart logs; a fork_again of the audit relay helper reached the log as isolation_fork_again)"
        );
    }

    /// シナリオ M の後半: CDI の hook を本番の launcher で init の pivot 前に走らせ、hook の成否・分類・所要時間が、起動の成功・
    /// hook の失敗・hook の期限切れ・launch の期限切れのどれでも `start_metrics` に、再 launch の分が `restart_metrics` に累積で
    /// 出ることを照合する（REPAIR-4・GPU-2・SUP-3・#5573）。launch の期限で止めた hook の分は出ない。
    fn cdi_hook_metrics_reach_the_log() {
        const TRUE: &str = "{hookName: createContainer, path: /usr/bin/true, args: [x]}";
        const FALSE: &str = "{hookName: createContainer, path: /usr/bin/false, args: [x]}";
        const SLOW: &str =
            "{hookName: createContainer, path: /usr/bin/sleep, args: [sleep, '60'], timeout: 1}";
        const HANG: &str = "{hookName: createContainer, path: /usr/bin/sleep, args: [sleep, '60']}";
        let (failed, timeout) = (ErrorCode::FailedPrecondition, ErrorCode::Timeout);
        // (hook の列, 報告の分類, 計測の行, 最長の所要の下限〔マイクロ秒〕)
        type Case<'a> = (&'a [&'a str], Option<ErrorCode>, &'a [&'a str], u64);
        let cases: [Case<'_>; 4] = [
            (
                &[TRUE],
                None,
                &["start pre_pivot_hook 1/0", "restart pre_pivot_hook 2/0"],
                1,
            ),
            (
                &[TRUE, FALSE],
                Some(failed),
                &[
                    "start pre_pivot_hook 1/1",
                    "start pre_pivot_hook.FAILED_PRECONDITION 0/1",
                ],
                1,
            ),
            (
                &[TRUE, SLOW],
                Some(timeout),
                &[
                    "start pre_pivot_hook 1/1",
                    "start pre_pivot_hook.TIMEOUT 0/1",
                ],
                1_000_000,
            ),
            (
                &[TRUE, HANG],
                Some(timeout),
                &["start pre_pivot_hook 1/0"],
                1,
            ),
        ];
        for (i, (hooks, want_code, want, min_us)) in cases.into_iter().enumerate() {
            let env = Env::new(&format!("mh{i}"), true, Probe::Exit7);
            let id = format!("sbmh{i}{}", std::process::id());
            env.create(&id);
            let spec = format!(
                "cdiVersion: \"0.7.0\"\nkind: example.com/gpu\ndevices:\n  - name: \"0\"\n    \
                 containerEdits:\n      hooks: [{}]\n",
                hooks.join(", ")
            );
            let (failed, exit_code, text) = cdi_start(&env, &id, &spec);
            let code = failed.map(|(code, _)| code);
            assert_eq!(code, want_code, "case {i}: {text}");
            let want_exit = want_code.map_or(0, |c| i32::from(exit_code_for(c).get()));
            assert_eq!(exit_code, want_exit, "case {i}: {text}");
            let rows = hook_metric_rows(&text);
            let got: Vec<&str> = rows.iter().map(|(row, _)| row.as_str()).collect();
            assert_eq!(got, want, "case {i}: {text}");
            assert!(rows[0].1 >= min_us, "case {i}: {text}");
            // 手順 5 の cgroup の制限の適用も、起動の成否によらず同じ計測行に出る（#5561）。
            let limits = r#"{"op":"cgroup.apply_default_device_policy","success":1,"failure":0,"#;
            let start_line = text
                .lines()
                .find(|l| l.contains(r#""event":"start_metrics""#));
            assert!(
                start_line.is_some_and(|l| l.contains(limits)),
                "case {i}: {text}"
            );
            assert!(no_probe_remains(), "no probe process may remain");
            // 失敗した start（launch の期限切れを含む）は hook の作業場所を残さず、成功した分は delete の後始末が消す（#5581）。
            let work = env
                .root()
                .join(fandhe_container_supervisor::cdi_start::CDI_HOOK_WORK_DIR_NAME);
            assert_eq!(
                work.join(&id).exists(),
                want_code.is_none(),
                "case {i}: {text}"
            );
            let wait = Duration::from_secs(5);
            fandhe_container_supervisor::container_options::store::remove_stale_bounded(
                &env.root(),
                &cid(&id),
                || true,
                wait,
                wait,
            )
            .expect("remove");
            assert_eq!(
                std::fs::read_dir(&work).expect("read").count(),
                0,
                "case {i}"
            );
        }
    }

    /// シナリオ M の最後: create の後に destination を `/` へ書き換えた start の拒否を、relay の helper の fork が `EAGAIN` で
    /// 記録できないとき、`rejection_audit_record_failed` が副原因 `isolation_fork_again` つきで 1 行出る。拒否の分類は
    /// 変わらない（SEC-4・OCI-4・REPAIR-4・#4931）。`no_writer` なら、ログの出口の専用スレッドも作れない場合を照合する（#4930）。
    fn rejection_fork_again_reaches_the_log(no_writer: bool) {
        super::nproc_limit::require_not_exempt();
        if no_writer {
            super::nproc_limit::require_prlimit();
        }
        let tag = if no_writer { "mn" } else { "mr" };
        let env = Env::new(tag, true, Probe::Exit7);
        let id = format!("sb{tag}{}", std::process::id());
        env.create(&id);
        let path = env.dir.join("bundle/config.json");
        let config = std::fs::read_to_string(&path).expect("read config.json");
        let mount = r#""mounts":[{"destination":"/","type":"bind","source":"/srv/x","options":["rbind"]}],"linux":"#;
        let rewritten = config.replacen(r#""linux":"#, mount, 1);
        assert_ne!(rewritten, config);
        std::fs::write(&path, rewritten).expect("rewrite config.json");

        let log = env.dir.join("hook-start.log");
        let mut cmd = Command::new("systemd-run");
        cmd.args(fandhe_container_supervisor::start_contract::USER_SCOPE_WRAPPER_ARGS)
            .arg(std::env::current_exe().expect("current_exe"))
            .args(["--hook-start", "--limited-rejection-audit"])
            .args(no_writer.then_some("--no-writer"))
            .args(["--orphan-token", run_token(), "--root"])
            .arg(env.root())
            .arg(&id)
            .stderr(std::fs::File::create(&log).expect("create the log file"));
        let mut sup = spawn_reporting(&env, &mut cmd);
        let report = sup.report();
        sup.exit_code();
        let text = std::fs::read_to_string(&log).expect("read the log file");
        assert!(
            matches!(&report, StartReport::Failed { code, .. } if *code == ErrorCode::InvalidArgument),
            "{report:?}: {text}"
        );
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("rejection_audit_record_failed"))
            .collect();
        assert_eq!(
            lines,
            [
                r#"{"component":"supervisor","event":"rejection_audit_record_failed","code":"INTERNAL","primary":"isolation_fork_again"}"#
            ],
            "{text}"
        );
    }

    /// シナリオ M の続き: pod の user・ipc への参加の受理を、relay の helper の fork が `EAGAIN` で記録できなくても、本番の
    /// launcher が起動し（単一スレッドの検査を通る）、`rejection_audit_record_failed` が副原因つきで 1 行出る
    /// （SEC-4・CRI-2・CORE-1・REPAIR-4・#5735）。
    fn unrecorded_acceptance_keeps_the_start(pod: &Pod) {
        super::nproc_limit::require_not_exempt();
        let env = Env::with_pod_user_ipc("ma", Probe::Exit7, pod);
        let id = format!("sbma{}", std::process::id());
        env.create(&id);
        let log = env.dir.join("hook-start.log");
        let mut cmd = Command::new("systemd-run");
        cmd.args(fandhe_container_supervisor::start_contract::USER_SCOPE_WRAPPER_ARGS)
            .arg(std::env::current_exe().expect("current_exe"))
            .args(["--hook-start", "--limited-rejection-audit", "--no-hook"])
            .args(["--orphan-token", run_token(), "--root"])
            .arg(env.root())
            .arg(&id)
            .stderr(std::fs::File::create(&log).expect("create the log file"));
        let mut sup = spawn_reporting(&env, &mut cmd);
        let report = sup.report();
        let exit_code = sup.exit_code();
        let text = std::fs::read_to_string(&log).expect("read the log file");
        assert!(
            matches!(report, StartReport::Started { .. }),
            "{report:?}: {text}"
        );
        assert_eq!(exit_code, 0, "{text}");
        assert_eq!(env.record(&id).status().exit_code(), Some(PROBE_EXIT));
        let lines: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("rejection_audit_record_failed"))
            .collect();
        assert_eq!(
            lines,
            [
                r#"{"component":"supervisor","event":"rejection_audit_record_failed","code":"INTERNAL","primary":"isolation_fork_again"}"#
            ],
            "{text}"
        );
    }

    /// CDI の spec つきの `--hook-start` を委譲 scope で動かし、（start の失敗の分類と文言, 終了コード, 構造化ログ）を返す。
    fn cdi_start(env: &Env, id: &str, spec: &str) -> (Option<(ErrorCode, String)>, i32, String) {
        let (mut sup, log) = spawn_cdi_start(env, id, spec, &[]);
        let failed = match sup.report() {
            StartReport::Started { .. } => None,
            StartReport::Failed { code, message, .. } => Some((code, message.as_str().to_owned())),
            other => panic!("unexpected report {other:?}"),
        };
        let exit_code = sup.exit_code();
        let text = std::fs::read_to_string(&log).expect("read the log file");
        (failed, exit_code, text)
    }

    /// [`cdi_start`] の起動だけを行う。`extra` は `--hook-start` の追加の引数。戻り値は起動した役と、構造化ログのパス。
    /// spec はファイルで渡す（Linux は引数 1 つを 128 KiB までに制限し、超えると `E2BIG` になる）。
    fn spawn_cdi_start(env: &Env, id: &str, spec: &str, extra: &[&str]) -> (Supervisor, PathBuf) {
        let log = env.dir.join("hook-start.log");
        let spec_path = env.dir.join("cdi-spec.yaml");
        std::fs::write(&spec_path, spec).expect("write the CDI spec");
        let mut cmd = Command::new("systemd-run");
        cmd.args(fandhe_container_supervisor::start_contract::USER_SCOPE_WRAPPER_ARGS)
            .arg(std::env::current_exe().expect("current_exe"))
            .args(["--hook-start", "--cdi-spec"])
            .arg(&spec_path)
            .args(extra)
            .arg("--root")
            .arg(env.root())
            .arg(id)
            .stderr(std::fs::File::create(&log).expect("create the log file"));
        (spawn_reporting(env, &mut cmd), log)
    }

    /// [`start_resolves_names_with_both_layouts`] の chroot の中で、本番の `resolve_for_start` に名前を解決させ、mounts を 1 行ずつ出す。
    pub fn cdi_resolve() {
        let options = ContainerOptions::default()
            .with_cdi(vec!["example.com/gpu=0".to_owned()], CdiEnv::new(vec![]));
        let recorder = OpRecorder::new();
        let plan = CdiStartPlan::resolve_for_start(&options, Path::new("/bundle"), None, &recorder)
            .expect("resolve the CDI names")
            .expect("a CDI plan");
        for mount in plan.mounts() {
            let source = mount.source().expect("a bind source");
            println!("{} {}", source.display(), mount.destination().display());
        }
    }

    /// 本番の start の名前解決（`CdiStartPlan::resolve_for_start`）が、`/etc/cdi` の spec に、ホスト側は `/`・コンテナ側は bundle の
    /// rootfs で検出した usr-merge を別々に当てる（GPU-1・GPU-2・#5573）。ほかの照合は計画を差し替えるので、ここだけが通る。
    ///
    /// spec のディレクトリは `/` まで root 所有を要るので、自分を root に写した user namespace で、試験の木へ chroot して呼ぶ。
    /// 木は `/lib` だけ、bundle の rootfs は `/sbin` だけを `usr/` へまとめ、取り違えと検出の抜けを見分ける。
    fn start_resolves_names_with_both_layouts() {
        let env = Env::new("resolve", true, Probe::Exit7);
        let root = env.dir.join("host");
        let ld = super::rootfs::make_rootfs(&root, super::rootfs::ProcDir::Create);
        usr_merge_rootfs(&root);
        let merged = root.join("bundle/rootfs/usr/sbin");
        std::fs::create_dir_all(&merged).expect("create the container rootfs");
        std::os::unix::fs::symlink("usr/sbin", root.join("bundle/rootfs/sbin")).expect("symlink");
        std::fs::create_dir(root.join("etc/cdi")).expect("create etc/cdi");
        let config = r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"}}"#;
        std::fs::write(root.join("bundle/config.json"), config).expect("write config.json");
        let spec = "cdiVersion: \"0.7.0\"\nkind: example.com/gpu\ndevices:\n  - name: \"0\"\n    containerEdits:\n      \
                    mounts: [{hostPath: /lib/a, containerPath: /lib/a, options: [bind]}, \
                    {hostPath: /sbin/b, containerPath: /sbin/b, options: [bind]}]\n";
        std::fs::write(root.join("etc/cdi/gpu.yaml"), spec).expect("write the CDI spec");
        // 信頼の検査は group / other の書き込みを拒否する。umask に依らせない。
        for (path, mode) in [
            ("", 0o755),
            ("etc", 0o755),
            ("etc/cdi", 0o755),
            ("etc/cdi/gpu.yaml", 0o644),
        ] {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(root.join(path), mode).expect("chmod");
        }
        let enter = r#"mount --rbind /proc "$1/proc" && exec chroot "$1" /probe --cdi-resolve"#;
        let mut unshare = Command::new("unshare");
        unshare
            .args(["-r", "-m", "--", "/bin/sh", "-c", enter, "sh"])
            .arg(&root)
            .env("LD_LIBRARY_PATH", ld);
        let out = run_bounded(&mut unshare, REPORT_TIMEOUT);
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            "/usr/lib/a /lib/a\n/sbin/b /usr/sbin/b\n",
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// PoC-14 の 7 hook（`nvidia-cdi-hook` の副コマンドの順）に相当する書き込み。rootfs を cwd にして走らせる。
    /// 3 件目（`enable-cuda-compat`）は PoC-14 で書き込みが無かったため何も書かない。
    const HOOK_STUBS: [&str; 7] = [
        "mkdir -p usr/lib/x86_64-linux-gnu/gbm && ln -s ../libnvidia-allocator.so.1 usr/lib/x86_64-linux-gnu/gbm/nvidia-drm_gbm.so",
        "mkdir -p usr/lib/x86_64-linux-gnu/vdpau && ln -s libcuda.so.1 usr/lib/x86_64-linux-gnu/libcuda.so && ln -s libvdpau_nvidia.so.1 usr/lib/x86_64-linux-gnu/vdpau/libvdpau_nvidia.so",
        "true",
        "mkdir -p etc/ld.so.conf.d && echo /usr/lib/x86_64-linux-gnu > etc/ld.so.conf.d/00-nvcr-1.conf && : > etc/ld.so.cache",
        "mkdir -p run/nvidia-ctk-hooku2 && echo 'ModifyDeviceFiles: 0' > run/nvidia-ctk-hooku2/nvct-params",
        "mkdir -p etc/nvidia/nvidia-application-profiles-rc.d && echo '{}' > etc/nvidia/nvidia-application-profiles-rc.d/10-container.conf",
        "mkdir -p dev/dri/by-path && ln -s ../card1 dev/dri/by-path/pci-0000:01:00.0-card",
    ];

    /// シナリオ N: `root.readonly` が真の bundle で、CDI の mounts と createContainer hook を本番の launcher で適用する
    /// （GPU-1・GPU-2・GPU-8・SEC-1・#5573）。
    ///
    /// - mounts: spec の `/lib/...` は、ホスト・rootfs の両方の usr-merge を検出して `/usr/lib/...` へ直り、実 namespace の
    ///   mountinfo に `ro,nosuid,nodev,noexec` で 1 件だけ出る
    /// - hook: 7 件が rootfs へ書けて、その書き込みが残り、init の rootfs は読み取り専用（`EROFS` = 30）
    /// - 名前解決: 本番の `resolve_for_start` は [`start_resolves_names_with_both_layouts`] が受け持つ
    /// - 拒否: 途中で rootfs が読み取り専用になったら、次の hook を走らせず `FailedPrecondition` で失敗する。最初から
    ///   読み取り専用の rootfs の拒否は gpu の `cdi_hook_rootfs_read_only.rs`（同じ検査の関数）
    fn scenario_n_cdi_on_read_only_rootfs() {
        start_resolves_names_with_both_layouts();
        let start = |tag: &str, hooks: &dyn Fn(&Env) -> Vec<String>| {
            let env = Env::new(tag, true, Probe::CdiRootfs);
            let bundle = env.dir.join("bundle");
            usr_merge_rootfs(&bundle.join("rootfs"));
            let config = std::fs::read_to_string(bundle.join("config.json")).expect("config");
            let config = config.replace(r#""readonly":false"#, r#""readonly":true"#);
            std::fs::write(bundle.join("config.json"), config).expect("write config.json");
            let id = format!("sb{tag}{}", std::process::id());
            env.create(&id);
            let hooks: Vec<String> = hooks(&env)
                .iter()
                .map(|b| {
                    let rootfs = bundle.join("rootfs");
                    let body = format!("set -e; cd \"$1\"; {b}");
                    let args = ["h", "-c", &body, "h", rootfs.to_str().expect("UTF-8")];
                    format!("{{hookName: createContainer, path: /bin/sh, args: {args:?}}}")
                })
                .collect();
            let spec = format!(
                "cdiVersion: \"0.7.0\"\nkind: example.com/gpu\ndevices:\n  - name: \"0\"\n    \
                 containerEdits:\n      mounts: [{{hostPath: {CDI_HOST_FILE}, containerPath: {CDI_CONTAINER_FILE}, \
                 options: [ro, nosuid, nodev, noexec, bind]}}]\n      hooks: [{}]\n",
                hooks.join(", ")
            );
            let outcome = cdi_start(&env, &id, &spec);
            assert!(no_probe_remains(), "no probe process may remain");
            (env, id, outcome)
        };

        let (env, id, (failed, exit_code, text)) =
            start("n0", &|_| HOOK_STUBS.map(String::from).to_vec());
        assert_eq!((failed, exit_code), (None, 0), "{text}");
        let log = fandhe_container_supervisor::logs::container_log_dir(&env.root())
            .join(format!("{id}.log"));
        let log = std::fs::read_to_string(log).expect("read the container log");
        let got: Vec<&str> = log.lines().collect();
        let content = std::fs::read_to_string(CDI_HOST_FILE).expect("read the CDI mount source");
        let content = format!("stdout FILE {CDI_CONTAINER_FILE} {:?}", Some(content));
        assert_eq!(
            got,
            [
                "stdout MOUNT / ro",
                "stdout MOUNT /usr/lib/cdi-n/os-release ro,nosuid,nodev,noexec",
                r#"stdout LINK /lib Some("usr/lib")"#,
                r#"stdout LINK /usr/lib/x86_64-linux-gnu/gbm/nvidia-drm_gbm.so Some("../libnvidia-allocator.so.1")"#,
                r#"stdout LINK /usr/lib/x86_64-linux-gnu/libcuda.so Some("libcuda.so.1")"#,
                r#"stdout LINK /usr/lib/x86_64-linux-gnu/vdpau/libvdpau_nvidia.so Some("libvdpau_nvidia.so.1")"#,
                r#"stdout LINK /dev/dri/by-path/pci-0000:01:00.0-card Some("../card1")"#,
                r#"stdout FILE /etc/ld.so.conf.d/00-nvcr-1.conf Some("/usr/lib/x86_64-linux-gnu\n")"#,
                r#"stdout FILE /run/nvidia-ctk-hooku2/nvct-params Some("ModifyDeviceFiles: 0\n")"#,
                r#"stdout FILE /etc/nvidia/nvidia-application-profiles-rc.d/10-container.conf Some("{}\n")"#,
                &content,
                "stdout WRITE /usr/lib/x86_64-linux-gnu/workload Err(Some(30))",
                "stdout WRITE /etc/ld.so.cache Err(Some(30))",
            ],
            "{text}"
        );

        let (env, _, (failed, _, text)) = start("n1", &|env| {
            let marker = env.dir.join("ran");
            vec![
                r#"mount -o remount,bind,ro "$1""#.to_owned(),
                format!("echo ran > {}", marker.display()),
            ]
        });
        assert_eq!(
            failed,
            Some((
                ErrorCode::FailedPrecondition,
                "container launch failed in the prepare_rootfs stage".to_owned()
            )),
            "{text}"
        );
        let rows: Vec<String> = hook_metric_rows(&text).into_iter().map(|r| r.0).collect();
        assert_eq!(
            rows,
            [
                "start pre_pivot_hook 1/1",
                "start pre_pivot_hook.FAILED_PRECONDITION 0/1"
            ],
            "{text}"
        );
        assert!(
            !env.dir.join("ran").exists(),
            "a hook ran on a read-only rootfs"
        );
        println!(
            "supervisor_bin_real: scenario=N ok (CDI on a read-only rootfs: the mount was normalized for usr-merge and kept ro,nosuid,nodev,noexec; the production name lookup applied the host and the rootfs layouts separately; 7 hooks wrote before / became read-only; no hook ran after the rootfs turned read-only)"
        );
    }

    /// コンテナの PID 1。hostname と rootfs への書き込みの結果を出し、親が `/proc` から証跡を読み終えて fifo へ書くまで待ってから、
    /// 引数のワークロードを走らせる。再 launch されないよう常に 0 で終わる。
    const CUDA_INIT: &str = "read -r h </proc/sys/kernel/hostname; echo \"HOSTNAME $h\"; \
        { echo x >/fc-write; } 2>&1; read -r _ </fc-cuda-io/go; \"$@\"; echo \"EXIT $?\"";

    /// CUDA ワークロードの試行の入力。実物の GPU（[`cuda_workload`]）と代役（シナリオ O）が同じ [`cuda_trial`] を通す。
    struct CudaCase {
        /// CDI の spec。`@ROOTFS@` は rootfs の絶対パスに置き換える（代役の hook 用）。
        spec: String,
        devices: String,
        /// rootfs の雛形。`None` は試験バイナリだけの usr-merge の rootfs。
        template: Option<PathBuf>,
        /// rootfs の中のワークロード。
        workload: String,
        /// 行列の一辺。
        n: usize,
    }

    /// 1 試行の結果（最大相対誤差・ワークロードが出した GPU の名前・層 B の報告）。
    type CudaOutcome = (f64, String, LayerBReport);

    /// CDI つきのコンテナを本番の launcher で 1 回起動し、次を照合する（GPU-1・GPU-2・GPU-8・CORE-3・REPAIR-12・#5573）。
    /// 偶数回目は `root.readonly` を真にする。証跡はコンテナの自己申告でなく `/proc/<PID 1>` から読む（hostname を除く）。
    ///
    /// - 分離: pid・mnt・uts・ipc の namespace・hostname・PID 1・mount ID がホストと別
    /// - CDI: mounts の指定した属性が mountinfo に、deviceNodes の番号が `/dev` に出て、hook が全件成功する
    /// - 層 B: `create-symlinks` の `--link` の全件が、その hook の前後の差として作られる
    /// - 計算: 出力の行列が CPU の参照値と相対誤差 1e-3 以内
    fn cuda_trial(case: &CudaCase, trial: u32) -> CudaOutcome {
        let read_only = trial.is_multiple_of(2);
        let hostname = format!("fc-gpu-cuda-{trial}");
        let env = Env::new(&format!("cuda{trial}"), true, Probe::Exit7);
        let (bundle, io, copies) = (
            env.dir.join("bundle"),
            env.dir.join("io"),
            env.dir.join("copies"),
        );
        let rootfs = bundle.join("rootfs");
        if let Some(template) = &case.template {
            std::fs::remove_dir_all(&rootfs).expect("remove the probe rootfs");
            let mut cp = Command::new("cp");
            cp.args(["-a", "--"]).args([template, &rootfs]);
            run_bounded(&mut cp, Duration::from_secs(600));
            // `cp -a` は symlink の雛形をそのまま写す。辿ると、以降の書き込みが利用者の雛形の本体へ届く（SEC-1）。
            assert!(
                std::fs::symlink_metadata(&rootfs).is_ok_and(|m| m.is_dir()),
                "PRECONDITION: the rootfs template must be a real directory"
            );
        } else {
            super::rootfs::add_host_sh_libraries(&rootfs);
            usr_merge_rootfs(&rootfs);
            // hook の実行ファイルと祖先は group / other が書けると拒否される。umask に依らせない。
            for path in [&bundle, &rootfs, &rootfs.join("probe")] {
                let mode = std::fs::Permissions::from_mode(0o755);
                std::fs::set_permissions(path, mode).expect("chmod");
            }
        }
        for dir in [&io, &copies, &rootfs.join("fc-cuda-io")] {
            std::fs::create_dir(dir).expect("create a work directory");
        }
        let config = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs","readonly":{read_only}}},"hostname":"{hostname}",
"process":{{"user":{{"uid":0,"gid":0}},"args":["/bin/sh","-c",{CUDA_INIT:?},"sh",{:?},"{}","/fc-cuda-io/a.f32","/fc-cuda-io/b.f32","/fc-cuda-io/c.f32"],
"env":["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin","HOME=/root","CUDA_CACHE_DISABLE=1"],"cwd":"/"}},
"mounts":[{{"destination":"/fc-cuda-io","type":"bind","source":{io:?},"options":["bind","rw"]}}],
"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"uts"}},{{"type":"ipc"}},{{"type":"user"}}]}}}}"#,
            case.workload, case.n
        );
        std::fs::write(bundle.join("config.json"), config).expect("write config.json");

        let a = gen_matrix(0x9e37_79b9 ^ trial, case.n * case.n);
        let b = gen_matrix(0x85eb_ca6b ^ trial.wrapping_mul(7919), case.n * case.n);
        std::fs::write(io.join("a.f32"), f32s_to_le(&a)).expect("write a");
        std::fs::write(io.join("b.f32"), f32s_to_le(&b)).expect("write b");
        let fifo = io.join("go");
        run_bounded(Command::new("mkfifo").arg(&fifo), REPORT_TIMEOUT);
        // 両方向で開くので、相手を待たずに開けて、コンテナが読む前に書ける。
        let mut go = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&fifo)
            .expect("open the fifo");

        let spec = case
            .spec
            .replace("@ROOTFS@", rootfs.to_str().expect("UTF-8"));
        let (_, edits) = cdi_edits(&spec, &case.devices, &bundle);
        let hooks = validate_create_container_hooks(edits.hooks()).expect("hooks");
        let layout = detect_usr_merge_layout(&rootfs).expect("rootfs layout");
        let current = copies.join("current");
        let coverage =
            HookWindowCoverage::new(&current, per_hook_expected(&hooks, &layout).expect("links"))
                .with_repeated(per_hook_repeated(&hooks, &layout).expect("repeated links"));

        let id = format!("sbcuda{trial}x{}", std::process::id());
        env.create(&id);
        let copies_arg = copies.to_str().expect("UTF-8");
        let extra = ["--cdi-devices", &case.devices, "--copies", copies_arg];
        let (mut sup, log) = spawn_cdi_start(&env, &id, &spec, &extra);
        let pid = match sup.report() {
            StartReport::Started { pid, .. } => pid,
            other => panic!(
                "trial {trial}: {other:?}\n{}",
                read_text_capped(&log, TEXT_MAX).unwrap_or_else(|e| e)
            ),
        };

        let ident = |proc: &str, hostname: String| {
            let info = read_text_capped(format!("{proc}/mountinfo"), TEXT_MAX).expect("mountinfo");
            let mounts = parse_mountinfo(&info);
            let nspid = status_field(&format!("{proc}/status"), "NSpid:").expect("NSpid");
            let ident = NsIdent {
                ns: ["pid", "mnt", "uts", "ipc"].map(|n| ns_link(&format!("{proc}/ns/{n}"))),
                hostname,
                self_pid: nspid
                    .split_whitespace()
                    .next_back()
                    .and_then(|p| p.parse().ok())
                    .expect("the last NSpid"),
                mount_ids: mounts.iter().map(|m| m.id).collect(),
            };
            (ident, mounts)
        };
        let proc = format!("/proc/{pid}");
        let (mut container, mounts) = ident(&proc, String::new());
        let host_name =
            std::fs::read_to_string("/proc/sys/kernel/hostname").expect("read the hostname");
        let (host, _) = ident("/proc/self", host_name.trim_end().to_owned());
        let options = |target: &str| {
            let entry = mounts.iter().rev().find(|m| m.mountpoint == target);
            &entry
                .unwrap_or_else(|| panic!("trial {trial}: {target} is not mounted"))
                .options
        };
        // `/proc` がコンテナの pid namespace の procfs である（ホストのものなら多数の pid が並ぶ）。
        let pids: Vec<u32> = std::fs::read_dir(format!("{proc}/root/proc"))
            .expect("read the container /proc")
            .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        assert_eq!(pids, [1], "trial {trial}: pids in the container /proc");
        let root_mode = if read_only { "ro" } else { "rw" };
        assert!(
            options("/").iter().any(|o| o == root_mode),
            "trial {trial}: / is not {root_mode}"
        );
        let binds = cdi_bind_mounts(&edits).expect("CDI mounts");
        for bind in &binds {
            let got = options(bind.destination());
            for (want, flag) in [
                (bind.read_only(), "ro"),
                (bind.nosuid(), "nosuid"),
                (bind.nodev(), "nodev"),
                (bind.noexec(), "noexec"),
            ] {
                assert!(
                    !want || got.iter().any(|o| o == flag),
                    "trial {trial}: {flag} is missing on {}: {got:?}",
                    bind.destination()
                );
            }
        }
        for node in edits.device_nodes() {
            let rdev = |path: &str| {
                let meta = std::fs::metadata(path).unwrap_or_else(|e| panic!("stat {path}: {e}"));
                (meta.file_type().is_char_device(), meta.rdev())
            };
            let host_path = node.host_path.as_deref().unwrap_or(&node.path);
            let want = rdev(host_path);
            assert_eq!(
                rdev(&format!("{proc}/root{}", node.path)),
                want,
                "{host_path}"
            );
            assert!(want.0, "{host_path} is not a character device");
        }

        go.write_all(b"go\n").expect("release the container");
        let exit_code = sup.exit_code();
        let text = read_text_capped(&log, TEXT_MAX).expect("read the log file");
        let out = fandhe_container_supervisor::logs::container_log_dir(&env.root())
            .join(format!("{id}.log"));
        let out = read_text_capped(out, TEXT_MAX).expect("read the container log");
        assert_eq!(exit_code, 0, "trial {trial}: {out}\n{text}");
        let field = |key: &str| out.lines().find_map(|l| l.strip_prefix(key));
        assert_eq!(field("stdout EXIT "), Some("0"), "trial {trial}: {out}");
        assert_eq!(
            (
                out.contains("Read-only file system"),
                rootfs.join("fc-write").exists()
            ),
            (read_only, !read_only),
            "trial {trial}: {out}"
        );
        container.hostname = field("stdout HOSTNAME ").unwrap_or_default().to_owned();
        check_isolation(&host, &container, &hostname)
            .unwrap_or_else(|e| panic!("trial {trial}: {e}"));
        let device = field("stdout cuda_device=").unwrap_or_default().to_owned();
        assert!(!device.is_empty(), "trial {trial}: no cuda_device: {out}");

        // 挟んだ写しの分（hook の数 + 1）も hook として数える。
        let rows: Vec<String> = hook_metric_rows(&text).into_iter().map(|r| r.0).collect();
        let want = format!("start pre_pivot_hook {}/0", 2 * hooks.len() + 1);
        assert_eq!(rows, [want], "trial {trial}: {text}");
        let show = |n: usize| {
            if n > 0 {
                std::fs::rename(&current, copies.join(format!("seen-{n}"))).expect("put away");
            }
            std::fs::rename(copies.join(n.to_string()), &current).expect("show the copy");
        };
        show(0);
        coverage.begin();
        for i in 0..hooks.len() {
            show(i + 1);
            coverage.on_hook_done(i, true);
        }
        let links = coverage.finish();
        links.assert_pass();

        let c = read_capped(io.join("c.f32"), case.n * case.n * 4).expect("read c");
        let c = le_to_f32s(&c, case.n).unwrap_or_else(|e| panic!("trial {trial}: {e}"));
        let rows = sample_rows(case.n);
        let reference = cpu_reference_rows(&a, &b, case.n, &rows);
        let (err, nonfinite) = max_rel_err(&c, &reference, &rows, case.n);
        assert!(
            nonfinite == 0 && err <= MAX_REL_ERR,
            "trial {trial}: max relative error {err:e} (non-finite: {nonfinite})"
        );
        println!(
            "trial {trial}: ok root={root_mode} max_rel_err={err:e} cuda_device={device} hooks={} device_nodes={} binds={} symlinks={}/{}",
            hooks.len(),
            edits.device_nodes().len(),
            binds.len(),
            links.created_symlinks,
            links.expected_links
        );
        (err, device, links)
    }

    /// CUDA ワークロードと create-symlinks の層 B の実機の試行（GPU-2・GPU-8・TASK-127.5・TASK-127.6・#5573）。実物の GPU・CDI の
    /// spec・rootfs の雛形・ワークロードを環境変数で受け、5 回中 5 回の成功を求める。前提が欠けたら飛ばさずに `PRECONDITION:` で
    /// 失敗する。必要環境と手順は `docs/verification/real-machine-tests.md`。
    pub fn cuda_workload() {
        const TRIALS: u32 = 5;
        let _scratch_cleanup = super::scratch_root::ScratchRootCleanup;
        require_non_root();
        let var = |name: &str| {
            let name = format!("FANDHE_CONTAINER_GPU_TEST_{name}");
            std::env::var(&name).unwrap_or_else(|_| panic!("PRECONDITION: {name} is not set"))
        };
        let path_var = |name: &str, absolute: bool| {
            let value = var(name);
            let path = Path::new(&value);
            let up = path.components().any(|c| c == Component::ParentDir);
            assert!(
                !up && (path.is_absolute() || !absolute),
                "PRECONDITION: {name} must be a path without '..' (absolute for CDI_SPEC and ROOTFS): {value}"
            );
            value
        };
        let devices = cuda_devices(&var("CDI_DEVICES")).unwrap_or_else(|e| panic!("{e}"));
        let (spec_path, template, workload) = (
            path_var("CDI_SPEC", true),
            path_var("ROOTFS", true),
            path_var("WORKLOAD", false),
        );
        let spec = read_text_capped(&spec_path, CDI_SPEC_MAX_INPUT_BYTES)
            .unwrap_or_else(|e| panic!("PRECONDITION: cannot read the CDI spec: {e}"));
        for path in [
            format!("{template}/bin/sh"),
            format!("{template}/{workload}"),
        ] {
            assert!(
                std::fs::metadata(&path).is_ok(),
                "PRECONDITION: {path} is missing"
            );
        }
        let case = CudaCase {
            spec,
            devices,
            template: Some(PathBuf::from(template)),
            workload,
            n: 1024,
        };
        let parsed = parse_cdi_spec(&case.spec).expect("PRECONDITION: CDI spec");
        let edits = aggregate(&parsed, &case.devices);
        assert!(
            !edits.device_nodes().is_empty() && !edits.mounts().is_empty(),
            "PRECONDITION: the CDI spec must provide deviceNodes and mounts"
        );
        let hooks = validate_create_container_hooks(edits.hooks()).expect("PRECONDITION: hooks");
        let links = per_hook_expected(&hooks, &UsrMergeLayout::split());
        assert!(
            links
                .expect("PRECONDITION: --link")
                .iter()
                .flatten()
                .any(|links| !links.is_empty()),
            "PRECONDITION: the CDI spec has no create-symlinks hook with --link"
        );
        let outcomes: Vec<CudaOutcome> = (1..=TRIALS).map(|t| cuda_trial(&case, t)).collect();
        let worst = outcomes.iter().map(|o| o.0).fold(0.0, f64::max);
        let (_, device, links) = outcomes.last().expect("at least one trial");
        println!(
            "gpu2_cuda_workload: {TRIALS}/{TRIALS} trials passed (max_rel_err={worst:e} <= 1e-3, cuda_device={device}, pid/mnt/uts/ipc namespaces isolated)"
        );
        println!(
            "gpu2_symlink_coverage_real: {TRIALS}/{TRIALS} trials matched {} links created by nvidia-cdi-hook create-symlinks (hooks={}, missing=0 wrong_target=0 unexpected=0 preexisting=0)",
            links.expected_links, links.verified_hooks
        );
    }

    /// シナリオ O の代役。`create-symlinks` の hook なら `--link <target>::<link>` を `rootfs` の下に作り、それ以外はワークロードとして
    /// `<n> <a> <b> <c>` の行列積を CPU で計算する（契約は `crates/gpu/tests/cuda/matmul.cu`）。
    pub fn stand_in(rootfs: &Path) {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if args.first().is_some_and(|a| a == "create-symlinks") {
            for (target, link) in args.iter().filter_map(|a| a.split_once("::")) {
                let link = rootfs.join(link.trim_start_matches('/'));
                std::fs::create_dir_all(link.parent().expect("parent")).expect("create parents");
                std::os::unix::fs::symlink(target, &link).expect("symlink");
            }
            return;
        }
        let [n, a, b, c] = args.as_slice() else {
            panic!("usage: <n> <a> <b> <c>");
        };
        let n: usize = n.parse().expect("n");
        let read = |path: &str| {
            le_to_f32s(&read_capped(path, n * n * 4).expect("read"), n).expect("matrix")
        };
        let rows: Vec<usize> = (0..n).collect();
        let product = cpu_reference_rows(&read(a), &read(b), n, &rows);
        let product: Vec<f32> = product.into_iter().flatten().map(|v| v as f32).collect();
        std::fs::write(c, f32s_to_le(&product)).expect("write c");
        println!("cuda_device=stand-in");
    }

    /// シナリオ O: CUDA の実機の試行（[`cuda_trial`]）を、GPU の無い環境で代役を使って読み書き可・読み取り専用の rootfs で 1 回ずつ
    /// 通す（GPU-1・GPU-2・GPU-8・#5573）。GPU・本物の `nvidia-cdi-hook` の動作は照合しない。
    ///
    /// 2 件目の hook は同じ親に別の symlink を作る（`update-ldcache` の役）。3 件目は先行の link を重ねて挙げず、`/lib` 側の表記と、
    /// rootfs とは別の tmpfs の `/dev` の下に作る。最後に、照合の失敗でコンテナと supervisor が残らないことを見る。
    fn scenario_o_cuda_trial_with_stand_ins() {
        let sh = std::fs::canonicalize("/bin/sh").expect("resolve /bin/sh");
        let hook = |links: &str| {
            format!(
                "{{hookName: createContainer, path: '@ROOTFS@/probe', env: ['FC_STANDIN=@ROOTFS@'], args: [nvidia-cdi-hook, create-symlinks, {links}]}}"
            )
        };
        // 引数 1 つの上限（128 KiB）を超える spec でも起動できることを、意味の無いコメントの行で確かめる（#5592）。
        let padding = format!("# {}\n", "x".repeat(1021)).repeat(192);
        let case = CudaCase {
            spec: format!(
                "{padding}cdiVersion: \"0.7.0\"\nkind: example.com/gpu\ndevices:\n  - name: \"0\"\n    containerEdits:\n      \
                 deviceNodes: [{{path: /dev/fc-null, hostPath: /dev/null}}]\ncontainerEdits:\n  env: [FC_STANDIN=1]\n  \
                 mounts: [{{hostPath: {}, containerPath: /bin/sh, options: [ro, nosuid, nodev, bind]}}]\n  hooks:\n    \
                 - {}\n    - {{hookName: createContainer, path: /bin/ln, args: [ln, -s, x, '@ROOTFS@/usr/lib/fc/other.so']}}\n    - {}\n",
                sh.display(),
                hook(
                    "--link, 'libcuda.so.1::/usr/lib/fc/libcuda.so', --link, '../a.so.1::/usr/lib/fc/gbm/a.so'"
                ),
                hook(
                    "--link, 'libnv.so.1::/lib/fc/libnv.so', --link, '../card1::/dev/dri/by-path/pci-0000:01:00.0-card'"
                ),
            ),
            devices: "0".to_owned(),
            template: None,
            workload: "/probe".to_owned(),
            n: 64,
        };
        for trial in 1..=2 {
            let (_, device, links) = cuda_trial(&case, trial);
            assert_eq!(
                (
                    device.as_str(),
                    links.verified_hooks,
                    links.created_symlinks
                ),
                ("stand-in", 2, 4)
            );
        }
        failed_check_leaves_no_process();
        println!(
            "supervisor_bin_real: scenario=O ok (the CUDA trial ran with stand-ins for the GPU workload and nvidia-cdi-hook on a writable and a read-only rootfs: namespaces isolated, CDI mounts, device node and env applied, every create-symlinks link matched, product verified; no GPU was used)"
        );
    }

    /// 起動の後の照合が落ちて巻き戻っても、SIGTERM を待つコンテナと supervisor が残らない（REPAIR-5・SUP-5）。
    fn failed_check_leaves_no_process() {
        let env = Env::new("unwind", true, Probe::Term);
        let id = format!("sbunwind{}", std::process::id());
        env.create(&id);
        let sup = spawn_supervisor(&env, &id, None);
        let sup_pid = sup.child.id();
        let StartReport::Started { pid } = sup.report() else {
            panic!("the supervisor must start");
        };
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _sup = sup;
            // panic の表示を出さずに巻き戻す。
            std::panic::resume_unwind(Box::new(()));
        }));
        assert!(unwound.is_err());
        let left = [sup_pid, pid.get()].map(|p| Path::new(&format!("/proc/{p}")).exists());
        assert_eq!(left, [false, false], "supervisor, container");
        let events = |text: &str| Ok(format!("{text}\nfrozen 0\n"));
        let error = |kind: std::io::ErrorKind| Err(std::io::Error::from(kind));
        let judged = [
            events("populated 1"),
            events("populated 0"),
            error(std::io::ErrorKind::NotFound),
            error(std::io::ErrorKind::PermissionDenied),
        ]
        .map(|events| scope_is_empty(&events));
        assert_eq!(judged, [false, true, true, false], "scope_is_empty");
    }

    /// rootfs の `/lib`・`/lib64` を `usr/` の下へ移して symlink にする（usr-merge のイメージの形）。
    fn usr_merge_rootfs(rootfs: &Path) {
        for name in ["lib", "lib64"] {
            let (top, merged) = (rootfs.join(name), rootfs.join("usr").join(name));
            std::fs::create_dir_all(&merged).expect("create the merged directory");
            if top.exists() {
                for entry in std::fs::read_dir(&top).expect("read the directory") {
                    let entry = entry.expect("directory entry");
                    std::fs::rename(entry.path(), merged.join(entry.file_name())).expect("move");
                }
                std::fs::remove_dir(&top).expect("remove the moved directory");
            }
            std::os::unix::fs::symlink(format!("usr/{name}"), &top).expect("symlink");
        }
    }

    /// 構造化ログの計測の行から、hook の op だけを（`<start か restart> <op> <成功>/<失敗>`, 最長の所要〔マイクロ秒〕）で取り出す。
    fn hook_metric_rows(text: &str) -> Vec<(String, u64)> {
        let mut rows = Vec::new();
        for line in text.lines() {
            let Some((head, ops)) = line.split_once(r#"_metrics","ops":["#) else {
                continue;
            };
            let event = head.rsplit('"').next().expect("event");
            for op in ops
                .split("{\"op\":\"")
                .filter(|o| o.starts_with("pre_pivot_"))
            {
                let (name, rest) = op.split_once('"').expect(op);
                let number = |key: &str| -> u64 {
                    let (_, value) = rest.split_once(&format!("\"{key}\":")).expect(op);
                    let digits: String = value.chars().take_while(char::is_ascii_digit).collect();
                    digits.parse().expect(op)
                };
                let (success, failure) = (number("success"), number("failure"));
                let row = format!("{event} {name} {success}/{failure}");
                rows.push((row, number("max_us")));
            }
        }
        rows
    }

    /// スコープ配下に `id` を含む子 cgroup が残っているかを返す。
    /// スコープ自体が無い（`NotFound`）場合は「残っていない」と明示して扱い、
    /// それ以外の読み取り失敗は握りつぶさず panic させる（検証が空振りしないようにする）。
    fn container_cgroup_leftover(scope_dir: &std::path::Path, id: &str) -> bool {
        match std::fs::read_dir(scope_dir) {
            Ok(d) => d
                .flatten()
                .any(|e| e.file_name().to_string_lossy().contains(id)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => panic!("cannot inspect scope dir {}: {e}", scope_dir.display()),
        }
    }
}

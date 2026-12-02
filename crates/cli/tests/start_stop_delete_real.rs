//! CLI の実バイナリだけで、本番の rootless の `start` から `stop`・`delete` までを通す実機前提の通し試験
//! （#2450・CORE-4・CORE-3・OCI-6・SUP-1・SUP-4・CLI-1・REPAIR-5・REPAIR-12。TASK-157 追補・TASK-79 追補。
//! 関連: #2062・#1621・`docs/verification/rootless-start-cgroup.md` のシナリオ 2）。
//!
//! `create` → `start`（CLI が `systemd-run --user --scope -p Delegate=yes` で supervisor を新 scope に包み、
//! supervisor が core の本番 launcher を in-process で呼ぶ）→ `list` → `logs` → `stop`（制御チャネル経由の SIGTERM）→
//! `list`（Stopped）→ `delete` → 2 回目の `delete` を、各段の終了コード・stdout・stderr・状態記録の具体値で照合し、
//! 最後に cgroup・状態ディレクトリ・`supervisor.sock`・ログ・プロセスの残骸が無いことを確かめる。
//!
//! # 既存の試験との分担（重複させない）
//! - `crates/supervisor/tests/supervisor_bin_real.rs`: supervisor の bin を直接起動し、stop は `ControlSignaler` を直接、
//!   delete は補助役が core を直接呼ぶ。seccomp 通知・ID 写像・NSpid・restart の fail-closed・起動失敗の後始末はそちらが担う。
//!   本試験はそれらを照合しない
//! - `start_scope_real.rs`（CLI が supervisor を新 scope で一人にすること）・`delete_cgroup_real.rs`（delete の cgroup 削除。
//!   状態は試験側で合成）・`start_recover_real.rs`（中断された予約の回復）とも範囲が異なる
//!
//! 同じ実行ファイルが 2 役を持つ。親（既定）は `--ignored` のときだけ実機シナリオを動かす。コンテナ内のプローブ
//! （`--container-probe`）は SIGTERM のハンドラ（`_exit(43)`）を登録して `READY_TERM` を出し、最大 60 秒待つ。
//! PID 1 は `SIG_DFL` のシグナルを受けないため、ハンドラ無しでは SIGTERM が捨てられ寿命切れを停止と取り違える（REPAIR-3）。
//!
//! # 必要環境
//! Linux 6.12 以上（Landlock ABI 6 以上）・cgroup v2・非 root・非特権 user namespace・`systemd-run --user`（user マネージャ）。
//! 試験全体を `systemd-run --user --scope -p Delegate=yes` で包んで実行する（CLI の `delete` は自分の cgroup から委譲を検出する）。
//! 事前に `cargo build -p fandhe-container-supervisor` を行う。CLI と supervisor は作業ディレクトリへ 0755 でコピーして使い、
//! 特権ランチャーは置かない（置くと CLI が rootful のインストールとみなす）。前提が欠けたら skip ではなく失敗する。
//!
//! # 実機前提テストとしての分離
//! `-- --ignored` 指定時のみ実行する（ci.md「実機前提テスト」）。未指定は案内を出して成功する。
//!
//! ```text
//! cargo build -p fandhe-container-supervisor
//! cargo test -p fandhe-container-cli --test start_stop_delete_real --no-run
//! systemd-run --user --scope -p Delegate=yes <target/debug/deps/start_stop_delete_real-XXXX> --ignored
//! ```
//!
//! # create の起動オプションと `start --audit-policy` の観測（#2761・SUP-12・SEC-4・CLI-1）
//! create に `--ulimit nofile=256:512` と `--env FANDHE_OPT_PROBE=observed-2761` を付け、start に `--audit-policy best-effort` を付ける。
//! プローブはコンテナ内の `/proc/self/limits` の `Max open files` の soft / hard と、`/proc/self/environ` の
//! `FANDHE_OPT_PROBE` の値を `OPT_NOFILE <soft> <hard>`・`OPT_ENV <値>` として出し、親が `logs` で完全一致の行として照合する
//! （値が supervisor の launcher まで届き、コンテナの rlimit と environ に載ったことの観測）。hard を継承値より上げる指定は
//! `prlimit` の EPERM で起動失敗になるため、継承値より十分小さい 512 を使う。`--audit-policy` は strict を使わない
//! （CI の runner は監査が縮退している可能性があり、拒否されうるため）。best-effort で実際の supervisor が argv を受理して
//! 起動まで通ることを確かめる（strict の argv の組み立ては supervisor の `start_client` の単体試験が照合する）。
//!
//! # create の `--cap-drop` の観測（#2833・SEC-1・CLI-1）
//! 1 つ目のコンテナの create に `--cap-drop NET_RAW` を付け、プローブが `/proc/self/status` の `CapInh`・`CapPrm`・`CapEff`・`CapBnd`・`CapAmb` を
//! `OPT_CAP <キー> <16 桁 16 進>` として出す。親は `logs` の完全一致と、ホスト側の `/proc/<pid>/status` の数値で、
//! `CapPrm`・`CapEff`・`CapBnd` が OCI 既定から NET_RAW（bit 13）だけ落ちた `00000000a80405fb`、`CapInh`・`CapAmb` が 0 であることを照合し、
//! `inspect` の `capabilities.bounding` が NET_RAW を除いた 13 個であることも照合する（コンテナ内とホストの 2 つの視点）。
//! 2 つ目のコンテナは `--cap-drop ALL` で短い一連（create → start → 観測 → stop → delete）を通し、5 集合すべてが 0・`bounding` が `[]` であることを照合する。
//! 同じ一連を `--cap-drop ALL --cap-add NET_BIND_SERVICE` でも通し、`CapPrm`・`CapEff`・`CapBnd` が NET_BIND_SERVICE（bit 10）だけ・
//! `bounding` が `["CAP_NET_BIND_SERVICE"]` だけであることを照合する（CLI-1・SEC-1・#4794）。
//! `production_launcher` のシナリオ T は config の `process.capabilities` を直接書く経路で、本節は CLI の `create --cap-drop` → `start` 経路の担当（分担）。
//!
//! # create の `--read-only` の観測（#2828・CLI-1・SUP-12・CORE-5）
//! 1 つ目のコンテナの create には `--read-only` も付ける（#2828・CLI-1・SUP-12・CORE-5）。プローブは rootfs 直下への新規作成の errno を
//! `OPT_ROOT_RO <errno>` として出し、親が `logs` で `stdout OPT_ROOT_RO 30`（`EROFS`。Landlock の `EACCES` = 13 ではなく
//! mount の RDONLY が効いたことの観測）を完全一致で照合する。あわせて `inspect` の出力に `"rootReadonly":true` が出ることも照合する。
//!
//! # `state` と `kill` の照合（#3097・CLI-1・SUP-11・SUP-4）
//! 1 つ目のコンテナで create 後・start 後・stop 後の `state <id>` を 1 行 JSON の完全一致（キー順込み）で照合する。
//! status は created / running / stopped で、`pid` は running の間だけ出て `list` の pid と一致する（created・stopped は `pid` キーを出さない）。
//! 1 つ目のコンテナは起動オプションを持つため、CLI の create が annotations に作成世代
//! （`io.fandhe.container.options-generation`。`bind_generation`）を足し、`state` の annotations はその 1 件になる。
//! 世代の値は状態記録から読み、32 桁の小文字 16 進であることと 3 時点で変わらないことも確かめる。
//! 3 つ目のコンテナ（オプション無しだが、Linux の create は既定の `network none` を文書に書くため作成世代の 1 件を持つ。#1873）では、実行中に `kill <id> TERM` を送り、終了を待って `state` が stopped
//! になることを照合する。`start` は `--restart` を渡さず restart 方針は既定の `no` のため、意図を立てない kill の現状
//! （#3087 の対象外の残余）に結果が左右されない。記録の `explicit_stop` が `NotRecorded` のままであることを stop との区別に使い、
//! 終了コードは 43（寿命切れの 8 と区別できる）、停止済みへの 2 回目の kill は `FAILED_PRECONDITION`（終了コード 5）で拒否されることも照合する。
//!
//! 成功時の最終行: `start_stop_delete_real: cli start ran the container under the production launcher; stop recorded Stopped(43); delete left no cgroup, state dir, control socket or logs`。
//! 前提欠如（委譲 cgroup・Landlock ABI）は 1 行目が `start_stop_delete_real: PRECONDITION FAILED (test environment, ...)` になり、それ以外の失敗は `start_stop_delete_real: FAILED: ...`（分類元は core の `tests/support/precondition.rs`（cli は薄いアダプタ経由）。#2957・CLI-1・REPAIR-12）。CI は両方を禁止行にする。
//! 使い捨ての CI runner（`platform-ci` の ubuntu）では #2596 で実行し、成功行を照合する。手元の実機での実行と結果の記録は人間担当（#2062・#1621）で、Agent はホストに transient scope と cgroup を作るため手元では実行しない。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("start_stop_delete_real: skipped (linux only)");
}

#[cfg(all(
    target_os = "linux",
    not(all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))
))]
fn main() {
    println!("start_stop_delete_real: x86_64/aarch64 only, not applicable on this architecture");
}

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
fn main() -> std::process::ExitCode {
    if std::env::args().any(|a| a == "--container-probe") {
        linux::probe();
    }
    linux::main()
}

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
#[path = "../../core/tests/support/minimal_rootfs.rs"]
mod minimal_rootfs;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "../../plugin/tests/support/json_lines_contract.rs"]
mod json_lines_contract;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "support/precondition.rs"]
mod precondition;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
mod linux {
    use std::fs;
    use std::io::{Read, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitCode, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use fandhe_container_core::capabilities::{Capability, OCI_DEFAULT_CAPABILITIES};
    use fandhe_container_core::cgroups::CgroupName;
    use fandhe_container_core::exec::SIGTERM_HANDLER_EXIT_CODE_FOR_TEST;
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerState, ExplicitStop, GetStateRequest, StateRecord, StateStore,
    };
    use fandhe_container_supervisor::container_options::store::GENERATION_ANNOTATION;

    /// `start` を待つ上限（CLI 自身の受信期限より長く取る。REPAIR-5）。
    const START_TIMEOUT: Duration = Duration::from_secs(90);
    /// `start` 以外の CLI を待つ上限（REPAIR-5）。
    const CLI_TIMEOUT: Duration = Duration::from_secs(30);
    /// kill 後の回収・出力収集の上限（REPAIR-5）。
    const REAP_TIMEOUT: Duration = Duration::from_secs(10);
    /// 状態・ハンドラ登録の待ちの上限（REPAIR-5）。
    const STATE_TIMEOUT: Duration = Duration::from_secs(30);
    const POLL: Duration = Duration::from_millis(20);
    /// プローブの寿命の上限。これを過ぎたら終了コード 8 で終わる（寿命切れを停止と取り違えないための目印）。
    const PROBE_LIFETIME: Duration = Duration::from_secs(60);
    /// プローブが `/proc` から読む上限(バイト)。
    const PROBE_PROC_READ_MAX: u64 = 64 * 1024;
    /// create に渡す `--ulimit`(nofile の soft:hard)と、コンテナ内で観測されるべき行。
    const OPT_ULIMIT: &str = "nofile=256:512";
    const OPT_NOFILE_LINE: &str = "stdout OPT_NOFILE 256 512";
    /// create に渡す `--env` と、コンテナ内で観測されるべき行(ダミー値。秘密情報ではない)。
    const OPT_ENV: &str = "FANDHE_OPT_PROBE=observed-2761";
    const OPT_ENV_LINE: &str = "stdout OPT_ENV observed-2761";
    /// create に渡す `--cap-drop`（Docker 互換の接頭辞なし表記。正規化は core の `parse_drop_list` が担う。#2833・SEC-1・CLI-1）。
    const OPT_CAP_DROP: &str = "NET_RAW";
    /// config の ID 写像の拒否の固定文言（core の `reject_config_id_mappings`。#4711・SEC-5・CORE-6）。
    const ID_MAPPINGS_MESSAGE: &str = "linux.uidMappings / linux.gidMappings are not accepted: ID mappings are derived from the runtime privilege model (SEC-5)";
    /// OCI 既定 14 個のビットマスク（`CapBnd` 等。bit 番号は Linux の capability 番号。#2833・SEC-1）。
    const OCI_DEFAULT_MASK: u64 = 0x0000_0000_a804_25fb;
    /// OCI 既定から NET_RAW（bit 13）だけを落としたマスク。`production_launcher` のシナリオ T（0xa00405fb）とは別の値。
    const NET_RAW_DROPPED_MASK: u64 = 0x0000_0000_a804_05fb;
    /// `/proc/self/status` から読む capability 5 集合のキー（プローブの出力順）。
    const CAP_KEYS: [&str; 5] = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];
    /// NET_RAW を落としたときの `inspect` の `capabilities` の観測（番号順の 13 個）。
    const NET_RAW_DROPPED_INSPECT: &str = "\"capabilities\":{\"bounding\":[\"CAP_CHOWN\",\"CAP_DAC_OVERRIDE\",\"CAP_FOWNER\",\"CAP_FSETID\",\"CAP_KILL\",\"CAP_SETGID\",\"CAP_SETUID\",\"CAP_SETPCAP\",\"CAP_NET_BIND_SERVICE\",\"CAP_SYS_CHROOT\",\"CAP_MKNOD\",\"CAP_AUDIT_WRITE\",\"CAP_SETFCAP\"]}";
    /// `--cap-drop ALL` のときの `inspect` の `capabilities` の観測。
    const ALL_DROPPED_INSPECT: &str = "\"capabilities\":{\"bounding\":[]}";
    /// `--cap-drop ALL` の後に戻す capability（#4794・SEC-1・CLI-1）。
    const OPT_CAP_ADD: &str = "NET_BIND_SERVICE";
    /// NET_BIND_SERVICE（bit 10）だけのマスク。
    const NET_BIND_SERVICE_MASK: u64 = 1 << 10;
    /// `--cap-drop ALL --cap-add NET_BIND_SERVICE` のときの `inspect` の `capabilities` の観測。
    const NET_BIND_SERVICE_ONLY_INSPECT: &str =
        "\"capabilities\":{\"bounding\":[\"CAP_NET_BIND_SERVICE\"]}";
    /// `create --read-only` のコンテナ内で、rootfs 直下への新規作成が返すべき errno(`EROFS` = 30。#2828)。
    /// mount の RDONLY が Landlock の拒否(`EACCES` = 13)より先に効くため 30 になる。13 や 0 は失敗として扱う。
    const OPT_ROOT_RO_LINE: &str = "stdout OPT_ROOT_RO 30";
    /// `/proc/<pid>/status` の `SigCgt` で SIGTERM（15）に当たるビット（1 << 14）。
    const SIGTERM_CAUGHT_BIT: u64 = 1 << 14;
    /// `state` の `ociVersion` の期待値（リテラル）。supervisor の `OCI_STATE_VERSION` と二重に照合する（#3097）。
    const OCI_STATE_VERSION_LITERAL: &str = "1.3.0";
    /// `kill` に渡すシグナル。TERM はプローブのハンドラが終了コード 43 で終わるため、init への到達が終了コードで分かる（#3097）。
    const KILL_SIGNAL: &str = "TERM";

    /// コンテナ内で動くプローブ。SIGTERM のハンドラ（`_exit(43)` のみ）を登録してから `READY_TERM` を出して待つ。
    pub fn probe() -> ! {
        let mut out = std::io::stdout();
        if let Err(e) = fandhe_container_core::exec::exit_on_sigterm_for_test() {
            let _ = writeln!(out, "TERM_HANDLER_FAILED {e}");
            let _ = out.flush();
            std::process::exit(9);
        }
        let _ = writeln!(out, "OPT_NOFILE {}", read_nofile());
        let _ = writeln!(out, "OPT_ENV {}", read_probe_env());
        for key in CAP_KEYS {
            let _ = writeln!(out, "OPT_CAP {key} {}", read_cap(key));
        }
        let _ = writeln!(out, "OPT_ROOT_RO {}", probe_root_write_errno());
        let _ = writeln!(out, "READY_TERM");
        let _ = out.flush();
        let deadline = Instant::now() + PROBE_LIFETIME;
        while Instant::now() < deadline {
            thread::sleep(Duration::from_millis(100));
        }
        std::process::exit(8);
    }

    /// rootfs 直下へ新規ファイルを作る試みの errno(成功したら `0` で、作ったファイルは消す。errno が無い失敗は `-1`)。
    fn probe_root_write_errno() -> i32 {
        let path = "/fandhe_ro_probe_2828";
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
        {
            Ok(_) => {
                let _ = fs::remove_file(path);
                0
            }
            Err(e) => e.raw_os_error().unwrap_or(-1),
        }
    }

    /// `/proc/self/limits` の `Max open files` 行の soft / hard（読めなければ `unreadable`）。読み取りには上限を付ける。
    fn read_nofile() -> String {
        let mut text = String::new();
        let read = fs::File::open("/proc/self/limits")
            .and_then(|f| f.take(PROBE_PROC_READ_MAX).read_to_string(&mut text));
        if read.is_err() {
            return "unreadable".to_string();
        }
        text.lines()
            .find_map(|l| l.strip_prefix("Max open files"))
            .and_then(|rest| {
                let mut cols = rest.split_whitespace();
                Some(format!("{} {}", cols.next()?, cols.next()?))
            })
            .unwrap_or_else(|| "unreadable".to_string())
    }

    /// `/proc/self/status` の capability 集合 `key` の値（16 桁 16 進。読めなければ `unreadable`）。読み取りには上限を付ける（#2833）。
    fn read_cap(key: &str) -> String {
        let mut text = String::new();
        let read = fs::File::open("/proc/self/status")
            .and_then(|f| f.take(PROBE_PROC_READ_MAX).read_to_string(&mut text));
        if read.is_err() {
            return "unreadable".to_string();
        }
        let prefix = format!("{key}:");
        text.lines()
            .find_map(|l| l.strip_prefix(prefix.as_str()))
            .map_or_else(|| "unreadable".to_string(), |v| v.trim().to_string())
    }

    /// `/proc/self/environ`(NUL 区切り)の `FANDHE_OPT_PROBE` の値(無ければ `missing`、読めなければ `unreadable`)。
    fn read_probe_env() -> String {
        let mut buf = Vec::new();
        let read = fs::File::open("/proc/self/environ")
            .and_then(|f| f.take(PROBE_PROC_READ_MAX).read_to_end(&mut buf));
        if read.is_err() {
            return "unreadable".to_string();
        }
        buf.split(|b| *b == 0)
            .find_map(|kv| kv.strip_prefix(b"FANDHE_OPT_PROBE="))
            .map_or_else(
                || "missing".to_string(),
                |v| String::from_utf8_lossy(v).into_owned(),
            )
    }

    pub fn main() -> ExitCode {
        super::precondition::self_check();
        if !std::env::args().skip(1).any(|a| a == "--ignored") {
            println!(
                "start_stop_delete_real: skipped (real-host scenario; run with `-- --ignored` inside a delegated cgroup, e.g. `systemd-run --user --scope -p Delegate=yes`)"
            );
            return ExitCode::SUCCESS;
        }
        match scenario() {
            Ok(scope_present) => {
                println!(
                    "start_stop_delete_real: create options observed in the container: /proc/self/limits nofile soft=256 hard=512; environ FANDHE_OPT_PROBE=observed-2761; start passed --audit-policy best-effort"
                );
                println!(
                    "start_stop_delete_real: create --cap-drop NET_RAW observed in the container: CapPrm=CapEff=CapBnd=00000000a80405fb CapInh=CapAmb=0000000000000000; inspect bounding lists 13 capabilities without CAP_NET_RAW"
                );
                println!(
                    "start_stop_delete_real: create --cap-drop ALL observed in the container: CapPrm=CapEff=CapBnd=CapInh=CapAmb=0000000000000000; inspect bounding is empty; stop recorded Stopped(43); delete left no state dir"
                );
                println!(
                    "start_stop_delete_real: create --cap-drop ALL --cap-add NET_BIND_SERVICE observed in the container: CapPrm=CapEff=CapBnd=0000000000000400 CapInh=CapAmb=0000000000000000; inspect bounding lists only CAP_NET_BIND_SERVICE; stop recorded Stopped(43); delete left no state dir"
                );
                println!(
                    "start_stop_delete_real: state printed one-line OCI state JSON: created without pid, running with the list pid, stopped without pid after stop"
                );
                println!(
                    "start_stop_delete_real: kill TERM ended the running container under restart policy no: state stopped without pid; recorded Stopped(43) without an explicit stop intent; second kill refused with FAILED_PRECONDITION; delete left no state dir"
                );
                println!(
                    "start_stop_delete_real: cli start rejected config id mappings with exit 2 INVALID_ARGUMENT and the fixed message; state stayed created without pid; no process remained; delete left no state dir"
                );
                println!(
                    "start_stop_delete_real: scenario ok scope_present_before_delete={scope_present}"
                );
                println!(
                    "start_stop_delete_real: cli start ran the container under the production launcher; stop recorded Stopped(43); delete left no cgroup, state dir, control socket or logs"
                );
                ExitCode::SUCCESS
            }
            Err(super::precondition::Failure::Precondition(msg)) => {
                eprintln!("{msg}");
                ExitCode::FAILURE
            }
            Err(super::precondition::Failure::Other(e)) => {
                eprintln!("start_stop_delete_real: FAILED: {e}");
                ExitCode::FAILURE
            }
        }
    }

    fn expect(cond: bool, what: &str) -> Result<(), String> {
        if cond { Ok(()) } else { Err(what.to_string()) }
    }

    /// `caps` から作るビットマスク（bit 番号は capability 番号）。
    fn mask_of(caps: &[Capability]) -> u64 {
        caps.iter().fold(0u64, |m, c| m | (1u64 << c.index()))
    }

    /// 期待マスクのリテラルを core の公開 API（`OCI_DEFAULT_CAPABILITIES`）から導出した値と突き合わせる（#2833・SEC-1・CLI-1）。
    /// リテラルの打ち間違いで試験が弱まるのを防ぐ二重照合。
    fn check_expected_masks() -> Result<(), String> {
        let default = mask_of(&OCI_DEFAULT_CAPABILITIES);
        expect(
            default == OCI_DEFAULT_MASK,
            &format!("OCI default mask: literal {OCI_DEFAULT_MASK:#x}, derived {default:#x}"),
        )?;
        let dropped = default & !(1u64 << Capability::NetRaw.index());
        expect(
            dropped == NET_RAW_DROPPED_MASK,
            &format!(
                "NET_RAW dropped mask: literal {NET_RAW_DROPPED_MASK:#x}, derived {dropped:#x}"
            ),
        )
    }

    /// プローブの `OPT_CAP` 5 行（`stdout OPT_CAP <キー> <値>` の完全一致）が期待どおりか。
    /// `CapInh`・`CapAmb` は 0、`CapPrm`・`CapEff`・`CapBnd` は `expected`（`check_host_caps` と同じ期待。launch 後の `CapInh`・`CapAmb` は常に 0）。
    fn has_cap_lines(logs: &str, expected: u64) -> bool {
        CAP_KEYS.iter().all(|key| {
            let value = if *key == "CapInh" || *key == "CapAmb" {
                0
            } else {
                expected
            };
            let want = format!("stdout OPT_CAP {key} {value:016x}");
            logs.lines().any(|l| l == want)
        })
    }

    /// ホストから見た `/proc/<pid>/status` の 5 集合が、`CapInh`・`CapAmb` は 0、`CapPrm`・`CapEff`・`CapBnd` は `expected` であること。
    fn check_host_caps(pid: u32, expected: u64) -> Result<(), String> {
        let text = fs::read_to_string(format!("/proc/{pid}/status"))
            .map_err(|e| format!("read /proc/{pid}/status: {e}"))?;
        for key in CAP_KEYS {
            let prefix = format!("{key}:");
            let got = text
                .lines()
                .find_map(|l| l.strip_prefix(prefix.as_str()))
                .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
                .ok_or_else(|| format!("{key} missing in /proc/{pid}/status"))?;
            let want = if key == "CapInh" || key == "CapAmb" {
                0
            } else {
                expected
            };
            if got != want {
                return Err(format!(
                    "host /proc/{pid}/status {key}: want {want:016x}, got {got:016x}"
                ));
            }
        }
        Ok(())
    }

    /// stopped の `inspect` の末尾が `"exitedAtNanos":<1 以上の i64 の 10 進>}` であることを照合する(#4057)。
    fn check_exited_at_nanos(stdout: &str) -> Result<(), String> {
        if !stdout.contains("\"status\":\"stopped\"") {
            return Err(format!("inspect did not report stopped: {stdout:?}"));
        }
        let key = "\"exitedAtNanos\":";
        let rest = stdout
            .trim_end()
            .rsplit_once(key)
            .and_then(|(_, r)| r.strip_suffix('}'))
            .ok_or_else(|| format!("inspect lacks a trailing exitedAtNanos: {stdout:?}"))?;
        let ok = !rest.is_empty()
            && rest.len() <= 19
            && !rest.starts_with('0')
            && rest.bytes().all(|b| b.is_ascii_digit())
            && rest.parse::<i64>().is_ok_and(|n| n > 0);
        if !ok {
            return Err(format!(
                "exitedAtNanos is not a positive integer: {rest:?} in {stdout:?}"
            ));
        }
        Ok(())
    }

    /// `inspect` の終了コード 0 と、`capabilities` の部分文字列（他のフィールドに依存しない）を照合する。
    fn check_inspect_caps(cli: &Path, root_s: &str, id_s: &str, want: &str) -> Result<(), String> {
        let out = run_cli(cli, &["--root", root_s, "inspect", id_s], CLI_TIMEOUT)?;
        expect_ok_code(&out, "inspect")?;
        expect(
            out.stdout.contains(want),
            &format!("inspect lacks {want}: {:?}", out.stdout),
        )
    }

    /// `state` が出すべき 1 行（末尾 LF 込み）を固定のキー順で組み立てる（#3097）。
    /// `pid` は `Some` のときだけ出す。値のエスケープは行わない（`check_json_plain` で不要な値に限る）。
    fn oci_state_line(
        id: &str,
        status: &str,
        pid: Option<u32>,
        bundle: &str,
        annotations: &[(&str, &str)],
    ) -> String {
        let mut s = format!(
            "{{\"ociVersion\":\"{OCI_STATE_VERSION_LITERAL}\",\"id\":\"{id}\",\"status\":\"{status}\""
        );
        if let Some(p) = pid {
            s.push_str(&format!(",\"pid\":{p}"));
        }
        s.push_str(&format!(",\"bundle\":\"{bundle}\",\"annotations\":{{"));
        for (i, (k, v)) in annotations.iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            s.push_str(&format!("\"{k}\":\"{v}\""));
        }
        s.push_str("}}\n");
        s
    }

    /// JSON のエスケープが要る文字（`"`・バックスラッシュ・U+0020 未満）を含まないこと。含む値は試験側にエスケープを
    /// 再実装せず失敗にする（fail-closed）。
    fn check_json_plain(v: &str, what: &str) -> Result<(), String> {
        expect(
            !v.chars()
                .any(|c| c == '"' || c == '\\' || (c as u32) < 0x20),
            &format!("{what} needs JSON escaping: {v:?}"),
        )
    }

    /// `state <id>` を呼び、終了コード 0・stderr 空・stdout が `want` と完全一致することを照合する（#3097）。
    fn expect_state(cli: &Path, root_s: &str, id_s: &str, want: &str) -> Result<(), String> {
        let out = run_cli(cli, &["--root", root_s, "state", id_s], CLI_TIMEOUT)?;
        if out.code != Some(0) || !out.stderr.is_empty() || out.stdout != want {
            return Err(format!(
                "state: want exit 0, empty stderr, stdout {want:?}; got {:?} stdout={:?} stderr={:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        Ok(())
    }

    /// 記録の annotations がちょうど作成世代の 1 件で、値が 32 桁の小文字 16 進であることを確かめて値を返す（#3097）。
    fn options_generation(rec: &StateRecord) -> Result<String, String> {
        let ann = rec.annotations();
        expect(
            ann.len() == 1,
            &format!(
                "annotations must hold only the generation: {} entries",
                ann.len()
            ),
        )?;
        let generation = ann
            .get(GENERATION_ANNOTATION)
            .ok_or("record lacks the options-generation annotation")?
            .to_string();
        expect(
            generation.len() == 32
                && generation
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            &format!("generation is not 32 lowercase hex digits: {generation:?}"),
        )?;
        Ok(generation)
    }

    /// `/proc/<pid>/status` の `SigCgt` に SIGTERM のビットが立つまで待つ（登録前に TERM を送ると PID 1 では捨てられる）。
    fn wait_sigterm_handler(pid: u32, what: &str) -> Result<(), String> {
        wait_until(STATE_TIMEOUT, what, || {
            fs::read_to_string(format!("/proc/{pid}/status"))
                .ok()
                .and_then(|t| {
                    t.lines()
                        .find_map(|l| l.strip_prefix("SigCgt:"))
                        .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
                })
                .is_some_and(|m| m & SIGTERM_CAUGHT_BIT != 0)
        })
    }

    /// この状態ルートの supervisor が全員終わるまで待つ。delete の supervisor ログ削除は 1 回だけ試す（待たない）ため、
    /// sink のロックを手放す（プロセス終了）まで待つ。
    fn wait_supervisor_exit(
        sup_needle: &[u8],
        root_needle: &[u8],
        what: &str,
    ) -> Result<(), String> {
        wait_until(REAP_TIMEOUT, what, || {
            count_processes(|dir| {
                fs::read(dir.join("cmdline")).is_ok_and(|c| {
                    c.starts_with(sup_needle)
                        && c.windows(root_needle.len()).any(|w| w == root_needle)
                })
            }) == 0
        })
    }

    /// 子を kill し、`REAP_TIMEOUT` 内に `try_wait` で回収する（無期限の `wait` を避ける。REPAIR-5）。
    fn kill_and_reap(c: &mut Child) -> Result<(), String> {
        let kill_err = c.kill().err();
        let deadline = Instant::now() + REAP_TIMEOUT;
        loop {
            match c.try_wait() {
                Ok(Some(_)) => return Ok(()),
                Ok(None) if Instant::now() >= deadline => {
                    return Err(format!(
                        "child was not reaped within {REAP_TIMEOUT:?} (kill: {kill_err:?})"
                    ));
                }
                Ok(None) => thread::sleep(POLL),
                Err(e) => return Err(format!("reap child: {e}")),
            }
        }
    }

    /// 失敗時の後始末。CLI の `stop`・`delete` を期限つきで呼び、作業ディレクトリを消す。
    /// `state.json` の pid へ生の kill は送らない（PID 再利用で無関係なプロセスを止めない。SEC-1）。
    /// プローブは寿命 60 秒で自ら終わり、supervisor も続いて終わる。
    struct Cleanup {
        cli: PathBuf,
        work: PathBuf,
        root: String,
        id: String,
        armed: bool,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            if self.armed {
                if let Err(e) = run_cli(
                    &self.cli,
                    &["--root", &self.root, "stop", &self.id],
                    CLI_TIMEOUT,
                ) {
                    eprintln!("start_stop_delete_real: cleanup stop failed: {e}");
                }
                // stop は送達で戻り Stopped を待たないため、delete は成功（終了コード 0）まで期限内で再試行する。
                // 回収できなければ状態ルートを残して診断先を示す（回収に必要な記録を失わない）。
                let mut last = String::from("not attempted");
                let ok = wait_until(
                    STATE_TIMEOUT,
                    "cleanup delete to succeed",
                    || match run_cli(
                        &self.cli,
                        &["--root", &self.root, "delete", &self.id],
                        CLI_TIMEOUT,
                    ) {
                        Ok(o) if o.code == Some(0) => true,
                        Ok(o) => {
                            last = format!("exit {:?} stderr={:?}", o.code, o.stderr);
                            false
                        }
                        Err(e) => {
                            last = e;
                            false
                        }
                    },
                );
                if let Err(e) = ok {
                    eprintln!(
                        "start_stop_delete_real: cleanup delete failed ({e}; last: {last}); leaving {} for diagnosis",
                        self.work.display()
                    );
                    return;
                }
            }
            if let Err(e) = fs::remove_dir_all(&self.work) {
                eprintln!("start_stop_delete_real: cleanup remove work dir failed: {e}");
            }
            // 一時領域の親ディレクトリ（tmpfiles の掃除と flock 競合の回避）。診断用に work を残す分岐では消さない（#2887）。
            super::scratch_root::remove_scratch_root();
        }
    }

    /// 前提の検査。欠けたら skip せず失敗にする。
    ///
    /// 委譲 cgroup と Landlock ABI の欠如だけを `PRECONDITION FAILED` にする（#2957）。root・cgroup v2 の有無・
    /// 自 cgroup の不一致・user manager の socket は環境起因と断定できないため、従来どおり `FAILED:` のまま回帰側に倒す。
    fn check_prerequisites() -> Result<(), super::precondition::Failure> {
        if effective_uid()? == 0 {
            return Err("must run as a non-root user: owner checks are skipped for root".into());
        }
        if !Path::new("/sys/fs/cgroup/cgroup.controllers").is_file() {
            return Err(
                "cgroup v2 is required (/sys/fs/cgroup/cgroup.controllers is missing)".into(),
            );
        }
        let hint = "run this test inside `systemd-run --user --scope -p Delegate=yes`";
        let delegated = super::precondition::delegated_cgroup()?;
        let own = fs::read_to_string("/proc/self/cgroup")
            .map_err(|e| format!("read /proc/self/cgroup: {e}"))?;
        let own_path = own
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .ok_or("no cgroup v2 line in /proc/self/cgroup")?;
        if own_path.trim_end_matches('/') != delegated.path().trim_end_matches('/') {
            return Err(format!("detected cgroup differs from own cgroup; {hint}").into());
        }
        let runtime = std::env::var_os("XDG_RUNTIME_DIR").ok_or("XDG_RUNTIME_DIR is not set")?;
        let private = Path::new(&runtime).join("systemd/private");
        let is_socket = fs::symlink_metadata(&private)
            .map(|m| std::os::unix::fs::FileTypeExt::is_socket(&m.file_type()))
            .unwrap_or(false);
        expect(is_socket, "the systemd user manager socket is missing")?;
        super::precondition::landlock_support()?;
        Ok(())
    }

    /// 戻り値は削除前に記録のスコープのディレクトリが存在したか。
    fn scenario() -> Result<bool, super::precondition::Failure> {
        check_prerequisites()?;
        scenario_body().map_err(super::precondition::Failure::Other)
    }

    /// 前提の検査を終えた後の本体。ここでの失敗は回帰として扱う。
    fn scenario_body() -> Result<bool, String> {
        check_expected_masks()?;
        expect(
            fandhe_container_supervisor::inspect::OCI_STATE_VERSION == OCI_STATE_VERSION_LITERAL,
            "OCI state version literal differs from the supervisor's OCI_STATE_VERSION",
        )?;
        let cli_src = PathBuf::from(env!("CARGO_BIN_EXE_fandhe-container"));
        let sup_src = cli_src
            .parent()
            .map(|d| d.join("fandhe-container-supervisor"))
            .ok_or("cli has no parent directory")?;
        if !sup_src.is_file() {
            return Err(format!(
                "{} is missing; run `cargo build -p fandhe-container-supervisor` first",
                sup_src.display()
            ));
        }

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let work = super::scratch_root::scratch_root("fandhe-ssd-real-scratch", CLI_TIMEOUT)
            .join(format!("fandhe-ssd-real-{}-{nanos}", std::process::id()));
        fs::create_dir(&work).map_err(|e| format!("create work dir: {e}"))?;
        set_mode(&work, 0o700)?;
        let id_s = format!("ssd{}", std::process::id());
        let root = work.join("state");
        let root_s = root.to_str().ok_or("work dir is not UTF-8")?.to_string();
        let mut cleanup = Cleanup {
            cli: PathBuf::new(),
            work: work.clone(),
            root: root_s.clone(),
            id: id_s.clone(),
            armed: false,
        };

        // CLI と supervisor を 0755 でコピーする。特権ランチャーは置かない（置くと rootful 経路に入る）。
        let bin = work.join("bin");
        fs::create_dir(&bin).map_err(|e| format!("mkdir bin: {e}"))?;
        set_mode(&bin, 0o755)?;
        let cli = bin.join("fandhe-container");
        fs::copy(&cli_src, &cli).map_err(|e| format!("copy cli: {e}"))?;
        set_mode(&cli, 0o755)?;
        let supervisor = bin.join("fandhe-container-supervisor");
        fs::copy(&sup_src, &supervisor).map_err(|e| format!("copy supervisor: {e}"))?;
        set_mode(&supervisor, 0o755)?;
        expect(
            !bin.join("fandhe-container-launcher").exists(),
            "a privileged launcher must not sit next to the cli",
        )?;
        cleanup.cli = cli.clone();

        fs::create_dir(&root).map_err(|e| format!("mkdir state root: {e}"))?;
        set_mode(&root, 0o700)?;
        let bundle = work.join("bundle");
        make_bundle(&bundle)?;
        let bundle_s = bundle.to_str().ok_or("bundle path is not UTF-8")?;

        let id = ContainerId::new(id_s.clone()).map_err(|e| format!("id: {e:?}"))?;

        // 1. create
        let out = run_cli(
            &cli,
            &[
                "--root",
                &root_s,
                "create",
                "--read-only",
                "--ulimit",
                OPT_ULIMIT,
                "--env",
                OPT_ENV,
                "--cap-drop",
                OPT_CAP_DROP,
                "--bundle",
                bundle_s,
                &id_s,
            ],
            CLI_TIMEOUT,
        )?;
        expect_ok(&out, "create")?;
        cleanup.armed = true;

        // 1b. state（created）。起動オプションを持つため annotations は作成世代の 1 件（#3097・CLI-1・SUP-11）
        check_json_plain(bundle_s, "bundle path")?;
        let generation = {
            let store = open_store(&root)?;
            options_generation(&get_record(&store, &id)?)?
        };
        check_json_plain(&generation, "generation")?;
        let ann = [(GENERATION_ANNOTATION, generation.as_str())];
        expect_state(
            &cli,
            &root_s,
            &id_s,
            &oci_state_line(&id_s, "created", None, bundle_s, &ann),
        )?;

        // 2. start
        let out = run_cli(
            &cli,
            &[
                "--root",
                &root_s,
                "start",
                "--audit-policy",
                "best-effort",
                &id_s,
            ],
            START_TIMEOUT,
        )?;
        expect_ok(&out, "start")?;

        // 3. list（Running）と状態記録・cgroup 配置
        let out = run_cli(&cli, &["--root", &root_s, "list"], CLI_TIMEOUT)?;
        let pid = parse_running_list(&out, &id_s)?;
        let store = open_store(&root)?;
        let rec = get_record(&store, &id)?;
        expect(
            rec.status().state() == ContainerState::Running,
            "state record is not Running after start",
        )?;
        expect(
            rec.status().pid().map(|p| p.get()) == Some(pid),
            "state record pid differs from list pid",
        )?;
        expect(
            options_generation(&rec)? == generation,
            "generation changed between create and start",
        )?;
        // state（running）: pid は list の pid と一致（#3097）
        expect_state(
            &cli,
            &root_s,
            &id_s,
            &oci_state_line(&id_s, "running", Some(pid), bundle_s, &ann),
        )?;
        let placement = rec.cgroup().ok_or("record has no cgroup placement")?;
        let scope = placement.scope().as_str().to_string();
        let name = CgroupName::for_instance(&id, placement.instance())
            .map_err(|e| format!("cgroup name: {e:?}"))?;
        let scope_dir = PathBuf::from("/sys/fs/cgroup").join(scope.trim_start_matches('/'));
        let container_cgroup = scope_dir.join(name.as_str());
        let expected_line = format!("{}/{}", scope.trim_end_matches('/'), name.as_str());
        let proc_cgroup = fs::read_to_string(format!("/proc/{pid}/cgroup"))
            .map_err(|e| format!("read /proc/{pid}/cgroup: {e}"))?;
        let got = proc_cgroup
            .lines()
            .find_map(|l| l.strip_prefix("0::"))
            .unwrap_or("");
        if got != expected_line {
            return Err(format!(
                "container process cgroup: want {expected_line:?}, got {got:?}"
            ));
        }

        // 4. SIGTERM のハンドラ登録を待つ（登録前に stop すると PID 1 では捨てられる）
        wait_sigterm_handler(pid, "SIGTERM handler registration")?;

        // 5. logs
        // ハンドラ登録後でも supervisor の非同期ログ捕捉・flush は未完のことがあるため、期限内で再取得する（REPAIR-5）。
        let mut last_logs = String::new();
        let logs_ok = wait_until(
            STATE_TIMEOUT,
            "logs to contain the probe lines (READY_TERM, OPT_NOFILE, OPT_ENV, OPT_ROOT_RO, OPT_CAP)",
            || match run_cli(&cli, &["--root", &root_s, "logs", &id_s], CLI_TIMEOUT) {
                Ok(o) if o.code == Some(0) => {
                    let has = |want: &str| o.stdout.lines().any(|l| l == want);
                    let found = has("stdout READY_TERM")
                        && has(OPT_NOFILE_LINE)
                        && has(OPT_ENV_LINE)
                        && has(OPT_ROOT_RO_LINE)
                        && has_cap_lines(&o.stdout, NET_RAW_DROPPED_MASK);
                    last_logs = o.stdout;
                    found
                }
                Ok(o) => {
                    last_logs = format!("exit {:?} stderr={:?}", o.code, o.stderr);
                    false
                }
                Err(e) => {
                    last_logs = e;
                    false
                }
            },
        );
        logs_ok.map_err(|e| format!("{e}; last logs: {last_logs:?}"))?;
        // create --cap-drop NET_RAW: ホスト側の /proc と inspect でも照合する（#2833・SEC-1・CLI-1）
        check_host_caps(pid, NET_RAW_DROPPED_MASK)?;
        check_inspect_caps(&cli, &root_s, &id_s, NET_RAW_DROPPED_INSPECT)?;
        // `--read-only` の実効値は分離の記録として `inspect` にも出る(CLI-1・SUP-12・#2828)。
        let out = run_cli(&cli, &["--root", &root_s, "inspect", &id_s], CLI_TIMEOUT)?;
        expect_ok_code(&out, "inspect")?;
        if !out.stdout.contains("\"status\":\"running\"") {
            return Err(format!("inspect did not report running: {:?}", out.stdout));
        }
        if !out.stdout.contains("\"capabilities\":{\"bounding\":[") {
            return Err(format!(
                "inspect did not report capabilities.bounding: {:?}",
                out.stdout
            ));
        }
        if !out.stdout.contains("\"rootReadonly\":true") {
            return Err(format!(
                "inspect did not report rootReadonly=true: {:?}",
                out.stdout
            ));
        }
        // 実行中は終了検知時刻が無い(SUP-11・CLI-1・#4057)。
        if !out.stdout.trim_end().ends_with("\"exitedAtNanos\":null}") {
            return Err(format!(
                "inspect did not report exitedAtNanos=null while running: {:?}",
                out.stdout
            ));
        }
        let container_log = root.join("@container-logs").join(format!("{id_s}.log"));
        let supervisor_log = root.join("@supervisor-logs").join(format!("{id_s}.log"));
        expect(
            container_log.is_file(),
            "container log file is missing before delete",
        )?;
        expect(
            supervisor_log.is_file(),
            "supervisor log file is missing before delete",
        )?;
        let control_socket = root.join(&id_s).join("supervisor.sock");

        // 6. stop（SIGTERM の送達で返る。Stopped は待たない）
        let out = run_cli(&cli, &["--root", &root_s, "stop", &id_s], CLI_TIMEOUT)?;
        expect_ok(&out, "stop")?;

        // 7. list（Stopped）と終了コード 43
        let want = format!("ID\tSTATUS\tPID\n{id_s}\tstopped\t-\n");
        wait_until(STATE_TIMEOUT, "list to report stopped", || {
            run_cli(&cli, &["--root", &root_s, "list"], CLI_TIMEOUT)
                .is_ok_and(|o| o.code == Some(0) && o.stdout == want)
        })?;
        // stop 後の inspect は終了検知時刻を 1 以上の 10 進整数で出す(SUP-11・CLI-1・OCI-5・#4057)。
        let out = run_cli(&cli, &["--root", &root_s, "inspect", &id_s], CLI_TIMEOUT)?;
        expect_ok_code(&out, "inspect")?;
        check_exited_at_nanos(&out.stdout)?;
        let rec = get_record(&store, &id)?;
        if rec.status().exit_code() != Some(SIGTERM_HANDLER_EXIT_CODE_FOR_TEST) {
            return Err(format!(
                "exit code after stop: want {SIGTERM_HANDLER_EXIT_CODE_FOR_TEST}, got {:?}",
                rec.status().exit_code()
            ));
        }
        expect(
            options_generation(&rec)? == generation,
            "generation changed after stop",
        )?;
        drop(store);
        // state（stopped）: pid キーは出ない（#3097）
        expect_state(
            &cli,
            &root_s,
            &id_s,
            &oci_state_line(&id_s, "stopped", None, bundle_s, &ann),
        )?;

        // 8. プロセスの消滅とソケット
        wait_until(REAP_TIMEOUT, "the container process to vanish", || {
            !Path::new(&format!("/proc/{pid}")).exists()
        })?;
        // 今回の起動に属するプローブだけを見る（cgroup 一致。並行する別試験のプローブを巻き込まない）。
        let want_cgroup = format!("0::{expected_line}");
        wait_until(REAP_TIMEOUT, "probe processes to vanish", || {
            count_processes(|dir| {
                fs::read_to_string(dir.join("cgroup"))
                    .is_ok_and(|t| t.lines().any(|l| l == want_cgroup))
                    && fs::read(dir.join("cmdline"))
                        .is_ok_and(|c| c.windows(17).any(|w| w == b"--container-probe"))
            }) == 0
        })?;
        let sup_needle = supervisor.to_string_lossy().into_owned().into_bytes();
        let root_needle = root_s.clone().into_bytes();
        wait_supervisor_exit(&sup_needle, &root_needle, "the supervisor to exit")?;
        expect(
            !control_socket.exists(),
            "supervisor.sock remains after the supervisor exited",
        )?;

        // 9. 削除前のスコープの有無（どちらの経路も正しいので固定しない）
        let scope_present = scope_dir.is_dir();

        // 10. delete
        let out = run_cli(&cli, &["--root", &root_s, "delete", &id_s], CLI_TIMEOUT)?;
        expect_ok(&out, "delete")?;

        // 11. 残骸の照合
        expect(!root.join(&id_s).exists(), "state dir remains after delete")?;
        expect(
            !container_cgroup.exists(),
            "container cgroup remains after delete",
        )?;
        if scope_dir.is_dir() {
            let prefix = format!("fc-{id_s}@");
            let leftovers = list_prefixed(&scope_dir, &prefix)?;
            expect(
                leftovers.is_empty(),
                &format!("container cgroups remain under the scope: {leftovers:?}"),
            )?;
            // 不存在（NotFound）だけを空として扱い、権限エラー等の観測失敗は伝播する
            let procs = match fs::read_to_string(scope_dir.join("cgroup.procs")) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(e) => return Err(format!("read scope cgroup.procs: {e}")),
            };
            expect(
                procs.trim().is_empty(),
                &format!("scope cgroup.procs is not empty: {procs:?}"),
            )?;
        }
        let log_prefix = format!("{id_s}.log");
        for dir in ["@supervisor-logs", "@container-logs"] {
            let names = list_prefixed(&root.join(dir), &log_prefix)?;
            expect(
                names.is_empty(),
                &format!("{dir} entries remain: {names:?}"),
            )?;
        }
        let out = run_cli(&cli, &["--root", &root_s, "list"], CLI_TIMEOUT)?;
        expect(
            out.code == Some(0) && out.stdout == "ID\tSTATUS\tPID\n",
            &format!("list after delete: {:?} {:?}", out.code, out.stdout),
        )?;

        // 12. 2 回目の delete
        let out = run_cli(&cli, &["--root", &root_s, "delete", &id_s], CLI_TIMEOUT)?;
        if out.code != Some(3) || !out.stdout.is_empty() {
            return Err(format!(
                "second delete: want exit 3, got {:?} stdout={:?} stderr={:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        let (op, code) = op_and_code(&out.stderr)?;
        if op != "delete" || code != "NOT_FOUND" {
            return Err(format!(
                "second delete: want op=delete code=NOT_FOUND, got op={op} code={code}"
            ));
        }

        // 13. create --cap-drop ALL の短い一連（#2833・SEC-1・CLI-1）と、`--cap-add NET_BIND_SERVICE` で 1 個だけ戻す
        // 一連（#4794・CLI-1・SEC-1）。guard は 1 つのまま id を差し替える。
        let cap_cases: [(&str, &[&str], u64, &str); 2] = [
            ("ALL", &["--cap-drop", "ALL"], 0, ALL_DROPPED_INSPECT),
            (
                "ADD",
                &["--cap-drop", "ALL", "--cap-add", OPT_CAP_ADD],
                NET_BIND_SERVICE_MASK,
                NET_BIND_SERVICE_ONLY_INSPECT,
            ),
        ];
        for (tag, cap_args, mask, inspect_want) in cap_cases {
            let all_id_s = format!("ssd{}{}", std::process::id(), tag.to_ascii_lowercase());
            cleanup.id = all_id_s.clone();
            let mut create_args = vec!["--root", root_s.as_str(), "create"];
            create_args.extend_from_slice(cap_args);
            create_args.extend_from_slice(&["--bundle", bundle_s, all_id_s.as_str()]);
            let out = run_cli(&cli, &create_args, CLI_TIMEOUT)?;
            expect_ok(&out, &format!("create ({tag})"))?;
            cleanup.armed = true;
            let out = run_cli(
                &cli,
                &["--root", &root_s, "start", &all_id_s],
                START_TIMEOUT,
            )?;
            expect_ok(&out, &format!("start ({tag})"))?;
            let out = run_cli(&cli, &["--root", &root_s, "list"], CLI_TIMEOUT)?;
            let all_pid = parse_running_list(&out, &all_id_s)?;
            wait_sigterm_handler(all_pid, &format!("SIGTERM handler registration ({tag})"))?;
            let mut last_logs = String::new();
            wait_until(
                STATE_TIMEOUT,
                &format!("logs to contain READY_TERM and OPT_CAP lines ({tag})"),
                || match run_cli(&cli, &["--root", &root_s, "logs", &all_id_s], CLI_TIMEOUT) {
                    Ok(o) if o.code == Some(0) => {
                        let found = o.stdout.lines().any(|l| l == "stdout READY_TERM")
                            && has_cap_lines(&o.stdout, mask);
                        last_logs = o.stdout;
                        found
                    }
                    Ok(o) => {
                        last_logs = format!("exit {:?} stderr={:?}", o.code, o.stderr);
                        false
                    }
                    Err(e) => {
                        last_logs = e;
                        false
                    }
                },
            )
            .map_err(|e| format!("{e}; last logs: {last_logs:?}"))?;
            check_host_caps(all_pid, mask)?;
            check_inspect_caps(&cli, &root_s, &all_id_s, inspect_want)?;
            let out = run_cli(&cli, &["--root", &root_s, "stop", &all_id_s], CLI_TIMEOUT)?;
            expect_ok(&out, &format!("stop ({tag})"))?;
            let want = format!("ID\tSTATUS\tPID\n{all_id_s}\tstopped\t-\n");
            wait_until(
                STATE_TIMEOUT,
                &format!("list to report stopped ({tag})"),
                || {
                    run_cli(&cli, &["--root", &root_s, "list"], CLI_TIMEOUT)
                        .is_ok_and(|o| o.code == Some(0) && o.stdout == want)
                },
            )?;
            let all_cid =
                ContainerId::new(all_id_s.clone()).map_err(|e| format!("id ({tag}): {e:?}"))?;
            let store = open_store(&root)?;
            let rec = get_record(&store, &all_cid)?;
            if rec.status().exit_code() != Some(SIGTERM_HANDLER_EXIT_CODE_FOR_TEST) {
                return Err(format!(
                    "exit code after stop ({tag}): want {SIGTERM_HANDLER_EXIT_CODE_FOR_TEST}, got {:?}",
                    rec.status().exit_code()
                ));
            }
            drop(store);
            wait_until(
                REAP_TIMEOUT,
                &format!("the {tag} container process to vanish"),
                || !Path::new(&format!("/proc/{all_pid}")).exists(),
            )?;
            // delete の supervisor ログ削除は 1 回だけ試す（待たない）ため、supervisor が sink のロックを手放す
            // （プロセス終了）まで待つ。待たないと `FAILED_PRECONDITION` の警告が出る（1 つ目の一連の手順 8 と同じ）。
            wait_supervisor_exit(
                &sup_needle,
                &root_needle,
                &format!("the {tag} supervisor to exit"),
            )?;
            let out = run_cli(&cli, &["--root", &root_s, "delete", &all_id_s], CLI_TIMEOUT)?;
            expect_ok(&out, &format!("delete ({tag})"))?;
            expect(
                !root.join(&all_id_s).exists(),
                &format!("state dir remains after delete ({tag})"),
            )?;
            cleanup.armed = false;
        }

        // 14. kill TERM の一連（#3097・CLI-1・SUP-11・SUP-4）。オプション無しでも Linux の create は既定の `network none` を書くため、annotations は作成世代の 1 件（#1873）。
        // start は `--restart` を渡さず restart 方針は既定の `no`。意図を立てない kill の現状に結果が左右されない。
        let kill_id_s = format!("ssd{}kill", std::process::id());
        cleanup.id = kill_id_s.clone();
        let out = run_cli(
            &cli,
            &[
                "--root", &root_s, "create", "--bundle", bundle_s, &kill_id_s,
            ],
            CLI_TIMEOUT,
        )?;
        expect_ok(&out, "create (kill)")?;
        cleanup.armed = true;
        let kill_generation = {
            let store = open_store(&root)?;
            options_generation(&get_record(
                &store,
                &ContainerId::new(kill_id_s.clone()).map_err(|e| format!("id (kill): {e:?}"))?,
            )?)?
        };
        check_json_plain(&kill_generation, "generation (kill)")?;
        let kill_ann = [(GENERATION_ANNOTATION, kill_generation.as_str())];
        expect_state(
            &cli,
            &root_s,
            &kill_id_s,
            &oci_state_line(&kill_id_s, "created", None, bundle_s, &kill_ann),
        )?;
        let out = run_cli(
            &cli,
            &["--root", &root_s, "start", &kill_id_s],
            START_TIMEOUT,
        )?;
        expect_ok(&out, "start (kill)")?;
        let out = run_cli(&cli, &["--root", &root_s, "list"], CLI_TIMEOUT)?;
        let kill_pid = parse_running_list(&out, &kill_id_s)?;
        wait_sigterm_handler(kill_pid, "SIGTERM handler registration (kill)")?;
        expect_state(
            &cli,
            &root_s,
            &kill_id_s,
            &oci_state_line(&kill_id_s, "running", Some(kill_pid), bundle_s, &kill_ann),
        )?;
        let out = run_cli(
            &cli,
            &["--root", &root_s, "kill", &kill_id_s, KILL_SIGNAL],
            CLI_TIMEOUT,
        )?;
        expect_ok(&out, "kill")?;
        let want = format!("ID\tSTATUS\tPID\n{kill_id_s}\tstopped\t-\n");
        wait_until(STATE_TIMEOUT, "list to report stopped (kill)", || {
            run_cli(&cli, &["--root", &root_s, "list"], CLI_TIMEOUT)
                .is_ok_and(|o| o.code == Some(0) && o.stdout == want)
        })?;
        let kill_cid =
            ContainerId::new(kill_id_s.clone()).map_err(|e| format!("id (kill): {e:?}"))?;
        let store = open_store(&root)?;
        let rec = get_record(&store, &kill_cid)?;
        if rec.status().exit_code() != Some(SIGTERM_HANDLER_EXIT_CODE_FOR_TEST) {
            return Err(format!(
                "exit code after kill: want {SIGTERM_HANDLER_EXIT_CODE_FOR_TEST}, got {:?}",
                rec.status().exit_code()
            ));
        }
        expect(
            rec.explicit_stop() == ExplicitStop::NotRecorded,
            &format!(
                "kill must not record an explicit stop, got {:?}",
                rec.explicit_stop()
            ),
        )?;
        expect(
            rec.restart_count() == 0,
            &format!("restart_count after kill: {}", rec.restart_count()),
        )?;
        drop(store);
        expect_state(
            &cli,
            &root_s,
            &kill_id_s,
            &oci_state_line(&kill_id_s, "stopped", None, bundle_s, &kill_ann),
        )?;
        // 停止済みへの kill は core が `FAILED_PRECONDITION` で拒否する（終了コード 5・op は kill）
        let out = run_cli(
            &cli,
            &["--root", &root_s, "kill", &kill_id_s, KILL_SIGNAL],
            CLI_TIMEOUT,
        )?;
        if out.code != Some(5) || !out.stdout.is_empty() {
            return Err(format!(
                "kill after stop: want exit 5, got {:?} stdout={:?} stderr={:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        let (op, code) = op_and_code(&out.stderr)?;
        if op != "kill" || code != "FAILED_PRECONDITION" {
            return Err(format!(
                "kill after stop: want op=kill code=FAILED_PRECONDITION, got op={op} code={code}"
            ));
        }
        wait_until(REAP_TIMEOUT, "the kill container process to vanish", || {
            !Path::new(&format!("/proc/{kill_pid}")).exists()
        })?;
        wait_supervisor_exit(&sup_needle, &root_needle, "the kill supervisor to exit")?;
        let out = run_cli(
            &cli,
            &["--root", &root_s, "delete", &kill_id_s],
            CLI_TIMEOUT,
        )?;
        expect_ok(&out, "delete (kill)")?;
        expect(
            !root.join(&kill_id_s).exists(),
            "state dir remains after delete (kill)",
        )?;
        cleanup.armed = false;

        // 15. config の ID 写像の拒否（#4711・SEC-5・CLI-1）。create は通り、start が supervisor 経由で
        // `INVALID_ARGUMENT`・終了コード 2・固定文言を返し、記録は `created` のまま・プロセスも残らない。
        let map_id_s = format!("ssd{}map", std::process::id());
        cleanup.id = map_id_s.clone();
        let config_path = bundle.join("config.json");
        let config = fs::read_to_string(&config_path).map_err(|e| format!("read config: {e}"))?;
        let mapped = config.replacen(
            "\"linux\":{",
            "\"linux\":{\"uidMappings\":[{\"containerID\":0,\"hostID\":1000,\"size\":1}],\"gidMappings\":[{\"containerID\":0,\"hostID\":1000,\"size\":1}],",
            1,
        );
        expect(
            mapped.contains("\"uidMappings\""),
            "id mappings were not injected into config.json",
        )?;
        fs::write(&config_path, mapped).map_err(|e| format!("write mapped config: {e}"))?;
        let out = run_cli(
            &cli,
            &["--root", &root_s, "create", "--bundle", bundle_s, &map_id_s],
            CLI_TIMEOUT,
        )?;
        expect_ok(&out, "create (id mappings)")?;
        cleanup.armed = true;
        let out = run_cli(
            &cli,
            &["--root", &root_s, "start", &map_id_s],
            START_TIMEOUT,
        )?;
        let (op, code, message) = error_fields(&out.stderr)?;
        if out.code != Some(2)
            || !out.stdout.is_empty()
            || op != "start"
            || code != "INVALID_ARGUMENT"
            || message != ID_MAPPINGS_MESSAGE
        {
            return Err(format!(
                "start with id mappings: want exit 2 op=start code=INVALID_ARGUMENT message {ID_MAPPINGS_MESSAGE:?}, got {:?} stdout={:?} stderr={:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        let map_container_id =
            ContainerId::new(map_id_s.clone()).map_err(|e| format!("id (map): {e:?}"))?;
        let map_rec = get_record(&open_store(&root)?, &map_container_id)?;
        let map_generation = options_generation(&map_rec)?;
        check_json_plain(&map_generation, "generation (map)")?;
        expect_state(
            &cli,
            &root_s,
            &map_id_s,
            &oci_state_line(
                &map_id_s,
                "created",
                None,
                bundle_s,
                &[(GENERATION_ANNOTATION, map_generation.as_str())],
            ),
        )?;
        // supervisor は報告後もログのフラッシュと後始末を続けるため、終了を待ってから走査・delete に進む。
        wait_supervisor_exit(
            &sup_needle,
            &root_needle,
            "the id-mapping supervisor to exit",
        )?;
        // 残存の確認は、試行に固有の証跡（追跡した supervisor の終了〔上の待ち〕と、記録済みの cgroup）に絞る。
        // `wait_supervisor_exit` は `/proc` の走査（`cmdline` を読めない PID は一致なし扱い）で、終了待ちにだけ使う。
        // `/proc` の全 PID の走査は、無関係なプロセスの読み取り拒否（`hidepid` 等）で合否が揺れるため残存の判定には
        // 使わず、読み取りの失敗を区別する `cgroup.events`・`cgroup.procs` で判定する。
        // 起動途中（exec 前・rootfs の切り替え前）の子も cgroup のメンバーとして捉えられる。supervisor の `prepare` が
        // 配置を記録してから拒否するため、記録は残る（docs/api/id-mappings.md）。cgroup v2 はメンバーのいる cgroup を
        // 削除できないため、cgroup が消えていればメンバーは居ない。残っていれば子孫の cgroup を含めて `cgroup.procs` が
        // 空であること。証跡の読み取りの失敗（NotFound 以外）は観測の失敗として試験を落とす。
        let map_placement = map_rec
            .cgroup()
            .ok_or("record has no cgroup placement (id mappings)")?;
        let map_name = CgroupName::for_instance(&map_container_id, map_placement.instance())
            .map_err(|e| format!("cgroup name (id mappings): {e:?}"))?;
        let map_cgroup = PathBuf::from("/sys/fs/cgroup")
            .join(map_placement.scope().as_str().trim_start_matches('/'))
            .join(map_name.as_str());
        // 起動で fork された子は `CgroupJoin` に達するまで親（この起動専用の委譲スコープ）に残るため、スコープ自体も
        // 消えたか、`cgroup.events` が子孫を含めて `populated 0` になったことを期限つきで確かめる。
        let map_scope_dir = PathBuf::from("/sys/fs/cgroup")
            .join(map_placement.scope().as_str().trim_start_matches('/'));
        wait_scope_unpopulated(&map_scope_dir, REAP_TIMEOUT)?;
        let members = cgroup_subtree_members(&map_cgroup)?;
        expect(
            members.is_empty(),
            &format!(
                "processes remain in the recorded cgroup of the id-mapping container: {members:?}"
            ),
        )?;
        let out = run_cli(&cli, &["--root", &root_s, "delete", &map_id_s], CLI_TIMEOUT)?;
        expect_ok(&out, "delete (id mappings)")?;
        expect(
            !root.join(&map_id_s).exists(),
            "state dir remains after delete (id mappings)",
        )?;
        cleanup.armed = false;
        Ok(scope_present)
    }

    /// `dir` 直下で `prefix` 始まりの名前を返す。ディレクトリ不存在（NotFound）だけを空とし、
    /// それ以外の読み取り失敗（PermissionDenied 等）とエントリ単位の失敗はエラーにする。
    fn list_prefixed(dir: &Path, prefix: &str) -> Result<Vec<String>, String> {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("read dir {}: {e}", dir.display())),
        };
        let mut names = Vec::new();
        for entry in rd {
            let entry = entry.map_err(|e| format!("read dir entry {}: {e}", dir.display()))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(prefix) {
                names.push(name);
            }
        }
        Ok(names)
    }

    fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {}: {e}", path.display()))
    }

    fn wait_until(limit: Duration, what: &str, mut f: impl FnMut() -> bool) -> Result<(), String> {
        let deadline = Instant::now() + limit;
        loop {
            if f() {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!("timed out after {limit:?} waiting for {what}"));
            }
            thread::sleep(POLL);
        }
    }

    fn open_store(root: &Path) -> Result<FileStateStore, String> {
        let root =
            StateRoot::from_override(root.to_path_buf()).map_err(|e| format!("root: {e:?}"))?;
        FileStateStore::open(root).map_err(|e| format!("open store: {e:?}"))
    }

    fn get_record(store: &FileStateStore, id: &ContainerId) -> Result<StateRecord, String> {
        store
            .get(&GetStateRequest::new(id.clone()))
            .map_err(|e| format!("get: {e:?}"))
    }

    /// `/proc` の全プロセスのうち、`/proc/<pid>` のディレクトリが条件に合うものの数。
    fn count_processes(pred: impl Fn(&Path) -> bool) -> usize {
        let Ok(dir) = fs::read_dir("/proc") else {
            return 0;
        };
        dir.flatten()
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
                    && pred(&e.path())
            })
            .count()
    }

    /// 委譲スコープ `dir` が消えるか、`cgroup.events` が `populated 0`（子孫を含めてメンバーなし）になるまで `limit` だけ
    /// 待つ（#4711・REPAIR-5・REPAIR-12）。NotFound 以外の読み取りの失敗と期限切れは `Err`。
    fn wait_scope_unpopulated(dir: &Path, limit: Duration) -> Result<(), String> {
        let deadline = Instant::now() + limit;
        loop {
            let events = match fs::read_to_string(dir.join("cgroup.events")) {
                Ok(t) => t,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(e) => return Err(format!("read {}/cgroup.events: {e}", dir.display())),
            };
            if events.lines().any(|l| l == "populated 0") {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "the delegated scope {} is still populated after {limit:?}: {events:?}",
                    dir.display()
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// cgroup とその子孫の `cgroup.procs` に載る pid を集める（#4711・REPAIR-12）。cgroup（または走査中の子孫）が
    /// 消えていれば（NotFound）メンバーは居ない（cgroup v2 はメンバーのいる cgroup を削除できない）。他の読み取り失敗は `Err`。
    fn cgroup_subtree_members(dir: &Path) -> Result<Vec<String>, String> {
        let procs = match fs::read_to_string(dir.join("cgroup.procs")) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(format!("read {}/cgroup.procs: {e}", dir.display())),
        };
        let mut members: Vec<String> = procs.split_whitespace().map(str::to_string).collect();
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(members),
            Err(e) => return Err(format!("read dir {}: {e}", dir.display())),
        };
        for entry in entries {
            let entry = entry.map_err(|e| format!("read dir entry {}: {e}", dir.display()))?;
            let is_dir = match entry.file_type() {
                Ok(t) => t.is_dir(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => return Err(format!("file type {}: {e}", entry.path().display())),
            };
            if is_dir {
                members.extend(cgroup_subtree_members(&entry.path())?);
            }
        }
        Ok(members)
    }

    /// `list` の stdout が `ID\tSTATUS\tPID\n<id>\trunning\t<pid>\n` と完全一致することを確かめ、pid を返す。
    fn parse_running_list(out: &RunOut, id: &str) -> Result<u32, String> {
        expect_ok_code(out, "list")?;
        let body = out
            .stdout
            .strip_prefix("ID\tSTATUS\tPID\n")
            .ok_or_else(|| format!("list header: {:?}", out.stdout))?;
        let row = body
            .strip_prefix(&format!("{id}\trunning\t"))
            .and_then(|r| r.strip_suffix('\n'))
            .ok_or_else(|| format!("list row: {:?}", out.stdout))?;
        let pid: u32 = row.parse().map_err(|_| format!("list pid: {row:?}"))?;
        expect(pid > 0, "list pid must be positive")?;
        Ok(pid)
    }

    fn expect_ok_code(out: &RunOut, what: &str) -> Result<(), String> {
        if out.code != Some(0) {
            return Err(format!(
                "{what}: want exit 0, got {:?} stdout={:?} stderr={:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        Ok(())
    }

    /// 終了コード 0・stdout と stderr が空。
    fn expect_ok(out: &RunOut, what: &str) -> Result<(), String> {
        if out.code != Some(0) || !out.stdout.is_empty() || !out.stderr.is_empty() {
            return Err(format!(
                "{what}: want exit 0 with empty output, got {:?} stdout={:?} stderr={:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        Ok(())
    }

    /// stderr がちょうど 1 行で、その全体が JSON オブジェクトとして読めることを共有検査器で確かめ、
    /// `event` が `oci_runtime_error`（ライフサイクル操作の失敗の形。ERR-2）であることを照合して、
    /// トップレベルの `op`・`code`・`message` を返す（入れ子・壊れた JSON・複数行は拒否。ERR-1・ERR-4・REPAIR-12）。
    fn error_fields(stderr: &str) -> Result<(String, String, String), String> {
        let facts = super::json_lines_contract::check_stream(
            stderr.as_bytes(),
            super::json_lines_contract::SHARED_MAX_LOG_LINE_BYTES,
        )
        .map_err(|v| format!("stderr is not one JSON object line ({v:?}): {stderr:?}"))?;
        let [f] = facts.as_slice() else {
            return Err(format!("stderr is not exactly one line: {stderr:?}"));
        };
        let get = |k: &str| {
            f.str_of(k)
                .map(str::to_string)
                .ok_or_else(|| format!("no top-level string {k} in {stderr:?}"))
        };
        let event = get("event")?;
        if event != "oci_runtime_error" {
            return Err(format!(
                "event: want oci_runtime_error, got {event:?} in {stderr:?}"
            ));
        }
        Ok((get("op")?, get("code")?, get("message")?))
    }

    fn op_and_code(stderr: &str) -> Result<(String, String), String> {
        error_fields(stderr).map(|(o, c, _)| (o, c))
    }

    /// 実効 UID を `/proc/self/status` から読む（`unsafe` の syscall を使わないため）。
    fn effective_uid() -> Result<u32, String> {
        let text = fs::read_to_string("/proc/self/status").map_err(|e| e.to_string())?;
        text.lines()
            .find_map(|l| l.strip_prefix("Uid:"))
            .and_then(|rest| rest.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| "no effective uid in /proc/self/status".to_string())
    }

    struct RunOut {
        code: Option<i32>,
        stdout: String,
        stderr: String,
    }

    fn spawn_reader<R: Read + Send + 'static>(mut pipe: R) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        rx
    }

    /// 実バイナリを有限期限内で実行する（REPAIR-5）。試験用の差し替え口は子の環境から外し、本番の解決経路を通す。
    fn run_cli(cli: &Path, args: &[&str], limit: Duration) -> Result<RunOut, String> {
        let mut child = Command::new(cli)
            .args(args)
            .env_remove("FANDHE_CONTAINER_PLUGIN_PATH_SEARCH")
            .env_remove("FANDHE_CONTAINER_OP_LOG")
            .env_remove("FANDHE_CONTAINER_TEST_SYSTEMD_RUN")
            .env_remove("FANDHE_CONTAINER_TEST_LOGS_FOLLOW_DEADLINE_MS")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn cli: {e}"))?;
        let out_rx = spawn_reader(child.stdout.take().ok_or("stdout not piped")?);
        let err_rx = spawn_reader(child.stderr.take().ok_or("stderr not piped")?);
        let deadline = Instant::now() + limit;
        let status = loop {
            match child.try_wait().map_err(|e| format!("poll cli: {e}"))? {
                Some(s) => break s,
                None if Instant::now() >= deadline => {
                    return Err(match kill_and_reap(&mut child) {
                        Ok(()) => format!("cli did not exit within {limit:?}"),
                        Err(e) => format!("cli did not exit within {limit:?}; {e}"),
                    });
                }
                None => thread::sleep(POLL),
            }
        };
        let collect = Instant::now() + REAP_TIMEOUT;
        let remaining = || collect.saturating_duration_since(Instant::now());
        let stdout = out_rx
            .recv_timeout(remaining())
            .map_err(|_| "stdout was not collected in time".to_string())?;
        let stderr = err_rx
            .recv_timeout(remaining())
            .map_err(|_| "stderr was not collected in time".to_string())?;
        Ok(RunOut {
            code: status.code(),
            stdout: String::from_utf8_lossy(&stdout).into_owned(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }

    // ---- bundle の用意（rootfs の部品は core の tests/support/minimal_rootfs.rs と共有。#2963・REPAIR-1） ----

    /// bundle（`config.json` と最小 rootfs）を作る。`/probe` は本試験の実行ファイルのコピー。
    fn make_bundle(bundle: &Path) -> Result<(), String> {
        super::minimal_rootfs::mkdir(bundle)?;
        let ld = super::minimal_rootfs::install_binary_at(
            &bundle.join("rootfs"),
            "probe",
            &["proc", "dev", "tmp", "etc"],
        )?;
        // uidMappings / gidMappings は書かない（非空は start が INVALID_ARGUMENT で拒否する。手順 15 が照合）。
        // cgroupsPath も書かない（空文字列を含め、指定があれば `check_cgroups_path` が UNIMPLEMENTED で拒否する）。
        let config = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs","readonly":false}},"hostname":"fandhe-ssd",
"process":{{"user":{{"uid":0,"gid":0}},"args":["/probe","--container-probe"],
"env":["PATH=/","TERM=dumb","LD_LIBRARY_PATH={ld}"],"cwd":"/"}},
"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"uts"}},{{"type":"ipc"}},{{"type":"user"}}]}}}}"#
        );
        fs::write(bundle.join("config.json"), config).map_err(|e| format!("write config: {e}"))
    }
}

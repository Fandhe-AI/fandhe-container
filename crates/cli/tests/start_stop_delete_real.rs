//! CLI の実バイナリだけで、本番の rootless の `start` から `stop`・`delete` までを通す実機前提の通し試験（CORE-4・CORE-3・
//! OCI-6・SUP-1・SUP-4・CLI-1・REPAIR-5・REPAIR-12。TASK-157 追補・TASK-79 追補。`docs/verification/rootless-start-cgroup.md` の
//! シナリオ 2）。
//!
//! `create` → `start`（`systemd-run --user --scope -p Delegate=yes` で supervisor を新 scope に包み、core の本番 launcher を呼ぶ）→ `list`
//! → `logs` → `stop` → `list` → `delete` → 2 回目の `delete` を、各段の終了コード・出力・状態記録の具体値で照合し、
//! cgroup・状態ディレクトリ・`supervisor.sock`・ログ・プロセスの残骸が無いことを確かめる。分担: supervisor の bin は
//! `crates/supervisor/tests/supervisor_bin_real.rs`、scope は `start_scope_real.rs`、cgroup 削除は `delete_cgroup_real.rs`、
//! 中断された予約の回復は `start_recover_real.rs`。重複させない。
//!
//! 同じ実行ファイルが 4 役（親と、コンテナ内のプローブ `--container-probe`、`exec` で起動する `--container-exec-echo`・`--container-exec-tty`）。親は `--ignored` のときだけ実機シナリオ
//! を動かす。必要環境: Linux 6.12 以上（Landlock ABI 6 以上）・cgroup v2・非 root・非特権 user namespace・`systemd-run --user`。
//! 試験全体を `systemd-run --user --scope -p Delegate=yes` で包んで実行し（CLI の `delete` は自分の cgroup
//! から委譲を検出する）、事前に `cargo build -p fandhe-container-supervisor` を行う。CLI と supervisor は作業ディレクトリへ 0755
//! でコピーし、特権ランチャーは置かない（置くと CLI が rootful のインストールとみなす）。前提が欠けたら skip
//! ではなく失敗する。`-- --ignored` 指定時のみ実行し（ci.md「実機前提テスト」）、未指定は案内を出して成功する。
//!
//! ```text
//! cargo build -p fandhe-container-supervisor
//! cargo test -p fandhe-container-cli --test start_stop_delete_real --no-run
//! systemd-run --user --scope -p Delegate=yes <target/debug/deps/start_stop_delete_real-XXXX> --ignored
//! ```
//!
//! 起動オプション・cap・read-only の観測は `scenario_body`・`check_expected_masks`・`OPT_ROOT_RO_LINE` の doc、`state` と `kill` は
//! `expect_state` の doc、成功行と失敗行の書式は `main` の doc、プローブの寿命と SIGTERM は `probe` の doc、
//! named volume の中身と所有者（CRI-7・STACK-8・SEC-5・#4950）は `check_volume`、`up` → `down --volumes`（#5938）は
//! `check_down_volumes`、共有・複製の rootfs の作り直し（#5999・#6005）は `check_rootfs_recreate` の doc を参照。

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
    if std::env::args().any(|a| a == "--container-exec-echo") {
        linux::exec_echo();
    }
    if std::env::args().any(|a| a == "--container-exec-tty") {
        linux::exec_tty();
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
#[path = "support/image_fixture.rs"]
mod image_fixture;

#[cfg(all(
    target_os = "linux",
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
#[path = "support/pty.rs"]
mod pty;

// `pty` が使う、子を期限つきで待つ共有補助（REPAIR-5）。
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
mod linux {
    use std::fs;
    use std::io::{ErrorKind, Read, Write as _};
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitCode, Stdio};
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    use fandhe_container_core::capabilities::{Capability, OCI_DEFAULT_CAPABILITIES};
    use fandhe_container_core::cgroups::CgroupName;
    use fandhe_container_core::exec::{IsolationPrivilege, SIGTERM_HANDLER_EXIT_CODE_FOR_TEST};
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        AccessMode, ContainerId, ContainerState, ExplicitStop, GetStateRequest, GuestPath,
        StateRecord, StateStore, VolumeAttachRequest, VolumeCreateRequest, VolumeName,
        VolumeProvider as _, VolumeSource,
    };
    use fandhe_container_core::volume_store::{FileVolumeStore, VolumeRoot};
    use fandhe_container_oci::image_management::ImageStore;
    use fandhe_container_supervisor::container_options::store::GENERATION_ANNOTATION;
    use fandhe_container_supervisor::start_entry::resolve_self_launch_privilege;

    use super::image_fixture::{Entry, seed_image, tar_of};

    /// `start` と、子の CLI を順に呼ぶ `up`・`down` を待つ上限（CLI 自身の受信期限より長く取る。REPAIR-5）。
    const START_TIMEOUT: Duration = Duration::from_secs(90);
    /// それ以外の CLI を待つ上限（REPAIR-5）。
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
    /// create に渡す `--cap-drop`（Docker 互換の接頭辞なし表記。正規化は core の `parse_drop_list` が担う。SEC-1・CLI-1）。
    const OPT_CAP_DROP: &str = "NET_RAW";
    /// config の ID 写像の拒否の固定文言（core の `reject_config_id_mappings`。SEC-5・CORE-6）。
    const ID_MAPPINGS_MESSAGE: &str = "linux.uidMappings / linux.gidMappings are not accepted: ID mappings are derived from the runtime privilege model (SEC-5)";
    /// OCI 既定 14 個のビットマスク（`CapBnd` 等。bit 番号は Linux の capability 番号。SEC-1）。
    const OCI_DEFAULT_MASK: u64 = 0x0000_0000_a804_25fb;
    /// OCI 既定から NET_RAW（bit 13）だけを落としたマスク。`production_launcher` のシナリオ T（0xa00405fb）とは別の値。
    const NET_RAW_DROPPED_MASK: u64 = 0x0000_0000_a804_05fb;
    /// `/proc/self/status` から読む capability 5 集合のキー（プローブの出力順）。
    const CAP_KEYS: [&str; 5] = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"];
    /// NET_RAW を落としたときの `inspect` の `capabilities` の観測（番号順の 13 個）。
    const NET_RAW_DROPPED_INSPECT: &str = "\"capabilities\":{\"bounding\":[\"CAP_CHOWN\",\"CAP_DAC_OVERRIDE\",\"CAP_FOWNER\",\"CAP_FSETID\",\"CAP_KILL\",\"CAP_SETGID\",\"CAP_SETUID\",\"CAP_SETPCAP\",\"CAP_NET_BIND_SERVICE\",\"CAP_SYS_CHROOT\",\"CAP_MKNOD\",\"CAP_AUDIT_WRITE\",\"CAP_SETFCAP\"]}";
    /// `--cap-drop ALL` のときの `inspect` の `capabilities` の観測。
    const ALL_DROPPED_INSPECT: &str = "\"capabilities\":{\"bounding\":[]}";
    /// `--cap-drop ALL` の後に戻す capability（SEC-1・CLI-1）。
    const OPT_CAP_ADD: &str = "NET_BIND_SERVICE";
    /// NET_BIND_SERVICE（bit 10）だけのマスク。
    const NET_BIND_SERVICE_MASK: u64 = 1 << 10;
    /// `--cap-drop ALL --cap-add NET_BIND_SERVICE` のときの `inspect` の `capabilities` の観測。
    const NET_BIND_SERVICE_ONLY_INSPECT: &str =
        "\"capabilities\":{\"bounding\":[\"CAP_NET_BIND_SERVICE\"]}";
    /// `create --read-only` のコンテナ内で、rootfs 直下への新規作成が返すべき errno(`EROFS` = 30)。
    /// mount の RDONLY が Landlock の拒否(`EACCES` = 13)より先に効くため 30 になる。13 や 0 は失敗として扱う。
    /// `--read-only`（CLI-1・SUP-12・CORE-5）: プローブが rootfs 直下への新規作成の errno を `OPT_ROOT_RO <errno>` として出し、
    /// 親が本行と `inspect` の `"rootReadonly":true` を照合する。
    const OPT_ROOT_RO_LINE: &str = "stdout OPT_ROOT_RO 30";
    /// `/proc/<pid>/status` の `SigCgt`・`SigBlk` で SIGTERM（15）に当たるビット（1 << 14）。
    const SIGTERM_CAUGHT_BIT: u64 = 1 << 14;
    /// `state` の `ociVersion` の期待値（リテラル）。supervisor の `OCI_STATE_VERSION` と二重に照合する。
    const OCI_STATE_VERSION_LITERAL: &str = "1.3.0";
    /// `--init`（SUP-8・CLI-1）を付けないコンテナでの `PROBE_PID <pid> <ppid>`。プローブが pid namespace の PID 1
    /// （親は namespace の外なので 0）であること。
    const PROBE_PID_LINE: &str = "stdout PROBE_PID 1 0";
    /// `create --init` のコンテナでの `PROBE_PID`。プローブは自前の init（PID 1）が fork した PID 2。
    const INIT_PROBE_PID_LINE: &str = "stdout PROBE_PID 2 1";
    /// `--init` の下で `stop` した後の終了コード。init が転送した SIGTERM でハンドラの無いプローブが死に、
    /// `128 + 15` が記録に残る（SUP-8・#512）。転送されなければ猶予の後の SIGKILL で 137 になる。
    const INIT_STOP_EXIT: i32 = 128 + 15;
    /// `kill` に渡すシグナル。TERM はプローブのハンドラが終了コード 43 で終わるため、init への到達が終了コードで分かる。
    const KILL_SIGNAL: &str = "TERM";

    /// named volume の実体名（`up` と同じ `<project>.<名前>`）と、コンテナ内のマウント先（CRI-7・#4950）。
    const VOLUME_NAME: &str = "ssd.data";
    const VOLUME_DESTINATION: &str = "/vol";
    /// 同じ named volume の 2 つ目のマウント先と、それをプローブへ渡す環境変数（#5947）。
    const SECOND_DESTINATION: &str = "/vol2";
    const SECOND_DESTINATION_ENV: &str = "FANDHE_SECOND_VOLUME";
    /// 2 つのマウント先に同じ中身が見えたときにプローブが出す行。
    const SECOND_VOLUME_SAME: &str = "SECOND_VOLUME_SAME";
    /// `up --project-name ssd` のサービス `web` のコンテナ ID（#5938）。ボリューム `data` の実体名は [`VOLUME_NAME`] になる。
    const UP_CONTAINER: &str = "ssd.web";
    /// 同じ `up` で `web` の後に起動するサービス `zeb` のコンテナ ID と、ボリューム `other` の実体名（#5946）。
    const UP_SECOND_CONTAINER: &str = "ssd.zeb";
    const UP_SECOND_VOLUME: &str = "ssd.other";
    /// コンテナの uid 1 が持つ、named volume の中の書き込み不可のディレクトリ（SEC-5・#5921）。
    /// 中のファイルはホストの実効 uid では消せない（親が実行ユーザーのものでも、この木は `EACCES` になる）。
    const SUBORDINATE_DIR: &str = "subordinate";
    /// `create --rootfs-overlay` のコンテナ ID（#5999）。
    const OVERLAY_CONTAINER: &str = "ssd.overlay";
    /// `create --unpack` のコンテナ ID（#6005）。
    const UNPACK_CONTAINER: &str = "ssd.unpack";

    /// コンテナ内で動くプローブ。SIGTERM のハンドラ（`_exit(43)` のみ）を登録してから `READY_TERM` を出して待つ。
    ///
    /// 親は `READY_TERM` を待つ。最大 60 秒（`PROBE_LIFETIME`）で終了コード 8 になる。
    /// PID 1 は `SIG_DFL` のシグナルを受けないため、ハンドラ無しでは SIGTERM が捨てられ、
    /// 寿命切れを停止と取り違える（REPAIR-3）。
    /// PID 1 でなければ（`--init` の下）ハンドラを登録せずに `PROBE_PID` だけを出して待つ（init が転送する `stop` の
    /// SIGTERM で死ぬ。[`INIT_STOP_EXIT`]）。
    pub fn probe() -> ! {
        let mut out = std::io::stdout();
        let pid = std::process::id();
        if let Err(e) = append_to_volume() {
            let _ = writeln!(out, "VOLUME_WRITE_FAILED {e}");
            std::process::exit(9);
        }
        if pid != 1 {
            let _ = writeln!(
                out,
                "PROBE_PID {pid} {}",
                std::os::unix::process::parent_id()
            );
            let _ = out.flush();
            let deadline = Instant::now() + PROBE_LIFETIME;
            while Instant::now() < deadline {
                thread::sleep(Duration::from_millis(100));
            }
            std::process::exit(8);
        }
        if let Err(e) = fandhe_container_core::exec::exit_on_sigterm_for_test() {
            let _ = writeln!(out, "TERM_HANDLER_FAILED {e}");
            let _ = out.flush();
            std::process::exit(9);
        }
        let _ = writeln!(
            out,
            "PROBE_PID {pid} {}",
            std::os::unix::process::parent_id()
        );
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

    /// named volume のファイルへ 1 行足す（#4950）。結果はホスト側の [`check_volume`] が見る。
    fn append_to_volume() -> std::io::Result<()> {
        let mut file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(Path::new(VOLUME_DESTINATION).join("written"))?;
        let uid = effective_uid().map_err(std::io::Error::other)?;
        let line = format!("container uid {uid}\n");
        file.write_all(line.as_bytes())?;
        // 2 か所目が渡されていれば、同じ中身が見えることも確かめる（#5947）。
        if let Some(second) = std::env::var_os(SECOND_DESTINATION_ENV) {
            let seen = fs::read_to_string(Path::new(&second).join("written"))?;
            if !seen.ends_with(&line) {
                return Err(std::io::Error::other("the second mount shows other data"));
            }
            writeln!(std::io::stdout(), "{SECOND_VOLUME_SAME}")?;
        }
        // 範囲の写像があるときだけ、コンテナの uid 1 の木を 1 つ置く（ホストでは subuid の所有。#5921）。
        let mapped = |file| maps_id(std::process::id(), file, 1).map_err(std::io::Error::other);
        let dir = Path::new(VOLUME_DESTINATION).join(SUBORDINATE_DIR);
        if !(mapped("uid_map")? && mapped("gid_map")?) || dir.exists() {
            return Ok(());
        }
        fs::create_dir(&dir)?;
        let file = dir.join("f");
        fs::write(&file, "")?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o555))?;
        std::os::unix::fs::chown(&file, Some(1), Some(1))?;
        std::os::unix::fs::chown(&dir, Some(1), Some(1))
    }

    /// `exec` で起動される役。標準入力を EOF まで読み、cwd と合わせて stdout と stderr へ分けて返して終了コード 7 で終わる（#2712）。
    /// 末尾の `reopened` は、継承した fd ではなく `/dev/stdout`・`/dev/stderr` をパスで開き直して書く（#5869）。
    /// root 以外では、pipe を逆向き（stdin へ書く・stdout と stderr を読む）に開くと `EACCES` になることも確かめる（SEC-5・#5876）。
    pub fn exec_echo() -> ! {
        let mut input = String::new();
        let read = std::io::stdin().read_to_string(&mut input);
        let cwd = std::env::current_dir().unwrap_or_default();
        print!("out[{input}] cwd[{}]", cwd.display());
        eprint!("err[{}]", read.is_ok());
        let _ = std::io::stdout().flush();
        for path in ["/dev/stdout", "/dev/stderr"] {
            let reopened = fs::OpenOptions::new()
                .write(true)
                .open(path)
                .and_then(|mut f| f.write_all(b" reopened"));
            if let Err(e) = reopened {
                eprint!(" {path}: {e}");
            }
        }
        if fs::metadata("/proc/self").is_ok_and(|m| m.uid() != 0) {
            for (fd, write) in [(0, true), (1, false), (2, false)] {
                let path = format!("/proc/self/fd/{fd}");
                if !fs::metadata(&path).is_ok_and(|m| m.file_type().is_fifo()) {
                    continue;
                }
                let opened = fs::OpenOptions::new().read(!write).write(write).open(&path);
                if !matches!(&opened, Err(e) if e.kind() == ErrorKind::PermissionDenied) {
                    eprint!(" fd {fd} the wrong way: {opened:?}");
                }
            }
        }
        std::process::exit(7);
    }

    /// `exec --tty` で起動される役。fd 0〜2 が端末か・始めの大きさ・`TERM` を標準出力へ、もう 1 行を標準エラーへ書いて
    /// 終了コード 7 で終わる（#5863）。
    pub fn exec_tty() -> ! {
        use std::io::IsTerminal as _;
        use std::os::fd::AsFd as _;
        let (stdin, stdout) = (std::io::stdin(), std::io::stdout());
        let stderr = std::io::stderr().is_terminal();
        let size = fandhe_container_core::exec::WindowSize::of_terminal(stdin.as_fd())
            .map(|s| (s.rows(), s.cols()));
        println!(
            "tty[{} {} {stderr}] size[{size:?}] term[{:?}]",
            stdin.is_terminal(),
            stdout.is_terminal(),
            std::env::var("TERM")
        );
        eprintln!("err");
        std::process::exit(7);
    }

    /// 稼働中のコンテナへの `exec` で、標準出力・標準エラー・終了コードがそのまま届き、標準入力は `-i` のときだけ
    /// 届くことを照合する（SUP-6・CLI-1・#2712）。cwd は既定が `process.cwd`（`/tmp`）で、`--cwd` が優先される（OCI-1）。
    /// 不在の `--cwd` は 3、symlink は 2、ID 写像の外の `--user` は 2 で拒否し、コマンドは起動しない（ERR-2・SEC-5）。写像の広さは
    /// 環境で違うので、`--user` はどの写像にも無い `u32::MAX` で確かめる（受理した後の資格情報は `exec_subordinate_e2e` が照合する）。
    /// root 以外での `/dev/stdout`・`/dev/stderr` の開き直し（SEC-5・#5869）は、写像が 1000 を含むときだけ照合する。含まなければ
    /// `not applicable` の行を出し、CI はそれを禁止行にする。
    /// 名前の `--user`（#5864）は、rootfs の `etc`（bundle 側）に passwd・group を置いて照合する。
    fn check_exec(
        cli: &Path,
        root_s: &str,
        id_s: &str,
        pid: u32,
        etc: &Path,
    ) -> Result<(), String> {
        let write = |name: &str, body: &[u8]| {
            fs::write(etc.join(name), body).map_err(|e| format!("write {name}: {e}"))
        };
        write(
            "passwd",
            b"root:x:0:0::/:\napp:x:1000:1000::/:\nfar:x:4294967294:0::/:\n",
        )?;
        write("group", b"root:x:0:\napp:x:1000:\n")?;
        let mut cases = vec![
            (&[][..], "out[] cwd[/tmp] reopened"),
            (&["-i"], "out[hello\n] cwd[/tmp] reopened"),
            (&["--cwd", "/"], "out[] cwd[/] reopened"),
            (&["--cwd", "/etc"], "out[] cwd[/etc] reopened"),
            (&["--user", "0:0"], "out[] cwd[/tmp] reopened"),
            (&["--user", "root"], "out[] cwd[/tmp] reopened"),
            (&["--user", "0:root"], "out[] cwd[/tmp] reopened"),
        ];
        if maps_id(pid, "uid_map", 1000)? && maps_id(pid, "gid_map", 1000)? {
            cases.push((&["--user", "1000"], "out[] cwd[/tmp] reopened"));
            cases.push((&["--user", "1000:1000"], "out[] cwd[/tmp] reopened"));
            cases.push((&["-i", "--user", "1000"], "out[hello\n] cwd[/tmp] reopened"));
            cases.push((&["--user", "app"], "out[] cwd[/tmp] reopened"));
            cases.push((&["--user", "app:app"], "out[] cwd[/tmp] reopened"));
        } else {
            println!(
                "start_stop_delete_real: exec as a non-root user not applicable (id 1000 is not mapped)"
            );
        }
        for (flag, want) in cases {
            let mut args = vec!["--root", root_s, "exec"];
            args.extend(flag);
            args.extend([id_s, "/probe", "--container-exec-echo"]);
            let out = run_cli_with(cli, &args, b"hello\n", START_TIMEOUT)?;
            let want_err = "err[true] reopened";
            if (out.code, out.stdout.as_str(), out.stderr.as_str()) != (Some(7), want, want_err) {
                return Err(format!(
                    "exec {flag:?}: want exit 7 stdout {want:?} stderr {want_err:?}, got exit {:?} stdout {:?} stderr {:?}",
                    out.code, out.stdout, out.stderr
                ));
            }
        }
        // `--tty`: コマンドの fd 0〜2 はコンテナの端末で、標準エラーも標準出力へ届く（#5863）。CLI の標準入出力は pipe のまま。
        // `TERM` は、コンテナ定義に無ければ `xterm`。CLI を起動した環境の値は届かない（SEC-1）。
        let args = ["--root", root_s, "exec", "-t", id_s, "/probe"];
        let args = [&args[..], &["--container-exec-tty"]].concat();
        let host_term = [("TERM", Path::new("vt52"))];
        let out = run_cli_env(cli, &args, &host_term, &[], START_TIMEOUT)?;
        let want = "tty[true true true] size[Ok((0, 0))] term[Ok(\"xterm\")]\r\nerr\r\n";
        if (out.code, out.stdout.as_str(), out.stderr.as_str()) != (Some(7), want, "") {
            return Err(format!(
                "exec -t: want exit 7 stdout {want:?}, got exit {:?} stdout {:?} stderr {:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        // `-i -t`: 利用者の端末に打った行と EOF（Ctrl-D）が、コンテナの端末を通ってコマンドへ届く（#5863）。
        // 先に打っても文字が変わらないよう、利用者の端末は初めから raw にする（切り替えと復元は binary_entry が照合する）。
        let (master, path, slave) = super::pty::open_pty();
        super::pty::stty(&path, &["raw"]);
        let mut user = fs::File::from(master.into_owned_fd());
        user.write_all(b"hello\r\x04")
            .map_err(|e| format!("type: {e}"))?;
        let args = ["--root", root_s, "exec", "-i", "-t", id_s, "/probe"];
        let args = [&args[..], &["--container-exec-echo"]].concat();
        let out = run_cli_stdin(cli, &args, &[], slave.into(), &[], START_TIMEOUT)?;
        let want = "hello\r\nout[hello\r\nerr[true]] cwd[/tmp] reopened reopened";
        if (out.code, out.stdout.as_str(), out.stderr.as_str()) != (Some(7), want, "") {
            return Err(format!(
                "exec -i -t: want exit 7 stdout {want:?}, got exit {:?} stdout {:?} stderr {:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        // 利用者の端末の大きさは、コマンドの起動時にはもうコンテナの端末に入っている。明示の `TERM` はそのまま（#5863）。
        super::pty::stty(&path, &["rows", "31", "cols", "97"]);
        let slave = fs::File::options().read(true).write(true).open(&path);
        let slave = slave.map_err(|e| format!("slave: {e}"))?;
        let args = ["--root", root_s, "exec", "-it", "--env", "TERM=vt100", id_s];
        let args = [&args[..], &["/probe", "--container-exec-tty"]].concat();
        let out = run_cli_stdin(cli, &args, &[], slave.into(), &[], START_TIMEOUT)?;
        let want = "tty[true true true] size[Ok((31, 97))] term[Ok(\"vt100\")]\r\nerr\r\n";
        if (out.code, out.stdout.as_str(), out.stderr.as_str()) != (Some(7), want, "") {
            return Err(format!(
                "exec -it with a window size: want exit 7 stdout {want:?}, got exit {:?} stdout {:?} stderr {:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        let bad_cwd = "exec stage working_dir: the working directory is missing, not a directory, or a symlink";
        let bad_user = "exec stage validate: the requested exec user is not mapped in the container user namespace (SEC-5)";
        let bad_name = "the exec user is not in /etc/passwd of the container";
        let bad_group = "the exec group is not in /etc/group of the container";
        let bad_file = "/etc/passwd or /etc/group of the container is not a readable plain file within the size limit";
        let reject = |option: &str, value: &str, exit: i32, code: &str, message: &str| {
            let args = ["--root", root_s, "exec", option, value, id_s, "/probe"];
            let args = [&args[..], &["--container-exec-echo"]].concat();
            let out = run_cli(cli, &args, START_TIMEOUT)?;
            let want = format!(
                "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n"
            );
            if (out.code, out.stdout.as_str(), out.stderr.as_str()) != (Some(exit), "", &want) {
                return Err(format!(
                    "exec {option} {value}: want exit {exit} stderr {want:?}, got exit {:?} stdout {:?} stderr {:?}",
                    out.code, out.stdout, out.stderr
                ));
            }
            Ok(())
        };
        reject("--cwd", "/missing", 3, "NOT_FOUND", bad_cwd)?;
        for (option, value, message) in [
            ("--cwd", CWD_LINK, bad_cwd),
            ("--user", "4294967295", bad_user),
            ("--user", "0:4294967295", bad_user),
            ("--user", "far", bad_user),
            ("--user", "nobody", bad_name),
            ("--user", "root:nobody", bad_group),
        ] {
            reject(option, value, 2, "INVALID_ARGUMENT", message)?;
        }
        // 信用しない passwd（#5864・SEC-1）: 上限（1 MiB）超えと、正しい中身を指す symlink は読まない。
        write("passwd", &[b'\n'; (1 << 20) + 1])?;
        reject("--user", "root", 5, "FAILED_PRECONDITION", bad_file)?;
        write("real", b"root:x:0:0::/:\n")?;
        fs::remove_file(etc.join("passwd")).map_err(|e| format!("remove: {e}"))?;
        std::os::unix::fs::symlink("/etc/real", etc.join("passwd"))
            .map_err(|e| format!("symlink: {e}"))?;
        reject("--user", "root", 5, "FAILED_PRECONDITION", bad_file)?;
        // 不在のコマンド: 終了コードは 127 のまま、最後の行が失敗した段を示す（ERR-1・#5865）。前の行は子の自由文。
        let args = ["--root", root_s, "exec", id_s, "/missing-command"];
        let out = run_cli(cli, &args, START_TIMEOUT)?;
        let want = "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"NOT_FOUND\",\"message\":\"exec stage open_entrypoint: the exec child could not open the entrypoint\"}";
        if (out.code, out.stdout.as_str(), out.stderr.lines().last()) != (Some(127), "", Some(want))
        {
            return Err(format!(
                "exec of a missing command: want exit 127 last stderr line {want:?}, got exit {:?} stdout {:?} stderr {:?}",
                out.code, out.stdout, out.stderr
            ));
        }
        Ok(())
    }

    /// `/proc/<pid>/<file>`（`uid_map`・`gid_map`）が user namespace 内の `id` を含むか。
    fn maps_id(pid: u32, file: &str, id: u32) -> Result<bool, String> {
        let path = format!("/proc/{pid}/{file}");
        let text = fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
        Ok(text.lines().any(|line| {
            let mut columns = line.split_whitespace().map(str::parse::<u32>);
            match (columns.next(), columns.nth(1)) {
                (Some(Ok(first)), Some(Ok(count))) => {
                    id.checked_sub(first).is_some_and(|offset| offset < count)
                }
                _ => false,
            }
        }))
    }

    /// rootfs の中の `/tmp` を指す symlink（`exec --cwd` の拒否の照合用。#2712）。
    const CWD_LINK: &str = "/tmp-link";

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

    /// `/proc/self/status` の capability 集合 `key` の値（16 桁 16 進。読めなければ `unreadable`）。読み取りには上限を付ける。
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

    /// 親の入口。`--ignored` が無ければ案内を出して成功し、あれば実機シナリオを動かして各段の成功行を出す。
    ///
    /// 最終行は `start_stop_delete_real: cli start ran the container under the production launcher; stop recorded Stopped(43);
    /// delete left no cgroup, state dir, control socket or logs`（1 行）。使い捨ての CI runner（`platform-ci` の ubuntu）で
    /// 実行し、成功行を照合する。
    /// 前提欠如（委譲 cgroup・Landlock ABI）は 1 行目が `start_stop_delete_real: PRECONDITION FAILED (test environment, ...)`、
    /// それ以外の失敗は `start_stop_delete_real: FAILED: ...`（分類元は core の `tests/support/precondition.rs`。
    /// cli は薄いアダプタ経由。CLI-1・REPAIR-12）。CI は両方を禁止行にする。
    /// 手元の実機での実行と結果の記録は人間担当（#2062・#1621）で、Agent はホストに transient scope と cgroup を
    /// 作るため手元では実行しない。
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
                    "start_stop_delete_real: create --init ran the probe as PID 2 under the init (PID 1); the init ended with the child's exit code 7; delete left no state dir"
                );
                println!(
                    "start_stop_delete_real: scenario ok scope_present_before_delete={scope_present}"
                );
                println!(
                    "start_stop_delete_real: cli start mounted one named volume into 5 containers in turn; the lines they wrote as uid 0 survived each delete, owned by the host user; volume rm refused the volume while attached and removed it after detach"
                );
                println!(
                    "start_stop_delete_real: cli start under up wrote a named volume; down --volumes stopped and removed the container, then removed the volume and left only the lock in the volume root"
                );
                println!(
                    "start_stop_delete_real: cli start wrote into a shared rootfs overlay and into an unpacked rootfs; delete removed both, including files of another uid when ids are mapped, and the same bundle was created again"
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

    /// 期待マスクのリテラルを core の公開 API（`OCI_DEFAULT_CAPABILITIES`）から導出した値と突き合わせる（SEC-1・CLI-1）。
    /// リテラルの打ち間違いで試験が弱まるのを防ぐ二重照合。
    ///
    /// `--cap-drop`（SEC-1・CLI-1）: `--cap-drop NET_RAW` でプローブが `OPT_CAP <キー> <16 桁 16 進>` を出し、親は `logs` と
    /// ホスト側の `/proc/<pid>/status` で `CapPrm`・`CapEff`・`CapBnd` が OCI 既定から NET_RAW（bit 13）だけ落ちた
    /// `00000000a80405fb`、`CapInh`・`CapAmb` が 0、`inspect` の `capabilities.bounding` が 13 個であることを照合する。
    /// `--cap-drop ALL` は 5 集合すべて 0・`bounding` が `[]`。`--cap-drop ALL --cap-add NET_BIND_SERVICE` は 3 集合が
    /// NET_BIND_SERVICE（bit 10）だけ・`bounding` が `["CAP_NET_BIND_SERVICE"]` だけ。
    /// config の `process.capabilities` を直接書く `production_launcher` のシナリオ T とは別に、CLI の
    /// `create --cap-drop` → `start` 経路を担当する。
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

    /// stopped の `inspect` の末尾が `"exitedAtNanos":<1 以上の i64 の 10 進>}` であることを照合する。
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

    /// `state` が出すべき 1 行（末尾 LF 込み）を固定のキー順で組み立てる。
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

    /// `state <id>` を呼び、終了コード 0・stderr 空・stdout が `want` と完全一致することを照合する。
    ///
    /// `state` と `kill`（CLI-1・SUP-11・SUP-4）: create 後・start 後・stop 後の `state <id>` を
    /// 1 行 JSON の完全一致（キー順込み）で照合する。
    /// status は created / running / stopped で、`pid` は running の間だけ `list` の pid と一致して出る。
    /// 起動オプションを持つコンテナは CLI の create が annotations に作成世代（`io.fandhe.container.options-generation`。`bind_generation`。
    /// 32 桁の小文字 16 進で 3 時点で変わらない）を足し、Linux の create は既定の `network none` を文書に書くため、
    /// オプション無しでも作成世代の 1 件を持つ。
    ///
    /// 実行中に `kill <id> TERM` を送ると終了コード 43（寿命切れの 8 と区別できる）で `state` が stopped になり、
    /// 記録の `explicit_stop` は `NotRecorded` のまま（stop との区別）、停止済みへの 2 回目の kill は
    /// `FAILED_PRECONDITION`（終了コード 5）で拒否される。`--restart` は渡さず方針は既定の `no`。
    /// 意図を立てない kill の現状（#3087 の対象外の残余）に結果が左右されない。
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

    /// 記録の annotations がちょうど作成世代の 1 件で、値が 32 桁の小文字 16 進であることを確かめて値を返す。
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

    /// `--init` の PID 1 がシグナルをブロック済みになるまで待つ（ブロック前の TERM は namespace の init では捨てられる）。
    /// プローブの `PROBE_PID` を見た後に呼ぶ。`SigBlk` に SIGTERM が立つ（待ちの外）か、`State` が `S`（待ちの中。
    /// `rt_sigtimedwait` の間はカーネルが待つ集合を `SigBlk` から外して見せる）。fork の後の init がブロックより前に
    /// 眠る呼び出しは無いので、子の起動後の `S` は待ちの中に限る。
    fn wait_init_blocking(pid: u32) -> Result<(), String> {
        wait_until(STATE_TIMEOUT, "init to block signals", || {
            let Ok(t) = fs::read_to_string(format!("/proc/{pid}/status")) else {
                return false;
            };
            let field = |name: &str| t.lines().find_map(|l| l.strip_prefix(name)).map(str::trim);
            field("SigBlk:")
                .and_then(|v| u64::from_str_radix(v, 16).ok())
                .is_some_and(|m| m & SIGTERM_CAUGHT_BIT != 0)
                || field("State:").is_some_and(|st| st.starts_with('S'))
        })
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

    /// 失敗時の後始末。CLI の `stop`・`delete`・`volume rm` を期限つきで呼び、作業ディレクトリを消す。
    /// 1 つでも削除を確かめられないコンテナがあれば、作業ディレクトリを残す（回収に必要な記録を失わない）。
    /// `state.json` の pid へ生の kill は送らない（PID 再利用で無関係なプロセスを止めない。SEC-1）。
    /// プローブは寿命 60 秒で自ら終わり、supervisor も続いて終わる。
    struct Cleanup {
        cli: PathBuf,
        work: PathBuf,
        root: String,
        id: String,
        armed: bool,
        /// `up` が作ったコンテナのうち、消えたことを確かめていないもの。
        up_ids: Vec<&'static str>,
    }

    impl Cleanup {
        /// コンテナを止めて消す。戻り値は、削除を確かめられたか。
        fn stop_and_delete(&self, id: &str) -> bool {
            if let Err(e) = run_cli(&self.cli, &["--root", &self.root, "stop", id], CLI_TIMEOUT) {
                eprintln!("start_stop_delete_real: cleanup stop failed ({id}): {e}");
            }
            // stop が失敗していても回収を試みるため、delete は成功（終了コード 0）まで期限内で再試行する。
            let mut last = String::from("not attempted");
            let ok = wait_until(STATE_TIMEOUT, "cleanup delete to succeed", || {
                match run_cli(
                    &self.cli,
                    &["--root", &self.root, "delete", id],
                    CLI_TIMEOUT,
                ) {
                    Ok(o) if o.code == Some(0) => return true,
                    Ok(o) => last = format!("exit {:?} stderr={:?}", o.code, o.stderr),
                    Err(e) => last = e,
                }
                false
            });
            if let Err(e) = &ok {
                eprintln!(
                    "start_stop_delete_real: cleanup delete failed ({id}: {e}; last: {last}); leaving {} for diagnosis",
                    self.work.display()
                );
            }
            ok.is_ok()
        }
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            let id = self.armed.then_some(self.id.as_str());
            // 1 つが失敗しても残りの回収は試みる。
            let left = id
                .into_iter()
                .chain(self.up_ids.iter().copied())
                .filter(|id| !self.stop_and_delete(id))
                .count();
            if left > 0 {
                return;
            }
            if let Err(e) = remove_left_volumes(&self.cli, &self.root, &self.work, &self.id) {
                eprintln!("start_stop_delete_real: cleanup volume rm failed: {e}");
            }
            if let Err(e) = fs::remove_dir_all(&self.work) {
                eprintln!("start_stop_delete_real: cleanup remove work dir failed: {e}");
            }
            // 一時領域の親ディレクトリ（tmpfiles の掃除と flock 競合の回避）。診断用に work を残す分岐では消さない。
            super::scratch_root::remove_scratch_root();
        }
    }

    /// 前提の検査。欠けたら skip せず失敗にする。
    ///
    /// 委譲 cgroup と Landlock ABI の欠如だけを `PRECONDITION FAILED` にする。root・cgroup v2 の有無・
    /// 自 cgroup の不一致・user manager の socket は環境起因と断定できないため、`FAILED:` のまま回帰側に倒す。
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
    ///
    /// 起動オプションの観測（SUP-12・SEC-4・CLI-1）: create に `--ulimit nofile=256:512`・`--env FANDHE_OPT_PROBE=observed-2761`、
    /// start に `--audit-policy best-effort` を付ける。プローブが `Max open files` の soft / hard と `FANDHE_OPT_PROBE` を
    /// `OPT_NOFILE <soft> <hard>`・`OPT_ENV <値>` として出し、親が `logs` で完全一致を照合する。
    /// hard を継承値より上げると `prlimit` の EPERM で起動失敗になるため 512 を使う。`--audit-policy` は strict を使わない
    /// （CI の runner は監査が縮退していて拒否されうる）。best-effort で実際の supervisor が argv を受理して起動まで通る
    /// ことを確かめる（strict の argv の組み立ては supervisor の `start_client` の単体試験が照合する）。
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
            up_ids: Vec::new(),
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
        let id = ContainerId::new(id_s.clone()).map_err(|e| format!("id: {e:?}"))?;
        let data_home = work.join("data");
        let (volumes, volume_data) = make_volume(&data_home, &root, &id)?;
        make_bundle(&bundle, &volume_data)?;
        let bundle_s = bundle.to_str().ok_or("bundle path is not UTF-8")?;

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

        // 1b. state（created）。起動オプションを持つため annotations は作成世代の 1 件（CLI-1・SUP-11）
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
        // state（running）: pid は list の pid と一致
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
            "logs to contain the probe lines (READY_TERM, PROBE_PID, OPT_NOFILE, OPT_ENV, OPT_ROOT_RO, OPT_CAP)",
            || match run_cli(&cli, &["--root", &root_s, "logs", &id_s], CLI_TIMEOUT) {
                Ok(o) if o.code == Some(0) => {
                    let has = |want: &str| o.stdout.lines().any(|l| l == want);
                    let found = has("stdout READY_TERM")
                        && has(PROBE_PID_LINE)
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
        // create --cap-drop NET_RAW: ホスト側の /proc と inspect でも照合する（SEC-1・CLI-1）
        check_host_caps(pid, NET_RAW_DROPPED_MASK)?;
        check_inspect_caps(&cli, &root_s, &id_s, NET_RAW_DROPPED_INSPECT)?;
        // `--read-only` の実効値は分離の記録として `inspect` にも出る(CLI-1・SUP-12)。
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
        // 実行中は終了検知時刻が無い(SUP-11・CLI-1)。
        if !out.stdout.trim_end().ends_with("\"exitedAtNanos\":null}") {
            return Err(format!(
                "inspect did not report exitedAtNanos=null while running: {:?}",
                out.stdout
            ));
        }
        // 5b. exec の標準入出力・cwd・user（OCI-1・SUP-6・CLI-1・#2712）
        check_exec(&cli, &root_s, &id_s, pid, &bundle.join("rootfs/etc"))?;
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
        // stop 後の inspect は終了検知時刻を 1 以上の 10 進整数で出す(SUP-11・CLI-1・OCI-5)。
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
        // state（stopped）: pid キーは出ない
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

        // 13. create --cap-drop ALL の短い一連（SEC-1・CLI-1）と、`--cap-add NET_BIND_SERVICE` で 1 個だけ戻す
        // 一連（CLI-1・SEC-1）。guard は 1 つのまま id を差し替える。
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

        // 14. kill TERM の一連（CLI-1・SUP-11・SUP-4）。オプション無しでも Linux の create は既定の `network none` を書くため、annotations は作成世代の 1 件。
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

        // 15. config の ID 写像の拒否（SEC-5・CLI-1）。create は通り、start が supervisor 経由で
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
        // start は bundle の config を読み直すため、後の手順が写像つきの config で拒否されないよう戻す。
        fs::write(&config_path, &config).map_err(|e| format!("restore config: {e}"))?;

        // 16. `create --init` の一連（SUP-8・CLI-1・#512）。CLI の `--init` が supervisor 経由で launch に届けば、プローブは
        // 自前の init（PID 1）の子の PID 2 になる。init が SIGTERM をブロックした後の `stop` は、init からハンドラの無い
        // プローブへ転送されて `INIT_STOP_EXIT` で終わり、記録に残る。
        let init_id_s = format!("ssd{}init", std::process::id());
        cleanup.id = init_id_s.clone();
        let out = run_cli(
            &cli,
            &[
                "--root", &root_s, "create", "--init", "--bundle", bundle_s, &init_id_s,
            ],
            CLI_TIMEOUT,
        )?;
        expect_ok(&out, "create (init)")?;
        cleanup.armed = true;
        let out = run_cli(
            &cli,
            &["--root", &root_s, "start", &init_id_s],
            START_TIMEOUT,
        )?;
        expect_ok(&out, "start (init)")?;
        let out = run_cli(&cli, &["--root", &root_s, "list"], CLI_TIMEOUT)?;
        let init_pid = parse_running_list(&out, &init_id_s)?;
        let mut last_logs = String::new();
        wait_until(
            STATE_TIMEOUT,
            "logs to contain PROBE_PID 2 1 (init)",
            || match run_cli(&cli, &["--root", &root_s, "logs", &init_id_s], CLI_TIMEOUT) {
                Ok(o) if o.code == Some(0) => {
                    let found = o.stdout.lines().any(|l| l == INIT_PROBE_PID_LINE);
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
        wait_init_blocking(init_pid)?;
        let out = run_cli(&cli, &["--root", &root_s, "stop", &init_id_s], CLI_TIMEOUT)?;
        expect_ok(&out, "stop (init)")?;
        let want = format!("ID\tSTATUS\tPID\n{init_id_s}\tstopped\t-\n");
        wait_until(STATE_TIMEOUT, "list to report stopped (init)", || {
            run_cli(&cli, &["--root", &root_s, "list"], CLI_TIMEOUT)
                .is_ok_and(|o| o.code == Some(0) && o.stdout == want)
        })?;
        let init_cid =
            ContainerId::new(init_id_s.clone()).map_err(|e| format!("id (init): {e:?}"))?;
        let rec = get_record(&open_store(&root)?, &init_cid)?;
        if rec.status().exit_code() != Some(INIT_STOP_EXIT) {
            return Err(format!(
                "exit code after stop under --init: want {INIT_STOP_EXIT}, got {:?}",
                rec.status().exit_code()
            ));
        }
        wait_supervisor_exit(&sup_needle, &root_needle, "the init supervisor to exit")?;
        let out = run_cli(
            &cli,
            &["--root", &root_s, "delete", &init_id_s],
            CLI_TIMEOUT,
        )?;
        expect_ok(&out, "delete (init)")?;
        expect(
            !root.join(&init_id_s).exists(),
            "state dir remains after delete (init)",
        )?;
        // 17. named volume の中身（CRI-7・STACK-8・SEC-5・#4950）
        check_volume(&cli, &root_s, &data_home, &volumes, &volume_data, &id)?;
        cleanup.armed = false;
        // 18. `up` → `down --volumes`（STACK-8・CRI-7・SEC-5・#5938）
        check_down_volumes(&mut cleanup, &data_home, &volume_data)?;
        wait_supervisor_exit(&sup_needle, &root_needle, "the up supervisor to exit")?;
        // 19. rootfs を共有・複製するコンテナの作り直し（OCI-7・SEC-5・#5999・#6005）
        for (id, flag, written) in [
            (
                OVERLAY_CONTAINER,
                "--rootfs-overlay",
                ".fandhe-overlay/upper/vol",
            ),
            (UNPACK_CONTAINER, "--unpack", "rootfs/vol"),
        ] {
            check_rootfs_recreate(&mut cleanup, &sup_needle, id, flag, written)?;
        }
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
    /// 待つ（REPAIR-5・REPAIR-12）。NotFound 以外の読み取りの失敗と期限切れは `Err`。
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

    /// cgroup とその子孫の `cgroup.procs` に載る pid を集める（REPAIR-12）。cgroup（または走査中の子孫）が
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
        run_cli_with(cli, args, b"", limit)
    }

    /// [`run_cli`] で、標準入力に `input`（pipe に収まる量）を書いて閉じる。
    fn run_cli_with(
        cli: &Path,
        args: &[&str],
        input: &[u8],
        limit: Duration,
    ) -> Result<RunOut, String> {
        run_cli_env(cli, args, &[], input, limit)
    }

    /// [`run_cli_with`] に環境変数 `envs` を足して起動する。
    fn run_cli_env(
        cli: &Path,
        args: &[&str],
        envs: &[(&str, &Path)],
        input: &[u8],
        limit: Duration,
    ) -> Result<RunOut, String> {
        let stdin = if input.is_empty() {
            Stdio::null()
        } else {
            Stdio::piped()
        };
        run_cli_stdin(cli, args, envs, stdin, input, limit)
    }

    /// [`run_cli_env`] で、標準入力を呼び出し側が選ぶ。`input` は `stdin` が pipe のときだけ書く。
    fn run_cli_stdin(
        cli: &Path,
        args: &[&str],
        envs: &[(&str, &Path)],
        stdin: Stdio,
        input: &[u8],
        limit: Duration,
    ) -> Result<RunOut, String> {
        let mut child = Command::new(cli)
            .args(args)
            .envs(envs.iter().copied())
            .env_remove("FANDHE_CONTAINER_PLUGIN_PATH_SEARCH")
            .env_remove("FANDHE_CONTAINER_OP_LOG")
            .env_remove("FANDHE_CONTAINER_TEST_SYSTEMD_RUN")
            .env_remove("FANDHE_CONTAINER_TEST_LOGS_FOLLOW_DEADLINE_MS")
            .stdin(stdin)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn cli: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            // 読まずに終わる CLI では EPIPE になりうる。届いたかは出力で照合する。
            let _ = stdin.write_all(input);
        }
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

    // ---- bundle の用意（rootfs の部品は core の tests/support/minimal_rootfs.rs と共有。REPAIR-1） ----

    /// `<data_home>/fandhe-container/volumes` を置き場にしてボリュームのストアを開く。
    fn open_volumes(data_home: &Path, state_root: &Path) -> Result<FileVolumeStore, String> {
        VolumeRoot::from_path(&data_home.join("fandhe-container/volumes"))
            .and_then(|r| {
                let state = FileStateStore::open(StateRoot::from_override(state_root.into())?)?;
                FileVolumeStore::open(&r, &state, std::sync::Arc::default())
            })
            .map_err(|e| format!("open the volume store: {e:?}"))
    }

    /// 失敗時の後始末。残った named volume を、attach の記録を外してから実バイナリの `volume rm` に消させる。
    /// subuid の所有の木は実行ユーザーの `remove_dir_all` では消せないため（#5921）。
    ///
    /// - 前提: `id` と `up` のコンテナは、どれも削除済みか未作成
    fn remove_left_volumes(cli: &Path, root_s: &str, work: &Path, id: &str) -> Result<(), String> {
        let data_home = work.join("data");
        let place = data_home.join("fandhe-container/volumes");
        for name in [VOLUME_NAME, UP_SECOND_VOLUME] {
            if !place.join(name).exists() {
                continue;
            }
            let volumes = open_volumes(&data_home, Path::new(root_s))?;
            for id in [id, UP_CONTAINER, UP_SECOND_CONTAINER] {
                let id = ContainerId::new(id).map_err(|e| format!("id: {e:?}"))?;
                volumes
                    .detach_container(&id)
                    .map_err(|e| format!("detach the volume: {e:?}"))?;
            }
            let out = run_cli_env(
                cli,
                &["--root", root_s, "volume", "rm", name],
                &[("XDG_DATA_HOME", &data_home)],
                b"",
                CLI_TIMEOUT,
            )?;
            expect_ok(&out, "volume rm")?;
        }
        Ok(())
    }

    /// `up` と同じ形（置き場は `<data_home>/fandhe-container/volumes`）で named volume を作り、`id` へ attach する。
    /// 戻り値はストアと実体のパス。
    fn make_volume(
        data_home: &Path,
        state_root: &Path,
        id: &ContainerId,
    ) -> Result<(FileVolumeStore, PathBuf), String> {
        let volume = VolumeName::new(VOLUME_NAME).map_err(|e| format!("volume name: {e:?}"))?;
        let volumes = open_volumes(data_home, state_root)?;
        volumes
            .create(&VolumeCreateRequest::new(volume.clone()))
            .map_err(|e| format!("create the volume: {e:?}"))?;
        let destination =
            GuestPath::new(VOLUME_DESTINATION).map_err(|e| format!("destination: {e:?}"))?;
        volumes
            .attach(&VolumeAttachRequest::new(
                id.clone(),
                VolumeSource::named(volume.clone()),
                destination,
                AccessMode::ReadWrite,
            ))
            .map_err(|e| format!("attach the volume: {e:?}"))?;
        let data = volumes
            .data_path(&volume)
            .map_err(|e| format!("volume path: {e:?}"))?;
        Ok((volumes, data))
    }

    /// CRI-7・STACK-8・SEC-5・#5921: コンテナが named volume に書いた行が `delete` の後も残り、次のコンテナが追記できていること。
    /// 実バイナリの `volume rm` は、attach の記録がある間は断り、外した後は subuid の所有の木ごと消す。
    /// 範囲の写像が無い環境ではその木を置けないので `not applicable` の行を出し、CI はそれを禁止行にする。
    fn check_volume(
        cli: &Path,
        root_s: &str,
        data_home: &Path,
        volumes: &FileVolumeStore,
        data: &Path,
        id: &ContainerId,
    ) -> Result<(), String> {
        let written = data.join("written");
        let lines = fs::read_to_string(&written).map_err(|e| format!("read the volume: {e}"))?;
        // 起動した 5 つ（手順 1・13 の 2 つ・14・16）が 1 行ずつ。
        if lines != "container uid 0\n".repeat(5) {
            return Err(format!("unexpected lines in the volume: {lines:?}"));
        }
        let uid = effective_uid()?;
        let owner = fs::metadata(&written)
            .map_err(|e| format!("stat the volume file: {e}"))?
            .uid();
        if owner != uid {
            return Err(format!("volume file is owned by uid {owner}"));
        }
        let ranged = check_subordinate_tree(data)?;
        if !ranged {
            println!(
                "start_stop_delete_real: volume rm of a tree owned by a subordinate id not applicable (single id mapping)"
            );
        }

        let rm = || {
            run_cli_env(
                cli,
                &["--root", root_s, "volume", "rm", VOLUME_NAME],
                &[("XDG_DATA_HOME", data_home)],
                b"",
                CLI_TIMEOUT,
            )
        };
        let refused = |out: &RunOut, code: i32, name: &str, message: &str| {
            let line = format!(
                "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{name}\",\"message\":\"{message}\"}}\n"
            );
            expect(
                out.code == Some(code) && out.stdout.is_empty() && out.stderr == line,
                &format!(
                    "volume rm: want {code} {name}, got {:?} stdout={:?} stderr={:?}",
                    out.code, out.stdout, out.stderr
                ),
            )
        };
        refused(&rm()?, 5, "FAILED_PRECONDITION", "volume is still attached")?;
        expect(written.exists(), "an attached volume lost its data")?;
        volumes
            .detach_container(id)
            .map_err(|e| format!("detach the volume: {e:?}"))?;
        expect_ok(&rm()?, "volume rm")?;
        expect_empty_volume_root(data_home, "volume rm")?;
        refused(&rm()?, 3, "NOT_FOUND", "volume not found")
    }

    /// 範囲の写像で起動する環境では、実行ユーザーが消せない木がボリュームに 1 つある（`start` と同じ解決で見分ける）。
    /// 戻り値は範囲の写像か。
    fn check_subordinate_tree(data: &Path) -> Result<bool, String> {
        let uid = effective_uid()?;
        let ranged = matches!(
            resolve_self_launch_privilege(),
            Ok((IsolationPrivilege::RootlessSubordinateIds, _))
        );
        let foreign = fs::metadata(data.join(SUBORDINATE_DIR))
            .is_ok_and(|m| m.is_dir() && m.uid() != uid && m.mode() & 0o222 == 0);
        if foreign != ranged {
            return Err(format!(
                "subordinate tree: want {ranged} (ranged mapping), got {foreign}"
            ));
        }
        Ok(ranged)
    }

    /// ボリュームの置き場に `@lock` だけが残っていること（消し残しの `@trash-<番号>` も無い）。
    fn expect_empty_volume_root(data_home: &Path, what: &str) -> Result<(), String> {
        let left = list_prefixed(&data_home.join("fandhe-container/volumes"), "")?;
        if left != ["@lock"] {
            return Err(format!("volume root after {what}: {left:?}"));
        }
        Ok(())
    }

    /// STACK-8・CRI-7・SEC-5・#5938: `up` のコンテナが subuid の所有の木を置いた named volume を、実バイナリの
    /// `down --volumes` が、コンテナを止めて削除した後に消すこと。表に `removed` が並び、終了コードは 0。
    ///
    /// サービスは 2 つで、イメージの層にハードリンクが 1 組ある。先に起動した `web` の rootfs の中のリンクが、後の `zeb` の
    /// named volume の bind を拒否させないこと（STACK-8・CRI-7・SEC-1・#5946）も、`up` の成功で確かめる。`web` は同じ
    /// ボリュームを 2 か所へ載せ、プローブが両方に同じ中身を見る（1 件目の bind が 2 件目を拒否させないこと。#5947）。
    ///
    /// - 前提: 同じ名前のボリュームは無い（[`check_volume`] が消した後に呼ぶ）
    /// - stderr は照合しない。`down` は `stop` の直後に `delete` を呼ぶので、supervisor が終わる前ならログの削除の警告が
    ///   出うる（終了コードは 0 のまま）
    fn check_down_volumes(c: &mut Cleanup, data_home: &Path, data: &Path) -> Result<(), String> {
        let images = c.work.join("images");
        let (image, ld) = seed_probe_image(&images)?;
        let project = c.work.join("project");
        fs::create_dir(&project).map_err(|e| format!("mkdir project: {e}"))?;
        let file = project.join("stack.toml");
        let service = |name: &str, volume: &str, extra_volume: &str, extra_env: &str| {
            format!(
                "[services.{name}]\nimage = \"{image}\"\ncommand = [\"/probe\", \"--container-probe\"]\n\
                 volumes = [{extra_volume}\"{volume}:{VOLUME_DESTINATION}\"]\n\
                 [services.{name}.env]\nLD_LIBRARY_PATH = \"{ld}\"\n{extra_env}[volumes.{volume}]\n"
            )
        };
        let second_volume = format!("\"data:{SECOND_DESTINATION}\", ");
        let second_env = format!("{SECOND_DESTINATION_ENV} = \"{SECOND_DESTINATION}\"\n");
        let toml =
            service("web", "data", &second_volume, &second_env) + &service("zeb", "other", "", "");
        fs::write(&file, toml).map_err(|e| format!("write stack.toml: {e}"))?;
        let (cli, root) = (c.cli.clone(), c.root.clone());
        let file = file.to_str().ok_or("project path is not UTF-8")?;
        let images = images.to_str().ok_or("image root is not UTF-8")?;
        let run = |command: &str, extra: &[&str]| {
            let head = ["--root", &root, command, "--project-name", "ssd", "--file"];
            run_cli_env(
                &cli,
                &[&head, &[file][..], extra].concat(),
                &[("XDG_DATA_HOME", data_home)],
                b"",
                START_TIMEOUT,
            )
        };
        let expect_table = |out: &RunOut, what: &str, want: &str| {
            expect(
                out.code == Some(0) && out.stdout == want,
                &format!(
                    "{what}: want exit 0 with {want:?}, got {:?} stdout={:?} stderr={:?}",
                    out.code, out.stdout, out.stderr
                ),
            )
        };

        c.up_ids = vec![UP_CONTAINER, UP_SECOND_CONTAINER];
        let up = || {
            let want = format!(
                "SERVICE\tCONTAINER\tNETWORK\nweb\t{UP_CONTAINER}\t-\nzeb\t{UP_SECOND_CONTAINER}\t-\n"
            );
            expect_table(&run("up", &["--image-root", images])?, "up", &want)?;
            // `READY_TERM` は、ボリュームへの書き込みと SIGTERM のハンドラの登録を終えた印。
            for id in [UP_CONTAINER, UP_SECOND_CONTAINER] {
                let mut last = String::new();
                wait_until(STATE_TIMEOUT, "logs to contain READY_TERM (up)", || {
                    let out = run_cli(&cli, &["--root", &root, "logs", id], CLI_TIMEOUT);
                    last = out.map_or_else(|e| e, |o| format!("{}{}", o.stdout, o.stderr));
                    last.lines().any(|l| l == "stdout READY_TERM")
                })
                .map_err(|e| format!("{id}: {e}; last logs: {last:?}"))?;
                let same = format!("stdout {SECOND_VOLUME_SAME}");
                expect(
                    last.lines().any(|l| l == same) == (id == UP_CONTAINER),
                    &format!("{id}: want {same:?} only from {UP_CONTAINER}, got {last:?}"),
                )?;
            }
            check_subordinate_tree(data)
        };
        let started = up();
        // `down` は起動の成否によらず呼ぶ。記録が無いと言い切れないコンテナは、後始末が止めて消す。
        let out = run("down", &["--volumes"]);
        c.up_ids
            .retain(|id| !matches!(Path::new(&root).join(id).try_exists(), Ok(false)));
        started?;
        let want = format!(
            "SERVICE\tCONTAINER\tRESULT\nzeb\t{UP_SECOND_CONTAINER}\tremoved\n\
             web\t{UP_CONTAINER}\tremoved\n\n\
             VOLUME\tRESULT\n{VOLUME_NAME}\tremoved\n{UP_SECOND_VOLUME}\tremoved\n"
        );
        expect_table(&out?, "down --volumes", &want)?;
        expect(
            c.up_ids.is_empty(),
            &format!("state dirs remain after down --volumes: {:?}", c.up_ids),
        )?;
        expect_empty_volume_root(data_home, "down --volumes")?;

        // #5932: 定義から消したサービス（コンテナはもう無い）の記録は、次の `down` が外し、`volume rm` が通る。
        let gone = ContainerId::new(UP_CONTAINER).map_err(|e| format!("id: {e:?}"))?;
        make_volume(data_home, Path::new(&root), &gone)?;
        fs::write(file, "").map_err(|e| format!("write stack.toml: {e}"))?;
        expect_table(
            &run("down", &[])?,
            "down without services",
            "SERVICE\tCONTAINER\tRESULT\n",
        )?;
        expect_ok(
            &run_cli_env(
                &cli,
                &["--root", &root, "volume", "rm", VOLUME_NAME],
                &[("XDG_DATA_HOME", data_home)],
                b"",
                CLI_TIMEOUT,
            )?,
            "volume rm after down without services",
        )?;
        expect_empty_volume_root(data_home, "down without services")
    }

    /// OCI-7・SEC-5・#5999・#6005: コンテナが subuid の所有の木を rootfs に残しても、`delete` が全部消し、
    /// 同じ bundle で作り直せること（`down` → `up` と同じ形）。
    ///
    /// - `flag`: `create` の rootfs の用意のしかた。`written`: プローブの `/vol` への書き込みが残る、bundle からの経路
    /// - 共有（`--rootfs-overlay`）では upper・work の subuid の所有の物を user namespace の子 1 つで消し、共有の lower に
    ///   触れない（#6017・#6045）
    /// - 範囲の写像が無い環境では、実行ユーザーの所有の木で同じ手順を通す
    /// - 2 回とも同じコンテナ ID を使う。1 回目のログが残ると 2 回目の `READY_TERM` の待ちが早く通るため、supervisor
    ///   （`sup_needle`）の終わりを待ってから `delete` し、ログの削除の警告が無いことも照合する（REPAIR-12・#6003）
    fn check_rootfs_recreate(
        c: &mut Cleanup,
        sup_needle: &[u8],
        id: &'static str,
        flag: &str,
        written: &str,
    ) -> Result<(), String> {
        let images = c.work.join(format!("{id}-images"));
        let (image, ld) = seed_probe_image(&images)?;
        let bundle = c.work.join(format!("{id}-bundle"));
        fs::create_dir(&bundle).map_err(|e| format!("mkdir {id} bundle: {e}"))?;
        let config = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs"}},
"process":{{"user":{{"uid":0,"gid":0}},"args":["/probe","--container-probe"],"env":["LD_LIBRARY_PATH={ld}"],"cwd":"/"}},
"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"uts"}},{{"type":"ipc"}},{{"type":"user"}}]}}}}"#
        );
        fs::write(bundle.join("config.json"), config).map_err(|e| format!("write config: {e}"))?;
        let (cli, root) = (c.cli.clone(), c.root.clone());
        let images = images.to_str().ok_or("image root is not UTF-8")?;
        let bundle_s = bundle.to_str().ok_or("bundle path is not UTF-8")?;
        let run =
            |args: &[&str]| run_cli(&cli, &[&["--root", &root], args].concat(), START_TIMEOUT);
        for round in ["first", "second"] {
            #[rustfmt::skip]
            let create = ["create", "--image-root", images, "--image", &image, flag,
                "--bundle", bundle_s, id];
            expect_ok(&run(&create)?, &format!("{round} create {flag}"))?;
            c.up_ids = vec![id];
            let cid = ContainerId::new(id).map_err(|e| format!("id: {e:?}"))?;
            let record = get_record(&open_store(Path::new(&root))?, &cid)?;
            let lower = record.rootfs_overlay().map(|o| o.lower().to_path_buf());
            expect(
                lower.is_some() == (flag == "--rootfs-overlay"),
                "only --rootfs-overlay records a shared lower",
            )?;
            expect_ok(&run(&["start", id])?, &format!("start ({id})"))?;
            wait_until(
                STATE_TIMEOUT,
                &format!("logs to contain READY_TERM ({id})"),
                || {
                    run(&["logs", id])
                        .is_ok_and(|o| o.stdout.lines().any(|l| l == "stdout READY_TERM"))
                },
            )?;
            check_subordinate_tree(&bundle.join(written))?;
            expect_ok(&run(&["stop", id])?, &format!("stop ({id})"))?;
            wait_supervisor_exit(
                sup_needle,
                root.as_bytes(),
                &format!("the {round} {id} supervisor to exit"),
            )?;
            let out = run(&["delete", id])?;
            expect_ok(&out, &format!("delete ({id})"))?;
            c.up_ids.clear();
            let left = list_prefixed(&bundle, "")?;
            if left != ["config.json"] {
                return Err(format!(
                    "bundle after {round} delete ({flag}): {left:?}; stderr={:?}",
                    out.stderr
                ));
            }
            if let Some(lower) = lower {
                expect(
                    lower.join("probe").is_file()
                        && list_prefixed(&lower.join("vol"), "")?.is_empty(),
                    "delete must keep the shared lower as it was",
                )?;
            }
        }
        Ok(())
    }

    /// `/probe`（本試験の実行ファイル。ハードリンク 1 つつき）とローダ・共有ライブラリだけの 1 層のイメージを `images` へ公開する。
    /// 戻り値は digest と `LD_LIBRARY_PATH` の値。
    fn seed_probe_image(images: &Path) -> Result<(String, String), String> {
        use super::minimal_rootfs::loader_deps;
        fs::create_dir(images).map_err(|e| format!("mkdir images: {e}"))?;
        set_mode(images, 0o700)?;
        let read = |path: &Path| fs::read(path).map_err(|e| format!("read {path:?}: {e}"));
        let exe = std::env::current_exe()
            .and_then(fs::canonicalize)
            .map_err(|e| format!("current_exe: {e}"))?;
        let probe = read(&exe)?;
        let libs = loader_deps::loaded_libraries(&exe).map_err(|e| format!("read maps: {e}"))?;
        let mut paths = libs.clone();
        paths.extend(loader_deps::elf_interp(&probe).map(PathBuf::from));
        paths.sort();
        paths.dedup();
        let mut files = vec![("probe".to_string(), probe)];
        for path in &paths {
            let name = path.to_str().ok_or("library path is not UTF-8")?;
            files.push((name.trim_start_matches('/').to_string(), read(path)?));
        }
        let dirs = ["proc", "dev", "tmp", "etc", "vol"].map(Entry::Dir);
        let files = files.iter().map(|(name, data)| Entry::Exec(name, data));
        // 層の中で閉じたハードリンク（busybox などのイメージと同じ形。#5946）。
        let link = [Entry::HardLink("probe-alias", "probe")];
        let layer = tar_of(
            &dirs
                .into_iter()
                .chain(files)
                .chain(link)
                .collect::<Vec<_>>(),
        );
        let store = ImageStore::open(images).map_err(|e| format!("open image store: {e:?}"))?;
        let seeded = seed_image(&store, "ssd-probe", &[layer], None, true);
        let ld = loader_deps::ld_library_path(&libs);
        Ok((seeded.manifest.as_str().to_string(), ld))
    }

    /// bundle（`config.json` と最小 rootfs）を作る。`/probe` は本試験の実行ファイルのコピー。
    fn make_bundle(bundle: &Path, volume: &Path) -> Result<(), String> {
        super::minimal_rootfs::mkdir(bundle)?;
        let ld = super::minimal_rootfs::install_binary_at(
            &bundle.join("rootfs"),
            "probe",
            &["proc", "dev", "tmp", "etc", "vol"],
        )?;
        let link = bundle.join("rootfs").join(CWD_LINK.trim_start_matches('/'));
        std::os::unix::fs::symlink("/tmp", link).map_err(|e| format!("symlink: {e}"))?;
        let volume = volume.to_str().ok_or("volume path is not UTF-8")?;
        check_json_plain(volume, "volume path")?;
        // uidMappings / gidMappings は書かない（非空は start が INVALID_ARGUMENT で拒否する。手順 15 が照合）。
        // `TERM` も書かない（`exec -t` の既定を `check_exec` が照合する）。
        // cgroupsPath も書かない（空文字列を含め、指定があれば `check_cgroups_path` が UNIMPLEMENTED で拒否する）。
        let config = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs","readonly":false}},"hostname":"fandhe-ssd",
"process":{{"user":{{"uid":0,"gid":0}},"args":["/probe","--container-probe"],
"env":["PATH=/","LD_LIBRARY_PATH={ld}"],"cwd":"/tmp"}},
"mounts":[{{"destination":"{VOLUME_DESTINATION}","type":"bind","source":"{volume}","options":["bind","rw"]}}],
"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"uts"}},{{"type":"ipc"}},{{"type":"user"}}]}}}}"#
        );
        fs::write(bundle.join("config.json"), config).map_err(|e| format!("write config: {e}"))
    }
}

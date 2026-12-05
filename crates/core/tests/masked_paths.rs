//! 覆うパスの固定集合（`/proc` 配下の 10 件）の結合試験
//! （SEC-2・CORE-1・CORE-5・SEC-5・TASK-29・REPAIR-3・REPAIR-5・REPAIR-12）。
//!
//! - 前提: Linux 5.12 以降（`open_tree`・`move_mount`・`mount_setattr`）で、root もしくは非特権 user namespace を
//!   許可するホスト。GitHub ホステッド runner で保証できないため `-- --ignored` 指定時の
//!   み実行する（ci.md「実機前提テスト」）。rootful 経路（root）の実行は root 権限コマンドの
//!   ため明示指示のもとで行い、結果を #1621 へ記録する。`harness = false` の理由は `default_devices.rs` と
//!   同じ（`Cargo.toml` の `[[test]]`）。非 Linux では `exec` モジュール自体がビルド対象外
//! - 流れ: 親が `proc/` にフィクスチャを置いた rootfs を作り、分離（root は rootful、非 root は rootless）
//!   の後 `spawn_container_probe_with_devices` で子を起こす（`create_default_devices` → `readonly_paths` → `masked_paths` を本番と
//!   同じ順序で適用）。子から見える対象は `prepare_rootfs` がマウントする実 `/proc` で、
//!   フィクスチャはホスト側の不変確認にだけ使う。子はタイムアウト付きで待つ（REPAIR-5）
//! - 子（pivot 後の PID 1）: 読んだ長さ・`readdir` の件数・作成 `open` の errno・対象の有無を pipe へ `key=value` で書き、
//!   `ready` の後は親が許すまで待つ。子の `/proc` は覆いの後の状態で、子は mountinfo を読まない。
//!   親は `/proc/<子の PID>/mountinfo` で種別・per-mount options を照合する
//! - 期待値: 対象の有無はカーネル依存。存在する対象にだけ要求し、不在はマウントポイントが無いことだけ
//!   確かめる（最低 1 件は覆われていること）。rootless も rootful と同じ期待で、弱めない
//!   - ファイル: 読むと 0 バイト。mountinfo にマウントポイントが現れ、`nodev` は付かない
//!   - ディレクトリ: `readdir` が 0 件。`tmpfs` と `ro`・`nosuid`・`nodev`・`noexec`。`open(O_CREAT|O_WRONLY)` は `EROFS`（30）
//!   - `proc/sys`: 引き続き `ro` のマウントポイント（順序の回帰検査）
//!   - 覆いは見えている `/proc`（fstype `proc`）の上に載る（SEC-2）。保護の後に新しい procfs が載ると覆いが隠れるため
//! - 積み方の判定 `stacking_violations` は特権なしの純関数で、合成 fixture の自己照合を毎回実行する（REPAIR-12）
//! - fork 子で観測する理由（CORE-5・REPAIR-3）: 観測はマウント状態で決まり execve をまたいで変わらない。
//!   exec 経路は Landlock が必須で `EACCES` の発生源が増えるため、載せない fork 子のほうが拒否の理由を
//!   識別しやすい。exec 経路の試験用入口（`spawn_container_with_stages_and_devices`）は `config_paths` / `sysfs` を渡せず、
//!   本試験は `platform-ci` の `--ignored` 対象でもなく、移行後の観測を CI で確かめる手段が無い。移す条件は、
//!   それらを受け取る入口と `platform-ci` への登録を同じ変更で入れること

#[cfg(target_os = "linux")]
#[path = "support/temp_rootfs.rs"]
mod temp_rootfs;

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("masked_paths: Linux only, not applicable on this OS");
}

#[cfg(target_os = "linux")]
fn main() {
    linux::self_check();
    if std::env::args().any(|a| a == "--ignored") {
        linux::run();
    } else {
        println!(
            "masked_paths: ignored (real-machine test; run with `-- --ignored`, see AGENTS.md)"
        );
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use crate::temp_rootfs;
    use std::io::{Read as _, Write as _};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use fandhe_container_core::exec::{
        ChildExit, DevptsGidSource, IsolationConfig, Namespace, NamespaceSet, StagePipeline,
        isolate, isolate_rootful_host_root, plan, plan_rootful_host_root,
        spawn_container_probe_with_devices,
    };
    use fandhe_container_core::path_masks::{
        MASKED_PROC_PATHS, MaskMethod, TargetKind, mask_method,
    };
    use fandhe_container_core::rootless::single_id_mapping;

    /// `EROFS`（x86_64・aarch64 とも同値）。
    const EROFS: i32 = 30;
    /// フィクスチャの中身（覆われれば読めない）。
    const SECRET: &[u8] = b"fandhe-masked-secret";

    /// ディレクトリとして用意する対象（それ以外はファイル）。実 `/proc` の種別と同じ。
    const DIR_TARGETS: [&str; 3] = ["/proc/acpi", "/proc/asound", "/proc/scsi"];

    fn is_dir_target(p: &str) -> bool {
        DIR_TARGETS.contains(&p)
    }

    fn timeout() -> Duration {
        let secs = std::env::var("FANDHE_CONTAINER_TEST_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|s| (1..=600).contains(s))
            .unwrap_or(10);
        Duration::from_secs(secs)
    }

    fn status_field(name: &str) -> String {
        std::fs::read_to_string("/proc/self/status")
            .expect("read status")
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(2).map(str::to_string))
            .unwrap_or_else(|| panic!("no {name} in status"))
    }

    fn is_root() -> bool {
        status_field("Uid:") == "0"
    }

    /// 一時 rootfs（drop で削除）。
    struct Rootfs(PathBuf);

    impl Drop for Rootfs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn make_rootfs() -> Rootfs {
        // 共有 /tmp 上の推測可能なパスを削除・再利用すると、競合で置かれた symlink を root が辿りうる。
        // 時刻由来の名前を付けて `create_dir` で排他的に作り、既存パスは採用しない（SEC-2）。
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let base = std::fs::canonicalize(std::env::temp_dir())
            .expect("canonicalize temp_dir")
            .join(format!(
                "fandhe-masked-paths-{}-{nanos}",
                std::process::id()
            ));
        std::fs::create_dir(&base).expect("exclusively create rootfs dir");
        let rootfs = Rootfs(base.clone());
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755))
                .expect("chmod rootfs dir");
        }
        temp_rootfs::create_dir_chain(&base, &["proc", "sys"]);
        for t in MASKED_PROC_PATHS {
            let host = base.join(t.trim_start_matches('/'));
            if is_dir_target(t) {
                let rel: Vec<&str> = t.trim_start_matches('/').split('/').collect();
                temp_rootfs::create_dir_chain(&base, &rel);
                std::fs::write(host.join("inner"), SECRET).expect("create inner file");
            } else {
                std::fs::write(&host, SECRET).expect("create file target");
            }
        }
        rootfs
    }

    /// mountinfo の 1 行（判定に使う欄のみ）。
    struct Mnt {
        id: u32,
        parent: u32,
        mountpoint: String,
        opts: Vec<String>,
        fstype: String,
    }

    /// mountinfo を解析する。カーネル応答（外部入力）として `get()` で扱い、壊れた行は `Err`（fail-closed）。
    fn parse_mountinfo(text: &str) -> Result<Vec<Mnt>, String> {
        text.lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let bad = || format!("malformed mountinfo line: {l}");
                let f: Vec<&str> = l.split(' ').collect();
                let dash = f.iter().position(|x| *x == "-").ok_or_else(bad)?;
                Ok(Mnt {
                    id: f.first().and_then(|x| x.parse().ok()).ok_or_else(bad)?,
                    parent: f.get(1).and_then(|x| x.parse().ok()).ok_or_else(bad)?,
                    mountpoint: f.get(4).ok_or_else(bad)?.to_string(),
                    opts: f
                        .get(5)
                        .ok_or_else(bad)?
                        .split(',')
                        .map(str::to_string)
                        .collect(),
                    fstype: f.get(dash + 1).ok_or_else(bad)?.to_string(),
                })
            })
            .collect()
    }

    /// `mountpoint` で見えている（最上位の）マウント。同じマウントポイントの他の行から親 ID として参照されて
    /// いない行で、行の順序には頼らない。
    fn top_mount<'a>(mnts: &'a [Mnt], mountpoint: &str) -> Option<&'a Mnt> {
        mnts.iter()
            .filter(|m| m.mountpoint == mountpoint)
            .find(|m| {
                !mnts
                    .iter()
                    .any(|o| o.mountpoint == mountpoint && o.parent == m.id)
            })
    }

    /// 覆い・読み取り専用化の最上位のマウントが、見えている procfs の上に載っているかの違反一覧（空なら合格）。
    /// `targets` のうちマウントを持つものだけを見る。`/proc/sys` は `ro` の `proc` も要求する。壊れた mountinfo は `Err`。
    fn stacking_violations(mountinfo: &str, targets: &[&str]) -> Result<Vec<String>, String> {
        let mnts = parse_mountinfo(mountinfo)?;
        let mut v = Vec::new();
        let proc_top = top_mount(&mnts, "/proc");
        if proc_top.is_none_or(|p| p.fstype != "proc") {
            v.push("the top mount of /proc is not procfs".to_string());
        }
        for t in targets.iter().chain(&["/proc/sys"]) {
            let Some(m) = top_mount(&mnts, t) else {
                continue;
            };
            if proc_top.map(|p| p.id) != Some(m.parent) {
                v.push(format!("{t} is hidden or not on the top procfs"));
            }
        }
        match top_mount(&mnts, "/proc/sys") {
            Some(m) if m.fstype == "proc" && m.opts.iter().any(|o| o == "ro") => {}
            _ => v.push("the top mount of /proc/sys is not a read-only procfs mount".to_string()),
        }
        Ok(v)
    }

    /// `stacking_violations` の合成 fixture による自己照合（特権不要。毎回実行する）。
    pub fn self_check() {
        let t = ["/proc/kcore", "/proc/acpi"];
        let good = "10 1 0:5 / /proc rw - proc proc rw\n\
                    11 10 0:5 /sys /proc/sys ro - proc proc rw\n\
                    12 10 0:6 /null /proc/kcore rw,nosuid - tmpfs tmpfs rw\n\
                    13 10 0:7 / /proc/acpi ro,nosuid,nodev,noexec - tmpfs tmpfs ro\n";
        assert_eq!(stacking_violations(good, &t), Ok(vec![]));
        // 保護の後に新しい procfs が `/proc` へ載り、古い覆いが隠れた。
        let hidden = format!("{good}14 10 0:8 / /proc rw - proc proc rw\n");
        let v = stacking_violations(&hidden, &t).expect("parse");
        assert_eq!(
            v,
            vec![
                "/proc/kcore is hidden or not on the top procfs",
                "/proc/acpi is hidden or not on the top procfs",
                "/proc/sys is hidden or not on the top procfs",
            ]
        );
        let rw = good.replace("11 10 0:5 /sys /proc/sys ro", "11 10 0:5 /sys /proc/sys rw");
        let v = stacking_violations(&rw, &t).expect("parse");
        assert_eq!(
            v,
            vec!["the top mount of /proc/sys is not a read-only procfs mount"]
        );
        assert!(stacking_violations("10 1 0:5 / /proc rw\n", &t).is_err());
        println!("masked_paths: mountinfo stacking self-check passed");
    }

    /// マウントポイント `target` の最上位のマウントの (per-mount options, fstype)。
    fn mount_entry(mountinfo: &str, target: &str) -> Option<(Vec<String>, String)> {
        let mnts = parse_mountinfo(mountinfo).ok()?;
        let m = top_mount(&mnts, target)?;
        Some((m.opts.clone(), m.fstype.clone()))
    }

    /// 子（コンテナ内）の観測。結果は `writer` へ 1 行ずつ書き、最後に `ready` を書いて `gate` が閉じられる（親が
    /// mountinfo を読み終えて解放バイトを送る）まで待つ。待ちは親の `wait_timeout` が上限になる（REPAIR-5）。
    fn observe(mut writer: std::io::PipeWriter, mut gate: std::io::PipeReader) {
        for t in MASKED_PROC_PATHS {
            // 実 procfs では対象の有無がカーネル依存。不在なら以降の観測を省く。
            let present = std::fs::symlink_metadata(t).is_ok();
            writeln!(writer, "present:{t}={present}").expect("write");
            if !present {
                continue;
            }
            if is_dir_target(t) {
                let count = std::fs::read_dir(t).map(|d| d.count().to_string());
                writeln!(writer, "dir_entries:{t}={count:?}").expect("write");
                // 作成の open（読み取り専用 tmpfs の上なのでホストへは作用しない）。
                let create = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(format!("{t}/probe"));
                let errno = create.err().and_then(|e| e.raw_os_error()).unwrap_or(0);
                writeln!(writer, "create_errno:{t}={errno}").expect("write");
            } else {
                let read = std::fs::read(t).map(|b| b.len().to_string());
                writeln!(writer, "file_len:{t}={read:?}").expect("write");
            }
        }
        writeln!(writer, "ready").expect("write");
        // 親が解放バイトを送るまで待つ。fork で子にも親の書き込み端が複製されるため、EOF は当てにしない。
        let mut release = [0u8; 1];
        let _ = gate.read_exact(&mut release);
    }

    pub fn run() {
        let rootfs = make_rootfs();
        let root = is_root();
        // 親（user namespace に入る前）の実効 gid。rootless の devpts の `gid=` 決定に使う。
        let egid: u32 = status_field("Gid:").parse().expect("parse egid");
        // euid 0 での自 ID 写像は SEC-5 で拒否されるため、root では User を除く rootful 構成にする。
        let mut namespaces = NamespaceSet::empty()
            .with(Namespace::Pid)
            .with(Namespace::Mount)
            .with(Namespace::Uts)
            .with(Namespace::Ipc);
        if !root {
            namespaces = namespaces.with(Namespace::User);
        }
        let config = IsolationConfig {
            namespaces,
            hostname: None,
        };
        let result = if root {
            plan_rootful_host_root(&config).and_then(|p| isolate_rootful_host_root(&p))
        } else {
            plan(&config).and_then(|p| isolate(&p))
        };
        result.unwrap_or_else(|err| panic!("isolate failed: {err}"));

        let gid_map;
        let devices = if root {
            DevptsGidSource::Rootful
        } else {
            gid_map = single_id_mapping(egid).expect("single id mapping");
            DevptsGidSource::Rootless(&gid_map)
        };
        let (reader, writer) = std::io::pipe().expect("create pipe");
        let (gate_reader, gate_writer) = std::io::pipe().expect("create gate pipe");
        let child = spawn_container_probe_with_devices(
            &rootfs.0,
            StagePipeline::new(),
            devices,
            move || observe(writer, gate_reader),
        )
        .unwrap_or_else(|e| panic!("spawn: {e}"));
        let kill = |why: &str| -> ! {
            let _ = child.kill_and_reap(Duration::from_secs(5));
            panic!("{why}")
        };
        // 子の `ready` までを別スレッドで読み、期限付きで待つ（子が前段で失敗すれば EOF で戻る）。
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut text = String::new();
            let mut limited = reader.take(64 * 1024);
            let mut buf = [0u8; 4096];
            loop {
                match limited.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        text.push_str(&String::from_utf8_lossy(&buf[..n]));
                        if text.lines().any(|l| l == "ready") {
                            break;
                        }
                    }
                }
            }
            let _ = tx.send(text);
        });
        let text = rx
            .recv_timeout(timeout())
            .unwrap_or_else(|_| kill("the child did not report within the timeout"));
        if !text.lines().any(|l| l == "ready") {
            let exit = child.wait_timeout(timeout());
            panic!("the child failed before ready: {exit:?}\n{text}");
        }
        let mountinfo = std::fs::read_to_string(format!("/proc/{}/mountinfo", child.pid()))
            .unwrap_or_else(|e| kill(&format!("read the child's mountinfo: {e}")));
        // 子を解放して終了を待つ。
        let mut gate_writer = gate_writer;
        gate_writer.write_all(&[1]).expect("release the child");
        drop(gate_writer);
        let exit = child.wait_timeout(timeout()).unwrap_or_else(|e| {
            let _ = child.kill_and_reap(Duration::from_secs(5));
            panic!("wait: {e}")
        });
        assert!(
            matches!(exit, ChildExit::Exited(0)),
            "child must exit with 0, got {exit:?}"
        );
        let targets: Vec<&str> = MASKED_PROC_PATHS.to_vec();
        let violations = stacking_violations(&mountinfo, &targets)
            .unwrap_or_else(|e| panic!("mountinfo must parse: {e}"));
        assert!(
            violations.is_empty(),
            "masks must sit on the visible procfs: {violations:?}\n{mountinfo}"
        );
        let (applied, absent) = verify(&text, &mountinfo);
        verify_host_untouched(&rootfs.0);
        println!(
            "masked_paths: {applied} /proc entries masked, {absent} absent on this kernel (files read as 0 bytes, dirs empty and EROFS on create) (root={root})"
        );
    }

    fn lookup<'a>(text: &'a str, key: &str) -> &'a str {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{key}=")))
            .unwrap_or_else(|| panic!("missing observation {key}:\n{text}"))
    }

    /// 検証した（存在して覆われていた）対象の件数と、不在で飛ばした件数。
    fn verify(text: &str, mountinfo: &str) -> (usize, usize) {
        let (mut applied, mut absent) = (0, 0);
        for t in MASKED_PROC_PATHS {
            if lookup(text, &format!("present:{t}")) != "true" {
                assert!(
                    mount_entry(mountinfo, t).is_none(),
                    "{t} is absent on this kernel and must not become a mount point:\n{mountinfo}"
                );
                absent += 1;
                continue;
            }
            applied += 1;
            let kind = if is_dir_target(t) {
                TargetKind::Dir
            } else {
                TargetKind::File
            };
            let method = mask_method(kind).expect("mask method");
            let (opts, fstype) = mount_entry(mountinfo, t)
                .unwrap_or_else(|| panic!("{t} must be a mount point:\n{mountinfo}"));
            let opts: Vec<&str> = opts.iter().map(String::as_str).collect();
            match method {
                MaskMethod::BindDevNull => {
                    assert_eq!(
                        lookup(text, &format!("file_len:{t}")),
                        "Ok(\"0\")",
                        "{t} must read as 0 bytes"
                    );
                    assert!(
                        !opts.contains(&"nodev"),
                        "{t} must not be nodev (the device node must stay openable): {opts:?}"
                    );
                }
                MaskMethod::EmptyTmpfs => {
                    assert_eq!(
                        lookup(text, &format!("dir_entries:{t}")),
                        "Ok(\"0\")",
                        "{t} must be empty"
                    );
                    assert_eq!(fstype, "tmpfs", "{t}");
                    for o in ["ro", "nosuid", "nodev", "noexec"] {
                        assert!(opts.contains(&o), "{t} must have {o}: {opts:?}");
                    }
                    assert_eq!(
                        lookup(text, &format!("create_errno:{t}")),
                        EROFS.to_string(),
                        "creating a file under {t} must be refused with EROFS"
                    );
                }
                other => panic!("unexpected mask method {other:?}"),
            }
        }
        // 読み取り専用化側が引き続き効いている（順序の回帰検査）。
        let sys =
            mount_entry(mountinfo, "/proc/sys").map(|(opts, _)| opts.iter().any(|o| o == "ro"));
        assert_eq!(
            sys,
            Some(true),
            "/proc/sys must stay a read-only mount point"
        );
        assert!(
            applied > 0,
            "at least one masked target must exist:\n{text}"
        );
        (applied, absent)
    }

    fn verify_host_untouched(rootfs: &Path) {
        for t in MASKED_PROC_PATHS {
            let host = rootfs.join(t.trim_start_matches('/'));
            if is_dir_target(t) {
                assert_eq!(
                    std::fs::read(host.join("inner")).expect("read inner"),
                    SECRET,
                    "{t}"
                );
                assert_eq!(
                    std::fs::read_dir(&host).expect("read dir").count(),
                    1,
                    "{t}"
                );
            } else {
                assert_eq!(std::fs::read(&host).expect("read file"), SECRET, "{t}");
            }
        }
    }
}

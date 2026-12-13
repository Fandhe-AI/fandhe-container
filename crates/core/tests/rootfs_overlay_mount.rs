//! 共有下位層の overlay を pivot の前段で実マウントする結合試験（OCI-2・SEC-1・#5395）。
//!
//! - 流れ: 親が lower（`proc/`・`dev/`・`marker`）・upper・work・空の rootfs を作って分離し、
//!   `spawn_container_probe_with_rootfs_overlay` で establish → overlay → `prepare_rootfs` → top との `verify_pinned` →
//!   pivot まで通す。子は pivot 後の `/` へ新規作成と既存ファイルの追記を行い、親が upper と lower を照合する
//! - `/` の識別子（#5467）: 子が状態 pipe で返した pivot 後の `/` を親が本番と同じ関数で受信・照合し、その値で
//!   exec の root 照合（`open_verified_root`）が通り、fork 前の宛先の値では `exec_root_not_container_rootfs` になる
//! - bind の併用（#5395）: 場面ごとに自分を `--bind-scenario <名前>` で起動し直し（分離した親は 1 回しか fork できない）、
//!   先が lower にも upper にも無い・lower だけにある場合に top の上へ載ること、lower の symlink 越しの先と覆われた
//!   rootfs を元にする bind が拒まれることを照合する
//! - 前提: 非特権 user namespace と `userxattr` の overlay と `mount_setattr(2)`（Linux 5.12 以降）、upper が overlayfs でないこと。
//!   GitHub ホステッド runner で保証できないため `-- --ignored` 指定時のみ実行する（ci.md「実機前提テスト」）

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("rootfs_overlay_mount: Linux only, not applicable on this OS");
}

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(name) = args
        .iter()
        .position(|a| a == "--bind-scenario")
        .and_then(|i| args.get(i + 1))
    {
        linux::bind_scenario(name);
    } else if args.iter().any(|a| a == "--ignored") {
        linux::run_bind_scenarios();
        linux::run();
    } else {
        println!(
            "rootfs_overlay_mount: ignored (real-machine test; run with `-- --ignored`, see AGENTS.md)"
        );
    }
}

#[cfg(target_os = "linux")]
#[path = "support/temp_rootfs.rs"]
mod temp_rootfs;

#[cfg(target_os = "linux")]
#[path = "support/reap.rs"]
mod reap;

#[cfg(target_os = "linux")]
mod linux {
    use crate::{reap, temp_rootfs};
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::sync::Mutex;
    use std::time::Duration;

    use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
    use fandhe_container_core::exec::{
        ChildExit, DevptsGidSource, IsolationConfig, IsolationStage, Namespace, NamespaceSet,
        StagePipeline, ViolationReason, isolate, plan, receive_overlay_root_for_test,
        spawn_container_probe_with_rootfs_overlay, verify_joined_root_for_test,
    };
    use fandhe_container_core::launch_isolation::RootIdentity;
    use fandhe_container_core::oci_runtime::{BindMountSet, parse_config_bytes};
    use fandhe_container_core::rootless::{IdMapSet, single_id_mapping};
    use fandhe_container_core::traits::TraitError;

    struct VecSink(Mutex<Vec<AuditRecord>>);

    impl AuditSink for VecSink {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            self.0.lock().expect("sink lock").push(record.clone());
            Ok(())
        }
    }

    const LOWER_MARKER: &str = "from lower\n";

    fn status_field(key: &str) -> u32 {
        std::fs::read_to_string("/proc/self/status")
            .expect("read status")
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(2).and_then(|v| v.parse().ok()))
            .expect("parse status")
    }

    /// pivot 後の子で書き込み、結果を 1 行で返す（`ok` 以外は失敗の理由）。
    fn write_in_container() -> String {
        let step = || -> std::io::Result<()> {
            std::fs::write("/new-file", "from container\n")?;
            std::fs::create_dir("/new-dir")?;
            let mut f = std::fs::OpenOptions::new().append(true).open("/marker")?;
            f.write_all(b"appended\n")
        };
        match step() {
            Ok(()) => "ok".to_string(),
            Err(e) => format!("write failed: {e}"),
        }
    }

    /// 親から受け取った識別子 `D I` で exec の root 照合を回し、pivot 後の `/` と 2 つの照合結果を 1 行で返す。
    /// fork で go の書き込み端も継ぐため EOF は来ない。改行までの 1 行を読む。
    fn check_root_in_container(go: std::io::PipeReader) -> String {
        let mut line = String::new();
        if std::io::BufReader::new(go.take(256))
            .read_line(&mut line)
            .is_err()
        {
            return "read identities failed".to_string();
        }
        let ids: Vec<u64> = line
            .split_whitespace()
            .filter_map(|v| v.parse().ok())
            .collect();
        let [dev, ino, host_dev, host_ino] = ids.as_slice() else {
            return format!("malformed identities: {line:?}");
        };
        let verdict = |id| match verify_joined_root_for_test(id) {
            Ok(()) => "ok".to_string(),
            Err(e) => e
                .violation
                .as_ref()
                .map_or_else(|| e.to_string(), |v| v.reason.as_str().to_string()),
        };
        let own = std::fs::metadata("/").map_or((0, 0), |m| (m.dev(), m.ino()));
        format!(
            "root={} {} recorded={} host={}",
            own.0,
            own.1,
            verdict(RootIdentity::new(*dev, *ino)),
            verdict(RootIdentity::new(*host_dev, *host_ino)),
        )
    }

    /// rootless で分離し、devpts の gid 写像を返す。rootful（root）は自 ID 写像が SEC-5 で拒まれる別経路のため扱わない。
    fn isolate_rootless() -> IdMapSet {
        assert_ne!(status_field("Uid:"), 0, "run as non-root (root=true)");
        let egid = status_field("Gid:");
        let config = IsolationConfig {
            namespaces: NamespaceSet::empty()
                .with(Namespace::Pid)
                .with(Namespace::Mount)
                .with(Namespace::Uts)
                .with(Namespace::Ipc)
                .with(Namespace::User),
            hostname: None,
        };
        plan(&config)
            .and_then(|p| isolate(&p))
            .unwrap_or_else(|e| panic!("isolate failed: {e}"));
        single_id_mapping(egid).expect("single id mapping")
    }

    /// lower（`proc/`・`dev/`）・upper・work・空の rootfs を作る。戻り値は `[base, lower, upper, work, rootfs]`。
    fn overlay_dirs(prefix: &str) -> [std::path::PathBuf; 5] {
        let base = temp_rootfs::exclusive_temp_dir(prefix, 0o755);
        let lower = temp_rootfs::create_dir_chain(&base, &["lower"]);
        temp_rootfs::create_dir_chain(&base, &["lower", "proc"]);
        temp_rootfs::create_dir_chain(&base, &["lower", "dev"]);
        let upper = temp_rootfs::create_dir_chain(&base, &["upper"]);
        let work = temp_rootfs::create_dir_chain(&base, &["work"]);
        let rootfs = temp_rootfs::create_dir_chain(&base, &["rootfs"]);
        [base, lower, upper, work, rootfs]
    }

    /// カーネルが作る work/work はモード 0 のため、開けてから消す。
    fn remove_overlay_dirs(base: &std::path::Path) {
        let _ = std::fs::set_permissions(
            base.join("work/work"),
            std::fs::Permissions::from_mode(0o700),
        );
        let _ = std::fs::remove_dir_all(base);
    }

    pub fn run() {
        let [base, lower, upper, work, rootfs] = overlay_dirs("fandhe-ovl");
        std::fs::write(lower.join("marker"), LOWER_MARKER).expect("write lower marker");
        let gid_map = isolate_rootless();
        // 修正前の記録の値（fork の前に空の宛先から取った識別子）。
        let host_rootfs = std::fs::File::open(&rootfs)
            .ok()
            .and_then(|f| RootIdentity::of_dir_fd(f.as_fd()))
            .expect("inspect host rootfs");
        let (mut reader, mut writer) = std::io::pipe().expect("create pipe");
        let (go_r, mut go_w) = std::io::pipe().expect("create go pipe");
        let (status_r, status_w) = std::io::pipe().expect("create status pipe");
        let (status_r, status_w) = (
            std::fs::File::from(std::os::fd::OwnedFd::from(status_r)),
            std::fs::File::from(std::os::fd::OwnedFd::from(status_w)),
        );
        let child = spawn_container_probe_with_rootfs_overlay(
            &rootfs,
            StagePipeline::new(),
            DevptsGidSource::Rootless(&gid_map),
            [&lower, &upper, &work],
            None,
            Some(&status_w),
            move || {
                let wrote = write_in_container();
                let root = check_root_in_container(go_r);
                let _ = writer.write_all(format!("{wrote} {root}").as_bytes());
            },
        )
        .unwrap_or_else(|e| panic!("spawn: {e}"));
        drop(status_w);
        // 子は go を待って生きているので、照合は mountinfo を読める区間で行われる（本番の ACK 待ちに相当）。
        let sink = VecSink(Mutex::new(Vec::new()));
        let root =
            receive_overlay_root_for_test(&status_r, child.pid(), &sink, Duration::from_secs(30))
                .unwrap_or_else(|r| {
                    let _ = child.kill_and_reap(Duration::from_secs(5));
                    panic!("receive root: {}", r.error)
                });
        assert!(
            sink.0.lock().expect("sink lock").is_empty(),
            "no audit record"
        );
        assert_ne!(
            root, host_rootfs,
            "recorded root must not be the host rootfs"
        );
        go_w.write_all(
            format!(
                "{} {} {} {}\n",
                root.dev(),
                root.ino(),
                host_rootfs.dev(),
                host_rootfs.ino()
            )
            .as_bytes(),
        )
        .expect("send identities");
        drop(go_w);
        let exit = child
            .wait_timeout(Duration::from_secs(30))
            .unwrap_or_else(|e| {
                let _ = child.kill_and_reap(Duration::from_secs(5));
                panic!("wait: {e}")
            });
        assert!(
            matches!(exit, ChildExit::Exited(0)),
            "child must exit with 0, got {exit:?}"
        );
        let mut probe = String::new();
        reader
            .by_ref()
            .take(4096)
            .read_to_string(&mut probe)
            .expect("read probe");
        assert_eq!(
            probe,
            format!(
                "ok root={} {} recorded=ok host=exec_root_not_container_rootfs",
                root.dev(),
                root.ino()
            )
        );

        let read = |p: std::path::PathBuf| {
            std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p:?}: {e}"))
        };
        assert_eq!(read(upper.join("new-file")), "from container\n");
        assert!(
            upper.join("new-dir").is_dir(),
            "new-dir must be created in upper"
        );
        assert_eq!(
            read(upper.join("marker")),
            format!("{LOWER_MARKER}appended\n")
        );
        assert_eq!(read(lower.join("marker")), LOWER_MARKER);
        let mut lower_names: Vec<_> = std::fs::read_dir(&lower)
            .expect("read lower")
            .map(|e| e.expect("entry").file_name())
            .collect();
        lower_names.sort();
        assert_eq!(lower_names, ["dev", "marker", "proc"]);
        assert_eq!(
            std::fs::read_dir(&rootfs).expect("read rootfs").count(),
            0,
            "host-side rootfs must stay empty"
        );

        remove_overlay_dirs(&base);
        println!(
            "rootfs_overlay_mount: writes land in upper, lower unchanged, top verified before pivot, pivoted root identity accepted by the exec root check (root=false)"
        );
    }

    /// overlay + bind の場面・拒否の場面で子の stderr に出る違反の理由（通る場面は `None`）・成功行。
    const BIND_SCENARIOS: [(&str, Option<ViolationReason>, &str); 3] = [
        (
            "resolved",
            None,
            "rootfs_overlay_mount: bind over overlay mounts destinations absent from both layers and present only in lower on the top (root=false)",
        ),
        (
            "symlink",
            Some(ViolationReason::PathSymlinkOrNotDirectory),
            "rootfs_overlay_mount: bind over overlay rejects a destination behind a lower symlink before pivot (root=false)",
        ),
        // rootfs のパスは overlay の上で解決される。別名から覆われた宛先へ届く場合は bind_mounts の単体試験が見る。
        (
            "rootfs-source",
            Some(ViolationReason::BindSourceContainsRootfs),
            "rootfs_overlay_mount: bind over overlay rejects the rootfs path as a source before pivot (root=false)",
        ),
    ];

    /// 各場面を別プロセスで回し、終了コード 0 と、拒否の場面では子の stderr の段と理由を照合する。
    /// 後の `run` が単一スレッドで分離するため、stderr はスレッドで読まずファイルへ受ける。
    pub fn run_bind_scenarios() {
        let exe = std::env::current_exe().expect("current exe");
        let logs = temp_rootfs::exclusive_temp_dir("fandhe-ovl-log", 0o700);
        for (name, reason, line) in BIND_SCENARIOS {
            let log = logs.join(name);
            let mut child = std::process::Command::new(&exe)
                .args(["--bind-scenario", name])
                .stdin(std::process::Stdio::null())
                .stderr(std::fs::File::create(&log).expect("create log"))
                .spawn()
                .expect("spawn bind scenario");
            let status =
                reap::wait_within(&mut child, Duration::from_secs(120)).unwrap_or_else(|e| {
                    reap::reap_or_report(&mut child, reap::reap_within());
                    panic!("bind scenario {name}: {e}")
                });
            let err = std::fs::read_to_string(&log).expect("read log");
            eprint!("{err}");
            assert!(status.success(), "bind scenario {name}: {status:?}");
            if let Some(reason) = reason {
                let stage = format!(" at {}: ", IsolationStage::MountBinds.as_str());
                let violation = format!("/{}, ", reason.as_str());
                assert!(
                    err.contains(&stage) && err.contains(&violation),
                    "bind scenario {name}: {err:?}"
                );
            }
            println!("{line}");
        }
        let _ = std::fs::remove_dir_all(&logs);
    }

    /// `(元, 宛先)` の bind（オプション `bind`）の検証済みの集合。
    fn bind_set(entries: &[(&std::path::Path, &str)]) -> BindMountSet {
        let mounts: Vec<String> = entries
            .iter()
            .map(|(src, dst)| {
                format!(
                    r#"{{"destination":"{dst}","type":"bind","source":"{}","options":["bind"]}}"#,
                    src.to_str().expect("utf8 path")
                )
            })
            .collect();
        let json = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs"}},"mounts":[{}],"linux":{{}}}}"#,
            mounts.join(",")
        );
        let config = parse_config_bytes(json.as_bytes()).expect("valid config");
        BindMountSet::from_mounts(config.mounts()).expect("accepted bind set")
    }

    fn names(dir: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("{dir:?}: {e}"))
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    /// pivot 後の子で bind と overlay の書き込みを確かめ、結果を 1 行で返す（`ok` 以外は失敗の理由）。
    fn use_binds_in_container() -> String {
        let step = || -> std::io::Result<String> {
            let fresh = std::fs::read_to_string("/fresh/a/src-file")?;
            let existing = std::fs::read_to_string("/existing/src-file")?;
            let hidden = !std::path::Path::new("/existing/lower-file").exists();
            std::fs::write("/fresh/a/written", "via bind\n")?;
            std::fs::write("/new-file", "from container\n")?;
            Ok(format!("{fresh}{existing}hidden={hidden}"))
        };
        match step() {
            Ok(v) if v == "src\nsrc\nhidden=true" => "ok".to_string(),
            Ok(v) => format!("unexpected: {v:?}"),
            Err(e) => format!("failed: {e}"),
        }
    }

    /// overlay + bind の 1 場面（`--bind-scenario`）。lower に `existing/lower-file` と外を指す `esc` を置く。
    /// 子の終了と出力、upper・lower・ホスト側の rootfs・外の先を照合する。拒否の理由と成功行は呼び出し元が持つ。
    pub fn bind_scenario(name: &str) {
        let [base, lower, upper, work, rootfs] = overlay_dirs("fandhe-ovlb");
        temp_rootfs::create_dir_chain(&base, &["lower", "existing"]);
        std::fs::write(lower.join("existing/lower-file"), "lower\n").expect("lower-file");
        let outside = temp_rootfs::create_dir_chain(&base, &["outside"]);
        std::os::unix::fs::symlink(&outside, lower.join("esc")).expect("lower/esc");
        let src = temp_rootfs::create_dir_chain(&base, &["src"]);
        std::fs::write(src.join("src-file"), "src\n").expect("src-file");
        let set = match name {
            "resolved" => bind_set(&[(&src, "/fresh/a"), (&src, "/existing")]),
            "symlink" => bind_set(&[(&src, "/esc/x")]),
            "rootfs-source" => bind_set(&[(&rootfs, "/mnt")]),
            other => panic!("unknown bind scenario {other}"),
        };
        let gid_map = isolate_rootless();
        let (mut reader, mut writer) = std::io::pipe().expect("create pipe");
        let child = spawn_container_probe_with_rootfs_overlay(
            &rootfs,
            StagePipeline::new(),
            DevptsGidSource::Rootless(&gid_map),
            [&lower, &upper, &work],
            Some(&set),
            None,
            move || {
                let _ = writer.write_all(use_binds_in_container().as_bytes());
            },
        )
        .unwrap_or_else(|e| panic!("spawn: {e}"));
        let exit = child
            .wait_timeout(Duration::from_secs(30))
            .unwrap_or_else(|e| {
                let _ = child.kill_and_reap(Duration::from_secs(5));
                panic!("wait: {e}")
            });
        let mut probe = String::new();
        reader
            .by_ref()
            .take(4096)
            .read_to_string(&mut probe)
            .expect("read probe");
        assert_eq!(names(&lower), ["dev", "esc", "existing", "proc"]);
        assert_eq!(names(&lower.join("existing")), ["lower-file"]);
        assert!(names(&outside).is_empty(), "nothing created outside");
        assert!(
            names(&rootfs).is_empty(),
            "host-side rootfs must stay empty"
        );
        if name == "resolved" {
            assert!(matches!(exit, ChildExit::Exited(0)), "{name}: {exit:?}");
            assert_eq!(probe, "ok");
            let read = |p: std::path::PathBuf| std::fs::read_to_string(&p).expect("read");
            assert_eq!(read(src.join("written")), "via bind\n");
            assert_eq!(read(upper.join("new-file")), "from container\n");
            assert!(
                upper.join("fresh/a").is_dir(),
                "fresh/a must be created in upper"
            );
        } else {
            assert!(
                matches!(exit, ChildExit::Exited(c) if c != 0),
                "{name}: {exit:?}"
            );
            assert_eq!(probe, "", "{name}: probe must not run");
            assert_eq!(names(&src), ["src-file"]);
            assert!(names(&upper).is_empty(), "{name}: nothing created in upper");
        }
        remove_overlay_dirs(&base);
    }
}

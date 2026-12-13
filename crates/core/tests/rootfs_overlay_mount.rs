//! 共有下位層の overlay を pivot の前段で実マウントする結合試験（OCI-2・SEC-1・#5395）。
//!
//! - 流れ: 親が lower（`proc/`・`dev/`・`marker`）・upper・work・空の rootfs を作って分離し、
//!   `spawn_container_probe_with_rootfs_overlay` で establish → overlay → `prepare_rootfs` → top との `verify_pinned` →
//!   pivot まで通す。子は pivot 後の `/` へ新規作成と既存ファイルの追記を行い、親が upper と lower を照合する
//! - `/` の識別子（#5467）: 子が状態 pipe で返した pivot 後の `/` を親が本番と同じ関数で受信・照合し、その値で
//!   exec の root 照合（`open_verified_root`）が通り、fork 前の宛先の値では `exec_root_not_container_rootfs` になる
//! - 前提: 非特権 user namespace と `userxattr` の overlay と `mount_setattr(2)`（Linux 5.12 以降）、upper が overlayfs でないこと。
//!   GitHub ホステッド runner で保証できないため `-- --ignored` 指定時のみ実行する（ci.md「実機前提テスト」）

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("rootfs_overlay_mount: Linux only, not applicable on this OS");
}

#[cfg(target_os = "linux")]
fn main() {
    if std::env::args().any(|a| a == "--ignored") {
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
mod linux {
    use crate::temp_rootfs;
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    use std::sync::Mutex;
    use std::time::Duration;

    use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
    use fandhe_container_core::exec::{
        ChildExit, DevptsGidSource, IsolationConfig, Namespace, NamespaceSet, StagePipeline,
        isolate, plan, receive_overlay_root_for_test, spawn_container_probe_with_rootfs_overlay,
        verify_joined_root_for_test,
    };
    use fandhe_container_core::launch_isolation::RootIdentity;
    use fandhe_container_core::rootless::single_id_mapping;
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

    pub fn run() {
        // rootful（root）は自 ID 写像が SEC-5 で拒まれる別経路のため、本試験は rootless だけを扱う。
        assert_ne!(status_field("Uid:"), 0, "run as non-root (root=true)");
        let egid = status_field("Gid:");
        let base = temp_rootfs::exclusive_temp_dir("fandhe-ovl", 0o755);
        let lower = temp_rootfs::create_dir_chain(&base, &["lower"]);
        temp_rootfs::create_dir_chain(&base, &["lower", "proc"]);
        temp_rootfs::create_dir_chain(&base, &["lower", "dev"]);
        std::fs::write(lower.join("marker"), LOWER_MARKER).expect("write lower marker");
        let upper = temp_rootfs::create_dir_chain(&base, &["upper"]);
        let work = temp_rootfs::create_dir_chain(&base, &["work"]);
        let rootfs = temp_rootfs::create_dir_chain(&base, &["rootfs"]);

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
        let gid_map = single_id_mapping(egid).expect("single id mapping");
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

        // カーネルが作る work/work はモード 0 のため、消す前に開ける。
        let _ = std::fs::set_permissions(work.join("work"), std::fs::Permissions::from_mode(0o700));
        let _ = std::fs::remove_dir_all(&base);
        println!(
            "rootfs_overlay_mount: writes land in upper, lower unchanged, top verified before pivot, pivoted root identity accepted by the exec root check (root=false)"
        );
    }
}

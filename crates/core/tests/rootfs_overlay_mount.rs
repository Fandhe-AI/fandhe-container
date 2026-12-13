//! 共有下位層の overlay を pivot の前段で実マウントする結合試験（OCI-2・SEC-1・#5395）。
//!
//! - 流れ: 親が lower（`proc/`・`dev/`・`marker`）・upper・work・空の rootfs を作って分離し、
//!   `spawn_container_probe_with_rootfs_overlay` で establish → overlay → `prepare_rootfs` → top との `verify_pinned` →
//!   pivot まで通す。子は pivot 後の `/` へ新規作成と既存ファイルの追記を行い、親が upper と lower を照合する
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
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::Duration;

    use fandhe_container_core::exec::{
        ChildExit, DevptsGidSource, IsolationConfig, Namespace, NamespaceSet, StagePipeline,
        isolate, plan, spawn_container_probe_with_rootfs_overlay,
    };
    use fandhe_container_core::rootless::single_id_mapping;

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
        let (mut reader, mut writer) = std::io::pipe().expect("create pipe");
        let child = spawn_container_probe_with_rootfs_overlay(
            &rootfs,
            StagePipeline::new(),
            DevptsGidSource::Rootless(&gid_map),
            [&lower, &upper, &work],
            move || {
                let _ = writer.write_all(write_in_container().as_bytes());
            },
        )
        .unwrap_or_else(|e| panic!("spawn: {e}"));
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
        assert_eq!(probe, "ok");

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
            "rootfs_overlay_mount: writes land in upper, lower unchanged, top verified before pivot (root=false)"
        );
    }
}

//! overlay の rootfs の 7 つの拒否が、状態 pipe の往復を経て本物の記録先 `<状態ルート>/@audit.log` に
//! 理由つきの層 `mount` で残ることの結合試験（SEC-4・OCI-2・REPAIR-12・#5395）。
//!
//! - 本番の launcher の経路: pre-pivot の拒否は `FileAuditSink` へ直接届き、段 `prepare_rootfs` つきで残る
//! - `ControlAuditRelay` の経路: 理由は閉じた表 `MOUNT_REASONS` の添字で運ばれる。枠は段を運ばない（REPAIR-3・#3209）
//!
//! 拒否は `exec-test-support` の入口が本番の検査関数で作る（すり替えは一時ディレクトリの実ディレクトリで再現）。
//! `FileAuditSink` の主経路と `ControlAuditRelay::spawn` は単一スレッドを要るため `harness = false`。root 不要。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("rootfs_overlay_audit: Linux only, not applicable on this OS");
}

#[cfg(target_os = "linux")]
fn main() {
    linux::run();
}

#[cfg(target_os = "linux")]
#[path = "support/scratch_root.rs"]
mod scratch_root;

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{
        AuditDelivery, AuditSink, ControlAuditRelay, FileAuditSink,
    };
    use fandhe_container_core::exec::relay_rootfs_overlay_rejections_for_test;
    use fandhe_container_core::traits::ContainerId;

    /// 期待する理由コード（`ROOTFS_OVERLAY_REASONS` の並び）。
    const REASONS: [&str; 9] = [
        "rootfs_overlay_layer_changed",
        "rootfs_overlay_upper_on_overlayfs",
        "rootfs_overlay_upper_no_user_xattr",
        "rootfs_overlay_work_not_empty",
        "rootfs_overlay_layer_flags_untrusted",
        "rootfs_overlay_read_only",
        "rootfs_overlay_top_mismatch",
        "rootfs_overlay_upper_in_use",
        "rootfs_overlay_upper_use_undetectable",
    ];

    /// 0700 のディレクトリを作る。状態ルートの祖先の検査は group / other の書き込みを拒否する。umask に依らせない。
    fn private_dir(path: &Path) {
        std::fs::create_dir_all(path).expect("create dir");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    }

    /// 9 つの拒否を `sink` へ通し、全件が記録済みとして返ることを確かめる。
    fn relay_all(base: &Path, sink: &dyn AuditSink, id: &ContainerId) {
        let layers = base.join("layers");
        private_dir(&layers);
        let out = relay_rootfs_overlay_rejections_for_test(&layers, sink, Some(id))
            .unwrap_or_else(|e| panic!("prepare the rejections: {e:?}"));
        let got: Vec<_> = out
            .iter()
            .map(|r| {
                assert_eq!(r.delivery, AuditDelivery::Recorded, "{:?}", r.error);
                r.error.violation.as_ref().map(|v| v.reason.as_str())
            })
            .collect();
        assert_eq!(got, REASONS.map(Some));
    }

    /// `@audit.log` の 9 行を期限つきで読む（relay は別プロセスで書くため。REPAIR-5）。
    fn read_lines(root: &Path) -> Vec<String> {
        let path = root.join("@audit.log");
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let log = std::fs::read_to_string(&path).unwrap_or_default();
            if log.lines().count() >= REASONS.len() || Instant::now() >= deadline {
                return log.lines().map(str::to_owned).collect();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn assert_lines(lines: &[String], id: &str, stage: Option<&str>) {
        assert_eq!(lines.len(), REASONS.len(), "{lines:#?}");
        for (line, reason) in lines.iter().zip(REASONS) {
            assert!(line.contains(r#""layer":"mount""#), "{line}");
            assert!(line.contains(r#""path":null"#), "{line}");
            assert!(line.contains(&format!(r#""reason":"{reason}""#)), "{line}");
            assert!(
                line.contains(&format!(r#""container_id":"{id}""#)),
                "{line}"
            );
            match stage {
                Some(s) => assert!(line.ends_with(&format!(r#""stage":"{s}"}}"#)), "{line}"),
                None => assert!(!line.contains(r#""stage""#), "{line}"),
            }
        }
    }

    pub fn run() {
        let scratch =
            super::scratch_root::ScratchDir::new("fandhe-5395-audit", Duration::from_secs(10));
        let id = ContainerId::new("c-5395").expect("container id");

        // 本番の launcher の経路（SEC-4・#5395）: FileAuditSink へ直接。段 prepare_rootfs つきで残る。
        let direct = scratch.path().join("direct");
        let root = direct.join("state");
        private_dir(&direct);
        private_dir(&root);
        let sink = FileAuditSink::open_in_state_root(Some(root.clone())).expect("open the sink");
        relay_all(&direct, &sink, &id);
        assert_lines(&read_lines(&root), "c-5395", Some("prepare_rootfs"));

        // relay の経路（SEC-4・#2623）: 理由と層は届き、段は枠に載らない。
        let relayed = scratch.path().join("relay");
        let root = relayed.join("state");
        private_dir(&relayed);
        private_dir(&root);
        let relay = FileAuditSink::open_in_state_root(Some(root.clone()))
            .and_then(ControlAuditRelay::spawn)
            .unwrap_or_else(|e| panic!("spawn the audit relay: {e}"));
        relay.probe().unwrap_or_else(|e| panic!("probe: {e}"));
        relay_all(&relayed, &relay, &id);
        assert_lines(&read_lines(&root), "c-5395", None);
        drop(relay);

        println!(
            "rootfs_overlay_audit: 7 rejections reached the audit log via file sink and relay"
        );
    }
}

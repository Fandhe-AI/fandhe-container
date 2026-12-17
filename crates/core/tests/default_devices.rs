//! 基本デバイスノード作成（`fandhe_container_core::exec::create_default_devices`）の結合試験（CORE-1・CORE-6・SEC-1・SEC-5・
//! TASK-27.6）。
//!
//! `harness = false` の単一スレッド `main` の理由・流れは `pivot_root_isolation.rs` と同じ。
//!
//! # 流れ
//! 親が rootfs を作り（root: `proc/` と偽ノードの通常ファイル `dev/null`、非 root: `proc/` のみ）、分離して自身を
//! `--child <rootfs>` で起動し（新しい PID namespace の PID 1）、タイムアウト付きで終了コード 0 を待つ（REPAIR-5）。子の
//! 終了後にホスト側を照合する（root: 偽ノードが内容ごと不変で `dev` に新エントリが無い。非 root: `dev` が
//! 空のまま）。子は `establish` → `prepare_rootfs` → `create_default_devices` → `pivot_root` の後に次を具体値で照合する。
//! - root: `dev` に専用の tmpfs を載せて 6 種と symlink 4 本を作る。`/dev` の mountinfo（tmpfs・`nosuid` あり・`nodev` なし）、
//!   6 種の種別・`rdev`・モード、symlink 4 本の参照先
//! - 非 root: 非特権 user namespace では `mknod(2)` が `EPERM` になるため、ホストの `/dev/<名前>` を `open_tree(2)` + `move_mount(2)` で
//!   `dev` の tmpfs 上の空ファイルへ bind する（#1660。6 種すべてが `BoundFromHost`）。6 種の種別・`rdev`、`/dev/null` と
//!   `/dev/zero` の読み書き、mountinfo のマウントポイント 6 件、devpts に `gid=` が無いこと
//! - CDI の `deviceNodes`（`create_default_devices_with_cdi`。GPU-2・CORE-6・SEC-5・SEC-4）: 非 root はホストの `/dev/null` を
//!   `/dev/cdi-null` と下位ディレクトリの `/dev/cdi-dir/sub/null` として bind して種別・`rdev`・書き込みを照合する。その前に、
//!   既定の名前との衝突（`/dev/pts/x` を含む）は `dev` を作らずに `InvalidArgument`、`rdev` の不一致（下位ディレクトリを含む）は
//!   `cdi_device_node_unexpected` の違反つきで拒否されて `dev` が片付くことを照合する。
//!   root は CDI の要求を `FailedPrecondition` で拒否する
//! - rootfs の自己 bind の `nodev`（SEC-1・CORE-1）: root は `dev` の外の偽ノード `opt/fake-null`（c 1:3）・`root/fake-zero`（c 1:5）が
//!   `EACCES`（13）で開けず（Landlock は適用しないので `nodev` 由来。ホスト側で開けることを自己検証し、一時領域が
//!   `nodev` だと空振りするため開けなければ panic）、mountinfo の `/` に `nodev` があり `/dev` に無い。親は子の終了後に
//!   ホスト側の 2 個が同じ `rdev` の文字デバイスのまま残ることを照合する。rootless でも常に付与され
//!   （オーナー判断 2026-10-10）、`PivotReport::rootfs_nodev` と mountinfo の `/` の `nodev` で照合する
//!
//! # 実機前提テストとしての分離
//! root もしくは非特権 user namespace を許可するホストが必要で、GitHub ホステッド runner では保証できないため
//! `-- --ignored` 指定時のみ実行する（ci.md「実機前提テスト」）。実行時は分離の拒否を含めあらゆる失敗を失敗として
//! 扱う。rootful 経路（root）の実行は root 権限コマンドのため明示指示のもとで行い、結果を PR に記録する。

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("default_devices: Linux only, not applicable on this OS");
}

#[cfg(target_os = "linux")]
fn main() {
    // `-- --ignored` を付けたときだけ実行する。子は `--child <rootfs>` で再入する。
    if std::env::args().any(|a| a == "--ignored" || a == "--child") {
        linux::run();
    } else {
        println!(
            "default_devices: ignored (real-machine test; run with `-- --ignored`, see AGENTS.md)"
        );
    }
}

#[cfg(target_os = "linux")]
#[path = "support/temp_rootfs.rs"]
mod temp_rootfs;

#[cfg(target_os = "linux")]
mod linux {
    use crate::temp_rootfs;
    use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use fandhe_container_core::exec::{
        CdiDeviceNodeSpec, CdiNodeKind, DeviceLinkStatus, DeviceNodeStatus, DevptsDirStatus,
        DevptsGidSource, IsolationConfig, MountIsolation, Namespace, NamespaceSet, ViolationReason,
        create_default_devices, create_default_devices_with_cdi, isolate,
        isolate_rootful_host_root, pivot_root, plan, plan_rootful_host_root, prepare_rootfs,
    };
    use fandhe_container_core::rootless::single_id_mapping;
    use fandhe_container_core::traits::ErrorCode;

    /// 期待する `(name, major, minor)`。OCI Runtime Spec の default devices（モードは全て 0666）。
    const EXPECTED: [(&str, u64, u64); 6] = [
        ("null", 1, 3),
        ("zero", 1, 5),
        ("full", 1, 7),
        ("random", 1, 8),
        ("urandom", 1, 9),
        ("tty", 5, 0),
    ];

    /// ホストの `/dev/null`（c 1:`minor`）を `path` として要求する CDI の `deviceNodes` の 1 件。
    fn cdi_null(path: &str, minor: u32) -> CdiDeviceNodeSpec<'_> {
        CdiDeviceNodeSpec {
            path,
            host_path: "/dev/null",
            kind: CdiNodeKind::Char,
            major: 1,
            minor,
            file_mode: None,
            uid: None,
            gid: None,
            permissions: Some("rwm"),
        }
    }

    /// ホスト側 rootfs の `dev/null` に置く偽ノード（通常ファイル）の内容。
    const FAKE_NULL: &[u8] = b"fake-null";

    /// `dev` の外に置く偽のデバイスノード `(rootfs からの相対パス, major, minor)`（#1676）。
    const FAKE_DEVICES: [(&str, u64, u64); 2] = [("opt/fake-null", 1, 3), ("root/fake-zero", 1, 5)];

    /// coreutils の `mknod` で文字デバイスを作る（core のテストに `unsafe` を書かないため）。
    /// 子の待ちには期限を付ける（REPAIR-5）。
    fn mknod_char(path: &Path, major: u64, minor: u64) {
        let mut child = Command::new("mknod")
            .arg("-m")
            .arg("0666")
            .arg(path)
            .arg("c")
            .arg(major.to_string())
            .arg(minor.to_string())
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn mknod");
        let deadline = Instant::now() + timeout();
        loop {
            match child.try_wait().expect("try_wait") {
                Some(status) => {
                    assert_eq!(status.code(), Some(0), "mknod must succeed");
                    return;
                }
                None if Instant::now() >= deadline => {
                    kill_and_reap_bounded(&mut child);
                    panic!("mknod did not exit within {:?}", timeout());
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    /// glibc の `gnu_dev_makedev` と同じ配置（下位 8 ビットの minor と 8..20 ビットの major）。
    fn makedev(major: u64, minor: u64) -> u64 {
        (major << 8) | minor
    }

    fn is_root() -> bool {
        std::fs::read_to_string("/proc/self/status")
            .expect("read status")
            .lines()
            .find(|l| l.starts_with("Uid:"))
            .and_then(|l| l.split_whitespace().nth(2).map(str::to_string))
            .as_deref()
            == Some("0")
    }

    /// 親（user namespace に入る前）の実効 gid。user namespace の中では 0 に見えるため、親が子へ渡す。
    fn egid() -> u32 {
        std::fs::read_to_string("/proc/self/status")
            .expect("read status")
            .lines()
            .find(|l| l.starts_with("Gid:"))
            .and_then(|l| l.split_whitespace().nth(2).map(str::to_string))
            .and_then(|v| v.parse().ok())
            .expect("parse egid")
    }

    /// 期限超過した子を kill し、回収も有限の猶予で打ち切る（REPAIR-5）。
    /// SIGKILL は終了完了を保証せず（割り込み不能待機等）、無期限 `wait()` は
    /// 期限超過の報告に到達できなくなるため `try_wait()` をポーリングする。
    /// 回収できない場合は明示的に panic して失敗を報告する。
    fn kill_and_reap_bounded(child: &mut std::process::Child) {
        if let Err(e) = child.kill() {
            // 既に終了済みの場合などは回収確認へ進む。それ以外は回収の成否で判定する。
            eprintln!("kill failed: {e}");
        }
        let reap_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() >= reap_deadline => {
                    panic!("child could not be reaped within 5s after kill");
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(e) => panic!("try_wait after kill failed: {e}"),
            }
        }
    }

    fn timeout() -> Duration {
        let secs = std::env::var("FANDHE_CONTAINER_TEST_TIMEOUT_SECS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|s| (1..=600).contains(s))
            .unwrap_or(10);
        Duration::from_secs(secs)
    }

    pub fn run() {
        let args: Vec<String> = std::env::args().collect();
        match args.iter().position(|a| a == "--child") {
            Some(i) => {
                let rootfs = args.get(i + 1).expect("rootfs path after --child");
                // user namespace 内では写像後の euid が 0 になり is_root() で判別できないため、
                // 親が決めた rootful / rootless を引数で受け取る。
                let rootful = args.iter().any(|a| a == "--rootful");
                let egid = args
                    .iter()
                    .position(|a| a == "--egid")
                    .and_then(|j| args.get(j + 1))
                    .and_then(|v| v.parse::<u32>().ok());
                child(Path::new(rootfs), rootful, egid);
            }
            None => parent(),
        }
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
        // 一意名で排他作成し、既存パスは削除も採用もせず、配下も 1 階層ずつ作る（#2324・SEC-2・CORE-5）。
        let base = temp_rootfs::exclusive_temp_dir("fandhe-devices", 0o755);
        temp_rootfs::create_dir_chain(&base, &["proc"]);
        if is_root() {
            // イメージ同梱の偽ノード。tmpfs に覆い隠され、コンテナからは見えずホスト側は不変であること。
            temp_rootfs::create_dir_chain(&base, &["dev"]);
            std::fs::write(base.join("dev/null"), FAKE_NULL).expect("write fake node");
            // `dev` の外のデバイスノード（rootfs の自己 bind の `nodev` で開けなくなること。#1676）。
            for (rel, major, minor) in FAKE_DEVICES {
                let path = base.join(rel);
                let dir = rel.rsplit_once('/').map_or("", |(d, _)| d);
                temp_rootfs::create_dir_chain(&base, &[dir]);
                mknod_char(&path, major, minor);
                // 試験の前提: ホスト側（`nodev` でないマウント）では開ける。開けないなら空振りになる。
                if let Err(e) = std::fs::File::open(&path) {
                    panic!(
                        "host cannot open {}: {e}; set TMPDIR to a mount that is not nodev",
                        path.display()
                    );
                }
            }
        }
        Rootfs(base)
    }

    fn parent() {
        let rootfs = make_rootfs();
        let root = is_root();
        // user namespace に入る前にホスト側の実効 gid を控える（入った後は写像後の 0 に見える）。
        let host_egid = egid();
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
        match result {
            Ok(_) => {
                run_child(&rootfs.0, root, host_egid);
                if root {
                    // 偽ノードは tmpfs に覆い隠されただけで、ホスト側は内容ごと不変・新エントリなし。
                    assert_eq!(
                        std::fs::read(rootfs.0.join("dev/null")).expect("read fake node"),
                        FAKE_NULL
                    );
                    let entries: Vec<_> = std::fs::read_dir(rootfs.0.join("dev"))
                        .expect("read host dev")
                        .map(|e| e.expect("entry").file_name())
                        .collect();
                    assert_eq!(entries, vec![std::ffi::OsString::from("null")]);
                    // ホスト側の `dev` 外のノードは変わらない。
                    for (rel, major, minor) in FAKE_DEVICES {
                        let meta =
                            std::fs::symlink_metadata(rootfs.0.join(rel)).expect("stat fake");
                        assert!(meta.file_type().is_char_device(), "{rel}");
                        assert_eq!(meta.rdev(), makedev(major, minor), "{rel} rdev");
                    }
                    println!(
                        "default_devices: /dev tmpfs, basic device nodes, default links, /dev/pts and /dev/ptmx verified; rootfs self-bind nodev verified (root=true)"
                    );
                } else {
                    // 空ファイルは子の mount namespace の tmpfs 上にあり、ホスト側の `dev` は空のまま残る。
                    let dev = rootfs.0.join("dev");
                    assert!(dev.is_dir(), "dev must exist on the host side");
                    assert_eq!(
                        std::fs::read_dir(&dev).expect("read host dev").count(),
                        0,
                        "host-side dev must stay empty"
                    );
                    println!(
                        "default_devices: rootless basic device nodes bound from host, default links, /dev/pts and /dev/ptmx verified; rootfs self-bind nodev verified (root=false)"
                    );
                }
            }
            Err(err) => panic!("isolate failed: {err}"),
        }
    }

    /// 自身を `--child <rootfs>` で起動する。分離後の最初の子なので新しい PID namespace の PID 1 になる。
    fn run_child(rootfs: &Path, rootful: bool, host_egid: u32) {
        let exe = std::env::current_exe().expect("current_exe");
        let mut child = Command::new(exe)
            .arg("--child")
            .arg(rootfs)
            .arg(if rootful { "--rootful" } else { "--rootless" })
            .arg("--egid")
            .arg(host_egid.to_string())
            .stdin(Stdio::null())
            .spawn()
            .expect("spawn child");
        let deadline = Instant::now() + timeout();
        loop {
            match child.try_wait().expect("try_wait") {
                Some(status) => {
                    assert_eq!(status.code(), Some(0), "child must exit with 0");
                    return;
                }
                None if Instant::now() >= deadline => {
                    kill_and_reap_bounded(&mut child);
                    panic!("child did not exit within {:?}", timeout());
                }
                None => std::thread::sleep(Duration::from_millis(20)),
            }
        }
    }

    fn child(rootfs: &Path, rootful: bool, egid: Option<u32>) {
        assert_eq!(
            std::process::id(),
            1,
            "child must be PID 1 of the new PID namespace"
        );
        let isolation = MountIsolation::establish().expect("establish mount isolation");
        let prepared = prepare_rootfs(&isolation, rootfs).expect("prepare rootfs");

        // 単一 ID 経路の gid の写像（自 gid → コンテナ内 0）。コンテナ内 gid 5 は写像されない。
        let gid_map;
        let source = if rootful {
            DevptsGidSource::Rootful
        } else {
            gid_map = single_id_mapping(egid.expect("--egid for rootless child"))
                .expect("single id mapping");
            DevptsGidSource::Rootless(&gid_map)
        };
        // 成功するのは 1 回だけ（同じ PreparedRootfs への 2 回目は tmpfs が重なるため契約外）。拒否は後始末済み。
        let cdi = [
            cdi_null("/dev/cdi-null", 3),
            cdi_null("/dev/cdi-dir/sub/null", 3),
        ];
        let first = if rootful {
            let err = create_default_devices_with_cdi(&isolation, &prepared, source, &cdi)
                .expect_err("rootful CDI binds");
            assert_eq!(err.code, ErrorCode::FailedPrecondition, "{}", err.message);
            create_default_devices(&isolation, &prepared, source).expect("create devices")
        } else {
            verify_cdi_rejections(&isolation, &prepared, source, rootfs);
            let first = create_default_devices_with_cdi(&isolation, &prepared, source, &cdi)
                .expect("create devices with CDI");
            let bound: Vec<_> = first
                .cdi_nodes
                .iter()
                .map(|n| (n.path.as_str(), n.major, n.minor, n.status))
                .collect();
            assert_eq!(
                bound,
                [
                    ("/dev/cdi-null", 1, 3, DeviceNodeStatus::BoundFromHost),
                    (
                        "/dev/cdi-dir/sub/null",
                        1,
                        3,
                        DeviceNodeStatus::BoundFromHost
                    ),
                ]
            );
            first
        };
        assert_eq!(first.nodes.len(), 6);
        let expected_status = if rootful {
            DeviceNodeStatus::Created
        } else {
            DeviceNodeStatus::BoundFromHost
        };
        for (n, (name, major, minor)) in first.nodes.iter().zip(EXPECTED) {
            assert_eq!(
                (n.name, u64::from(n.major), u64::from(n.minor), n.mode),
                (name, major, minor, 0o666)
            );
            assert_eq!(n.status, expected_status, "{name}");
        }
        assert_eq!(first.links.len(), 4);
        assert!(
            first
                .links
                .iter()
                .all(|l| l.status == DeviceLinkStatus::Created)
        );
        // gid 5 が写像されない rootless の devpts は `gid=` を渡さない（判断 3）。
        assert_eq!(first.devpts.gid, if rootful { Some(5) } else { None });
        assert_eq!(first.devpts.pts_dir, DevptsDirStatus::Created);
        assert_eq!(first.devpts.ptmx.status, DeviceLinkStatus::Created);

        let report = pivot_root(&isolation, prepared).expect("pivot_root");
        // rootfs の `nodev` は rootful・rootless とも付与・事後検証済み（#1676・REPAIR-4）。
        assert!(report.rootfs_nodev);

        // `/dev` は専用の tmpfs。rootful は `nosuid` あり・`nodev` なしまで照合する（rootless の user namespace
        // が載せたマウントのフラグはカーネルの扱いに依存するため、種別だけを照合する）。
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
        let dev_lines: Vec<_> = mountinfo
            .lines()
            .filter(|l| l.split_whitespace().nth(4) == Some("/dev"))
            .collect();
        assert_eq!(dev_lines.len(), 1, "exactly one mount at /dev");
        let fields: Vec<_> = dev_lines[0].split_whitespace().collect();
        let options: Vec<_> = fields[5].split(',').collect();
        let sep = fields.iter().position(|f| *f == "-").expect("separator");
        assert_eq!(fields[sep + 1], "tmpfs", "{}", dev_lines[0]);
        if rootful {
            assert!(options.contains(&"nosuid"), "{}", dev_lines[0]);
            assert!(!options.contains(&"nodev"), "{}", dev_lines[0]);
        }

        for (name, major, minor) in EXPECTED {
            let path = format!("/dev/{name}");
            let meta = std::fs::symlink_metadata(&path).expect("stat device node");
            assert!(
                meta.file_type().is_char_device(),
                "{path} must be a char device"
            );
            assert_eq!(meta.rdev(), makedev(major, minor), "{path} rdev");
            // bind したホストのノードの所有者ではないためモードは補正できず、ホスト側の値が見える。
            if rootful {
                assert_eq!(meta.mode() & 0o7777, 0o666, "{path} mode");
            }
        }
        if !rootful {
            verify_bound_nodes(&mountinfo);
            verify_cdi_null(&mountinfo, "/dev/cdi-null");
            verify_cdi_null(&mountinfo, "/dev/cdi-dir/sub/null");
            // 中間ディレクトリは umask によらず 0755（GPU-2）。
            for dir in ["/dev/cdi-dir", "/dev/cdi-dir/sub"] {
                let meta = std::fs::symlink_metadata(dir).expect("stat CDI dir");
                assert!(meta.is_dir(), "{dir}");
                assert_eq!(meta.mode() & 0o7777, 0o755, "{dir}");
            }
        }
        for (name, target) in [
            ("fd", "/proc/self/fd"),
            ("stdin", "/proc/self/fd/0"),
            ("stdout", "/proc/self/fd/1"),
            ("stderr", "/proc/self/fd/2"),
        ] {
            let path = format!("/dev/{name}");
            assert_eq!(
                std::fs::read_link(&path).expect("readlink"),
                std::path::PathBuf::from(target),
                "{path} target"
            );
        }

        verify_devpts(rootful);
        if rootful {
            verify_rootfs_nodev();
        } else {
            verify_rootless_rootfs_nodev();
        }
    }

    /// `/dev/null` へ書き込めて、`/dev/zero` から読んだ 16 バイトがすべて 0 であること（rootful の作成・
    /// rootless の bind の双方で、`nodev` 相当で拒まれずにノードを実際に使えること）。
    fn verify_null_zero_usable() {
        use std::io::{Read as _, Write as _};

        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .expect("open /dev/null for write")
            .write_all(b"discarded")
            .expect("write /dev/null");
        let mut zeros = [0xffu8; 16];
        std::fs::File::open("/dev/zero")
            .expect("open /dev/zero")
            .read_exact(&mut zeros)
            .expect("read /dev/zero");
        assert_eq!(zeros, [0u8; 16], "/dev/zero must read 16 zero bytes");
    }

    /// pivot 後のマウントポイント `target` のマウント単位のオプション（mountinfo の 6 列目）。ちょうど 1 件を要求する。
    fn mount_options_at(mountinfo: &str, target: &str) -> Vec<String> {
        let lines: Vec<_> = mountinfo
            .lines()
            .filter(|l| l.split_whitespace().nth(4) == Some(target))
            .collect();
        assert_eq!(lines.len(), 1, "exactly one mount at {target}");
        lines[0]
            .split_whitespace()
            .nth(5)
            .expect("options")
            .split(',')
            .map(str::to_string)
            .collect()
    }

    /// pivot 後の rootfs の `nodev`（#1676。SEC-1・CORE-1）。Landlock は適用していないため、`EACCES` は
    /// `nodev` 由来。`/dev` の既定ノードは専用の tmpfs 上にあるので使える。
    fn verify_rootfs_nodev() {
        const EACCES: i32 = 13;
        for (rel, _, _) in FAKE_DEVICES {
            let err = std::fs::File::open(format!("/{rel}")).expect_err("must not open on nodev");
            assert_eq!(err.raw_os_error(), Some(EACCES), "/{rel}");
        }
        verify_null_zero_usable();

        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
        assert!(
            mount_options_at(&mountinfo, "/")
                .iter()
                .any(|o| o == "nodev"),
            "/ must be nodev"
        );
        assert!(
            !mount_options_at(&mountinfo, "/dev")
                .iter()
                .any(|o| o == "nodev"),
            "/dev must not be nodev"
        );
    }

    /// rootless でも rootfs の自己 bind に `nodev` が付く（#1676。オーナー判断 2026-10-10 で常に付与。CORE-6・SEC-5）。
    /// bind した基本デバイス 6 種は別マウントのため使えること（`verify_bound_nodes`）と併せて、`nodev` が `/` に
    /// 付き、bind 側へ及ばないことを確かめる。rootless は偽のデバイスノードを `mknod` で置けないため、`EACCES` の
    /// 照合は rootful だけで行う。
    fn verify_rootless_rootfs_nodev() {
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
        assert!(
            mount_options_at(&mountinfo, "/")
                .iter()
                .any(|o| o == "nodev"),
            "rootless / must be nodev"
        );
    }

    /// CDI の要求の拒否（GPU-2・SEC-1・SEC-4）: 既定の名前との衝突は何も作らず、ホストのノードとの `rdev` の
    /// 不一致は検証済みのパスで違反を記録し、載せた `/dev` を片付ける（rootfs の `dev` は残らない）。
    fn verify_cdi_rejections(
        isolation: &MountIsolation,
        prepared: &fandhe_container_core::exec::PreparedRootfs,
        source: DevptsGidSource<'_>,
        rootfs: &Path,
    ) {
        for path in ["/dev/null", "/dev/pts/x"] {
            let err =
                create_default_devices_with_cdi(isolation, prepared, source, &[cdi_null(path, 3)])
                    .expect_err("reserved name");
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{}", err.message);
            assert!(!rootfs.join("dev").exists(), "no dev after a request error");
        }

        for path in ["/dev/cdi-null", "/dev/cdi-dir/sub/null"] {
            let err =
                create_default_devices_with_cdi(isolation, prepared, source, &[cdi_null(path, 5)])
                    .expect_err("rdev mismatch");
            let v = err.violation.expect("violation record");
            assert_eq!(v.reason, ViolationReason::CdiDeviceNodeUnexpected);
            assert_eq!(v.audit_path().map(|p| p.as_path()), Some(Path::new(path)));
            assert!(
                !rootfs.join("dev").exists(),
                "dev rolled back after a mismatch"
            );
        }
    }

    /// pivot 後の `path`: ホストの `/dev/null` の bind で、書き込めて、マウントポイントが 1 件（GPU-2・CORE-6）。
    fn verify_cdi_null(mountinfo: &str, path: &str) {
        let meta = std::fs::symlink_metadata(path).expect("stat CDI node");
        assert!(meta.file_type().is_char_device(), "{path}");
        assert_eq!(meta.rdev(), makedev(1, 3), "{path}");
        std::fs::write(path, b"x").expect("write CDI node");
        let points = mountinfo
            .lines()
            .filter(|l| l.split_whitespace().nth(4) == Some(path))
            .count();
        assert_eq!(points, 1, "exactly one bind mount at {path}");
    }

    /// rootless の bind で供給したノードの実使用と、bind が 6 件ちょうどであることの照合（#1660。CORE-6・SEC-5）。
    fn verify_bound_nodes(mountinfo: &str) {
        // 書き込める（ホストの devtmpfs の superblock を保つため `nodev` 相当で拒まれない）。
        verify_null_zero_usable();
        // マウントポイントが基本デバイス 6 種の名前である行がちょうど 6 件（fs 種別はホスト依存のため照合しない）。
        let mut points: Vec<_> = mountinfo
            .lines()
            .filter_map(|l| l.split_whitespace().nth(4))
            .filter(|p| EXPECTED.iter().any(|(n, _, _)| *p == format!("/dev/{n}")))
            .collect();
        points.sort_unstable();
        let mut want: Vec<_> = EXPECTED
            .iter()
            .map(|(n, _, _)| format!("/dev/{n}"))
            .collect();
        want.sort_unstable();
        assert_eq!(points, want, "exactly one bind mount per basic device node");
    }

    /// pivot 後の `/dev/pts`（独立した devpts）と `/dev/ptmx` の照合（#1656。CORE-1・SEC-1）。
    fn verify_devpts(rootful: bool) {
        use std::os::unix::fs::OpenOptionsExt as _;

        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").expect("read mountinfo");
        let pts_lines: Vec<_> = mountinfo
            .lines()
            .filter(|l| l.split_whitespace().nth(4) == Some("/dev/pts"))
            .collect();
        assert_eq!(pts_lines.len(), 1, "exactly one mount at /dev/pts");
        let fields: Vec<_> = pts_lines[0].split_whitespace().collect();
        let options: Vec<_> = fields[5].split(',').collect();
        assert!(options.contains(&"nosuid"), "{}", pts_lines[0]);
        assert!(options.contains(&"noexec"), "{}", pts_lines[0]);
        // pty は文字デバイスのため nodev を付けない。
        assert!(!options.contains(&"nodev"), "{}", pts_lines[0]);
        let sep = fields.iter().position(|f| *f == "-").expect("separator");
        assert_eq!(fields[sep + 1], "devpts", "{}", pts_lines[0]);
        let super_options: Vec<_> = fields[sep + 3].split(',').collect();
        for want in ["mode=620", "ptmxmode=666", "max=61"] {
            assert!(super_options.contains(&want), "{want}: {}", pts_lines[0]);
        }
        if rootful {
            assert!(super_options.contains(&"gid=5"), "{}", pts_lines[0]);
        } else {
            // gid 5 が写像されない rootless は `gid=` を渡さない（判断 3。#1656 の実機照合）。
            assert!(
                !super_options.iter().any(|o| o.starts_with("gid=")),
                "{}",
                pts_lines[0]
            );
        }

        // ホストの pty が見えない独立 instance なので、開く前のエントリは `ptmx` だけ。
        let entries: Vec<_> = std::fs::read_dir("/dev/pts")
            .expect("read /dev/pts")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(entries, vec![std::ffi::OsString::from("ptmx")]);

        assert_eq!(
            std::fs::read_link("/dev/ptmx").expect("readlink /dev/ptmx"),
            std::path::PathBuf::from("pts/ptmx")
        );
        let meta = std::fs::metadata("/dev/pts/ptmx").expect("stat /dev/pts/ptmx");
        assert!(meta.file_type().is_char_device());
        assert_eq!(meta.rdev(), makedev(5, 2), "/dev/pts/ptmx rdev");

        // `O_NOCTTY`（0o400）で開けること（libc の依存を足さないため定数をここで定義する）。
        const O_NOCTTY: i32 = 0o400;
        let master = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(O_NOCTTY)
            .open("/dev/ptmx")
            .expect("open /dev/ptmx");
        drop(master);
    }
}

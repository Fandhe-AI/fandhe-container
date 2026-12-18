//! CDI の起動の計画（`cdi_start`）の公開 API 経由の照合（GPU-1・GPU-2・GPU-4・CRI-2・REPAIR-4・#2774）。
//!
//! spec の解析・集計は gpu の公開 API で行い、計画の中身・cgroup の計画への載せ方・拒否・計測を具体値で確かめる。
//! spec ディレクトリの走査（root 所有が前提）は gpu の `cdi_resolve` の試験が受け持つ。Linux のみ。
#![cfg(target_os = "linux")]

#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

// 子の待ちを期限つきにする（REPAIR-5）。
#[path = "../../core/tests/support/reap.rs"]
mod reap;

use fandhe_container_core::audit_log::{AuditLayer, AuditRecord, AuditSink};
use fandhe_container_core::cgroups::{
    CgroupLimitPlan, DeviceAccess, DevicePolicyMode, DeviceRule, DeviceType,
};
use fandhe_container_core::exec::DevptsGidSource;
use fandhe_container_core::observability::{OpName, OpRecorder};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use fandhe_container_core::oci_runtime::{LaunchOptions, OciMount};
use fandhe_container_core::rootless::single_id_mapping;
use fandhe_container_core::traits::{ContainerId, ErrorCode, TraitError};
use fandhe_container_gpu::cdi_edits::{AggregatedEdits, aggregate_container_edits};
use fandhe_container_gpu::cdi_paths::{PathLayouts, UsrMergeLayout, UsrMergedDir};
use fandhe_container_gpu::cdi_spec::parse_cdi_spec;
use fandhe_container_supervisor::cdi_start::{
    CDI_PLAN_OP, CDI_SPEC_READ_OP, CdiStartPlan, usr_merge_layouts,
    usr_merge_layouts_with_swap_for_test,
};
use fandhe_container_supervisor::container_options::ContainerOptions;

/// `deviceNodes` だけの spec（type・major・minor・fileMode を全部書くので、ホストの `lstat` を使わない）。
const NODES_ONLY: &str = r#"
cdiVersion: "0.7.0"
kind: example.com/gpu
devices:
  - name: "0"
    containerEdits:
      deviceNodes:
        - {path: /dev/gpu0, type: c, major: 195, minor: 0, fileMode: 0o666}
        - {path: /dev/gpuctl, type: c, major: 195, minor: 255, fileMode: 0o666, permissions: rw}
        - {path: /dev/gpufifo, type: p, major: 0, minor: 0, fileMode: 0o600}
"#;

fn edits(spec: &str) -> AggregatedEdits {
    aggregate_container_edits(&parse_cdi_spec(spec).unwrap(), &["0"]).unwrap()
}

fn rule(minor: u32, access: DeviceAccess) -> DeviceRule {
    DeviceRule::exact(DeviceType::Char, 195, minor, access).unwrap()
}

/// GPU-4・#2774: `deviceNodes` の c は permissions どおりの規則になり（省略は rwm）、FIFO は規則にしない。
/// 規則は cgroup の計画の追加規則へそのまま載り、計画のほかの値は変えない。
#[test]
fn gpu4_2774_device_nodes_become_cgroup_plan_rules() {
    let plan = CdiStartPlan::from_edits(&edits(NODES_ONLY)).unwrap();
    assert_eq!(plan.device_nodes().len(), 3);
    let rw = DeviceAccess::READ.union(DeviceAccess::WRITE);
    let want = [rule(0, DeviceAccess::RWM), rule(255, rw)];
    assert_eq!(plan.device_rules(), want);

    let cgroup = plan.apply_to_cgroup_plan(CgroupLimitPlan::new(DevicePolicyMode::Rootful));
    assert_eq!(cgroup.extra_device_rules, want);
    assert_eq!(cgroup.device_policy, DevicePolicyMode::Rootful);
    assert_eq!(cgroup.resources, None);
}

/// GPU-1・REPAIR-3・A09・#2774: まだ適用しない edits（additionalGids・intelRdt）を含む要求は `Unimplemented` で拒否する。
/// hooks は gpu の検証の分類で拒否する（`createContainer` 以外は `Unimplemented`）。`message` は固定文言で名前・パスを含まない。
#[test]
fn gpu1_2774_unwired_edits_are_rejected() {
    let cases = [
        (
            "      additionalGids: [44]",
            ErrorCode::Unimplemented,
            "CDI additionalGids and intelRdt are not applied yet",
        ),
        (
            "      intelRdt: {closID: gpu}",
            ErrorCode::Unimplemented,
            "CDI additionalGids and intelRdt are not applied yet",
        ),
        (
            "      hooks: [{hookName: startContainer, path: /usr/bin/gpu-hook, args: [gpu-hook, x]}]",
            ErrorCode::Unimplemented,
            "CDI hook name is not supported (only createContainer)",
        ),
        (
            "      hooks: [{hookName: createContainer, path: /usr/bin/gpu-hook}]",
            ErrorCode::InvalidArgument,
            "CDI hook args must not be empty",
        ),
        (
            "      hooks: [{hookName: createContainer, path: usr/bin/gpu-hook, args: [gpu-hook]}]",
            ErrorCode::InvalidArgument,
            "CDI hook path must be a normalized absolute path",
        ),
    ];
    for (extra, code, message) in cases {
        let spec = format!("{NODES_ONLY}{extra}\n");
        let err = CdiStartPlan::from_edits(&edits(&spec)).unwrap_err();
        assert_eq!((err.code(), err.message()), (code, message), "{extra}");
    }
}

/// GPU-2・SEC-4・OWASP A08・#5573: 検証した `createContainer` hook は計画に載り、start の前に実行ファイルを
/// 呼び出し元の資格情報で検査する。信頼できない実行ファイルは層 `plugin_trust`・理由 `cdi_hook_untrusted`・
/// パスとコンテナ ID つきの 1 件を記録してから `PermissionDenied`。存在しないものは記録せず `NotFound`。
#[test]
fn gpu2_sec4_5573_hook_executables_are_checked_and_audited() {
    let scratch = scratch_root::ScratchDir::new("fc-sup-cdi-hooktrust", Duration::from_secs(10));
    let writable = scratch.path().join("writable-hook");
    std::fs::write(&writable, b"\x7fELF").unwrap();
    std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(0o777)).unwrap();
    let missing = scratch.path().join("missing-hook");
    let plan = |path: &Path| {
        let spec = format!(
            "{NODES_ONLY}      hooks: [{{hookName: createContainer, path: {}, args: [hook, a], timeout: 5}}]\n",
            path.display()
        );
        CdiStartPlan::from_edits(&edits(&spec)).unwrap()
    };
    let id = ContainerId::new("c1").unwrap();
    let sink = VecSink {
        records: Mutex::new(Vec::new()),
        fail: false,
    };

    let p = plan(&writable);
    let hook = p.hooks().first().unwrap();
    assert_eq!(
        (
            p.hooks().len(),
            hook.path(),
            hook.args(),
            hook.timeout_secs()
        ),
        (
            1,
            writable.to_str().unwrap(),
            &["hook".to_string(), "a".to_string()][..],
            5
        )
    );
    let err = p.open_hook_executables(Some((&id, &sink))).unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (
            ErrorCode::PermissionDenied,
            "hook executable is not a safe regular file"
        )
    );
    let recs = sink.records.lock().unwrap().clone();
    assert_eq!(recs.len(), 1);
    let rec = recs.first().unwrap();
    assert_eq!(rec.layer(), AuditLayer::PluginTrust);
    assert_eq!(rec.reason().map(|r| r.as_str()), Some("cdi_hook_untrusted"));
    assert_eq!(rec.path(), Some(writable.as_path()));
    assert_eq!(rec.container_id().map(|c| c.as_str()), Some("c1"));

    // 記録先が無い・記録に失敗しても同じ拒否。
    let failing = VecSink {
        records: Mutex::new(Vec::new()),
        fail: true,
    };
    for audit in [None, Some((&id, &failing as &dyn AuditSink))] {
        let err = plan(&writable).open_hook_executables(audit).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
    }

    let err = plan(&missing)
        .open_hook_executables(Some((&id, &sink)))
        .unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (ErrorCode::NotFound, "hook executable not found")
    );
    assert_eq!(sink.records.lock().unwrap().len(), 1);

    // root 所有の実行ファイルは通り、検査した fd を返す。hook が無ければ何も開かない。
    let exes = plan(Path::new("/usr/bin/true"))
        .open_hook_executables(Some((&id, &sink)))
        .unwrap()
        .unwrap();
    assert_eq!(exes.len(), 1);
    assert_eq!(sink.records.lock().unwrap().len(), 1);
    // hook つきの計画は rootless なら起動オプションへ進み、rootful は拒否する。
    let hooked = format!(
        "{CHAR_NODES}      hooks: [{{hookName: createContainer, path: /usr/bin/true, args: [t]}}]\n"
    );
    let options = apply_rootless(&hooked).expect("rootless hooks");
    assert!(format!("{options:?}").contains("cdi_device_node_count: 2"));
    let err = CdiStartPlan::from_edits(&edits(&hooked))
        .unwrap()
        .apply_to_launch_options(
            LaunchOptions::try_default().unwrap(),
            DevptsGidSource::Rootful,
        )
        .unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (
            ErrorCode::Unimplemented,
            "CDI hooks are not run for a rootful launch"
        )
    );
    // 2 件目が不合格なら 2 件目のパスを記録する。
    let spec = format!(
        "{NODES_ONLY}      hooks: [{{hookName: createContainer, path: /usr/bin/true, args: [t]}}, \
         {{hookName: createContainer, path: {}, args: [w]}}]\n",
        writable.display()
    );
    let two = CdiStartPlan::from_edits(&edits(&spec)).unwrap();
    assert_eq!(
        two.open_hook_executables(Some((&id, &sink)))
            .unwrap_err()
            .code(),
        ErrorCode::PermissionDenied
    );
    let recs = sink.records.lock().unwrap().clone();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs.last().unwrap().path(), Some(writable.as_path()));
    let none = CdiStartPlan::from_edits(&edits(NODES_ONLY)).unwrap();
    assert!(none.hooks().is_empty());
    assert!(
        none.open_hook_executables(Some((&id, &sink)))
            .unwrap()
            .is_none()
    );
}

/// GPU-2・SEC-5・#5573: hook つきの計画は init の pivot 前に走らせる処理を返し、作業ディレクトリを
/// state root 直下に 0700 で作る。hook が無ければ何も作らない。信頼できない作業ディレクトリは拒否する。
#[test]
fn gpu2_sec5_5573_pre_pivot_hook_prepares_the_work_dir() {
    use fandhe_container_supervisor::cdi_start::CDI_HOOK_WORK_DIR_NAME;
    let scratch = scratch_root::ScratchDir::new("fc-sup-cdi-hookwork", Duration::from_secs(10));
    let id = ContainerId::new("c1").unwrap();
    let spec = format!(
        "{NODES_ONLY}      hooks: [{{hookName: createContainer, path: /usr/bin/true, args: [t]}}]\n"
    );
    let with_hooks = CdiStartPlan::from_edits(&edits(&spec)).unwrap();
    let none = CdiStartPlan::from_edits(&edits(NODES_ONLY)).unwrap();

    let empty_root = scratch.path().join("empty");
    std::fs::create_dir(&empty_root).unwrap();
    assert!(
        none.pre_pivot_hook(&id, &empty_root, None)
            .unwrap()
            .is_none()
    );
    assert_eq!(std::fs::read_dir(&empty_root).unwrap().count(), 0);

    let root = scratch.path().join("state");
    std::fs::create_dir(&root).unwrap();
    assert!(
        with_hooks
            .pre_pivot_hook(&id, &root, None)
            .unwrap()
            .is_some()
    );
    let work = root.join(CDI_HOOK_WORK_DIR_NAME);
    let mode = std::fs::metadata(&work).unwrap().permissions().mode() & 0o7777;
    assert_eq!((CDI_HOOK_WORK_DIR_NAME, mode), ("@cdi-hooks", 0o700));
    // 既にあれば使い回す。
    assert!(
        with_hooks
            .pre_pivot_hook(&id, &root, None)
            .unwrap()
            .is_some()
    );

    std::fs::set_permissions(&work, std::fs::Permissions::from_mode(0o777)).unwrap();
    let err = with_hooks.pre_pivot_hook(&id, &root, None).err().unwrap();
    assert_eq!(
        (err.code(), err.message()),
        (
            ErrorCode::PermissionDenied,
            "work_dir is not a trusted directory"
        )
    );
}

/// `NODES_ONLY` に createContainer hook を足した計画。`hooks` は YAML の flow 形式の 1 件ずつ。
fn hooked_plan(hooks: &[String]) -> CdiStartPlan {
    let spec = format!("{NODES_ONLY}      hooks: [{}]\n", hooks.join(", "));
    CdiStartPlan::from_edits(&edits(&spec)).unwrap()
}

fn hook(path: &str, args: &[&str]) -> String {
    format!("{{hookName: createContainer, path: {path}, args: {args:?}}}")
}

/// GPU-2・SEC-5・#5573: pivot 前の処理は rootfs の段（自己 bind・proc・pivot 前）を確かめてから hook を走らせる。
/// 段が整っていなければ gpu の固定文言のまま断り、hook を 1 件も走らせない（root 不要）。
#[test]
fn gpu2_sec5_5573_pre_pivot_hook_refuses_an_unprepared_stage() {
    let scratch = scratch_root::ScratchDir::new("fc-sup-cdi-hookstage", Duration::from_secs(10));
    let marker = scratch.path().join("ran");
    let marker = marker.to_str().unwrap();
    let plan = hooked_plan(&[hook("/usr/bin/touch", &["touch", marker])]);
    let id = ContainerId::new("c1").unwrap();
    let runner = plan
        .pre_pivot_hook(&id, scratch.path(), None)
        .unwrap()
        .expect("hooks give a pre-pivot hook");
    let rootfs = scratch.path().join("rootfs");
    std::fs::create_dir(&rootfs).unwrap();
    let cases = [
        (
            rootfs.as_path(),
            ErrorCode::FailedPrecondition,
            "rootfs is not self-bind mounted",
        ),
        (
            Path::new("/"),
            ErrorCode::FailedPrecondition,
            "rootfs is the host root (already pivoted or not separated)",
        ),
        (
            Path::new("relative/rootfs"),
            ErrorCode::InvalidArgument,
            "rootfs must be an existing absolute path",
        ),
    ];
    for (path, code, message) in cases {
        let err = runner.run(path).unwrap_err();
        assert_eq!((err.code(), err.message()), (code, message), "{path:?}");
    }
    assert!(!Path::new(marker).exists(), "no hook may run");
}

/// GPU-2・SEC-5・#5573: 自己 bind と `<rootfs>/proc` を組んだ pivot 前の段で、hook が spec の順に実際に走り、stdin の
/// state にコンテナ ID とホストから見た pid が載る。失敗した hook の後は走らせず、gpu の分類と固定文言を返す。
/// hook ごとの成否・分類・所要時間は init の診断ログ（fd 2 の AF_UNIX socket）へ 1 行ずつ出る。
///
/// 失敗を返した後に pivot へ進まないことは core の CDI-H（`production_launcher`）が照合する。
/// 実行ファイルと作業ディレクトリの信頼の検査がホストの所有者を見るため root で走らせる（`unshare --mount` の下）。
/// 実行: `docs/verification/real-machine-tests.md` の `cdi_start` の root 前提試験。
#[test]
#[ignore = "requires root and mount(8) / unshare(1). GPU-2"]
fn gpu2_sec5_5573_pre_pivot_hook_runs_hooks_in_the_stage() {
    const INNER: &str = "FANDHE_SUP_CDI_HOOK_INNER";
    const NAME: &str = "gpu2_sec5_5573_pre_pivot_hook_runs_hooks_in_the_stage";
    let Some(t) = std::env::var_os(INNER) else {
        let scratch = scratch_root::ScratchDir::new("fc-sup-cdi-hookrun", Duration::from_secs(60));
        // 内側の fd 2 を AF_UNIX の socket にし、init の診断ログの出口（REPAIR-4）へ出た hook の計測を読む。
        let (mut log, inner_stderr) = std::os::unix::net::UnixStream::pair().unwrap();
        let mut cmd = std::process::Command::new("unshare");
        cmd.args(["--mount", "--propagation", "private", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--ignored", "--nocapture"])
            .env(INNER, scratch.path())
            .stderr(std::os::fd::OwnedFd::from(inner_stderr));
        let st = reap::run_within(&mut cmd, reap::reap_within())
            .unwrap_or_else(|e| panic!("inner: {e}"));
        drop(cmd);
        let mut text = String::new();
        std::io::Read::read_to_string(&mut log, &mut text).unwrap();
        assert!(st.success(), "inner failed: {st}\n{text}");
        // 所要時間の値は揺れるため、キーの前までを照合し、値は u64 として読めることだけを確かめる。
        const LATENCY_KEY: &str = ",\"latency_us\":";
        let got: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("{\"event\":\"cdi_hook_run\""))
            .map(|l| {
                let (head, value) = l.split_once(LATENCY_KEY).expect(l);
                let us = value.strip_suffix('}').expect(l);
                assert!(us.parse::<u64>().is_ok(), "{l}");
                head
            })
            .collect();
        let ok = r#""outcome":"success""#;
        let failed = r#""outcome":"failure","code":"FAILED_PRECONDITION""#;
        let want = [(0, ok), (1, ok), (0, failed)]
            .map(|(i, o)| format!(r#"{{"event":"cdi_hook_run","index":{i},{o}"#));
        assert_eq!(got, want, "{text}");
        return;
    };
    let t = Path::new(&t);
    let rootfs = t.join("rootfs");
    std::fs::create_dir_all(rootfs.join("proc")).unwrap();
    let r = rootfs.to_str().unwrap();
    for args in [
        vec!["--bind", r, r],
        vec!["-t", "proc", "proc", &format!("{r}/proc")],
    ] {
        let st = reap::run_within(
            std::process::Command::new("mount").args(&args),
            reap::reap_within(),
        )
        .unwrap();
        assert!(st.success(), "mount {args:?}: {st}");
    }
    let id = ContainerId::new("c1").unwrap();
    let path = |name: &str| t.join(name).to_str().unwrap().to_string();
    let (state, second, after) = (path("state.json"), path("second"), path("after"));

    let ok = hooked_plan(&[
        hook("/usr/bin/tee", &["tee", &state]),
        hook("/usr/bin/touch", &["touch", &second]),
    ]);
    let runner = ok.pre_pivot_hook(&id, t, None).unwrap().unwrap();
    runner.run(&rootfs).unwrap();
    let got = std::fs::read_to_string(&state).unwrap();
    let pid = std::process::id();
    assert!(
        got.contains(&format!(
            "\"id\":\"c1\",\"status\":\"creating\",\"pid\":{pid},"
        )),
        "{got}"
    );
    assert!(Path::new(&second).exists(), "the second hook must run");

    let failing = hooked_plan(&[
        hook("/usr/bin/false", &["false"]),
        hook("/usr/bin/touch", &["touch", &after]),
    ]);
    let runner = failing.pre_pivot_hook(&id, t, None).unwrap().unwrap();
    let err = runner.run(&rootfs).unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (ErrorCode::FailedPrecondition, "hook exited with failure")
    );
    assert!(
        !Path::new(&after).exists(),
        "no hook may run after a failure"
    );
    println!("{NAME}: ok");
}

/// GPU-2・SEC-1・#5573: CDI の mounts は core の bind（`nosuid`・`nodev` は常に付く）として起動オプションに載る。
#[test]
fn gpu2_sec1_5573_mounts_reach_launch_options_as_binds() {
    let spec = format!(
        "{CHAR_NODES}      mounts:\n\
         \x20       - {{hostPath: /usr/lib/libgpu.so, containerPath: /usr/lib/libgpu.so, options: [ro, bind, noexec]}}\n\
         \x20       - {{hostPath: /opt/gpu, containerPath: /opt/gpu, options: [rbind, rslave]}}\n"
    );
    let plan = CdiStartPlan::from_edits(&edits(&spec)).unwrap();
    let opts = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let expected = vec![
        OciMount::bind(
            "/usr/lib/libgpu.so",
            Path::new("/usr/lib/libgpu.so"),
            opts(&["bind", "ro", "nosuid", "nodev", "noexec", "private"]),
        )
        .unwrap(),
        OciMount::bind(
            "/opt/gpu",
            Path::new("/opt/gpu"),
            opts(&["rbind", "rw", "nosuid", "nodev", "exec", "rslave"]),
        )
        .unwrap(),
    ];
    assert_eq!(plan.mounts(), expected.as_slice());
    let applied = apply_rootless(&spec).unwrap();
    assert_eq!(applied.cdi_mounts(), expected.as_slice());
}

/// GPU-2・SEC-1・A09・#5573: 受けられない mounts は gpu・core の分類と固定文言で拒否する（パスを含まない）。
#[test]
fn gpu2_sec1_5573_invalid_mounts_are_rejected() {
    let cases = [
        (
            "{hostPath: /dev/x, containerPath: /x, type: tmpfs}",
            ErrorCode::Unimplemented,
            "CDI mount type is not supported",
        ),
        (
            "{hostPath: /x, containerPath: /x, options: [bind, suid]}",
            ErrorCode::InvalidArgument,
            "CDI mount option lifts a restriction",
        ),
        (
            "{hostPath: /x, containerPath: /dev/x, options: [bind]}",
            ErrorCode::InvalidArgument,
            "CDI mount containerPath must not be under /proc, /sys or /dev",
        ),
    ];
    for (m, code, message) in cases {
        let spec = format!("{NODES_ONLY}      mounts: [{m}]\n");
        let err = CdiStartPlan::from_edits(&edits(&spec)).unwrap_err();
        assert_eq!((err.code(), err.message()), (code, message), "{m}");
    }
    // 宛先の入れ子は core の `BindMountSet` が起動オプションの段で拒否する。
    let nested = format!(
        "{CHAR_NODES}      mounts: [{{hostPath: /a, containerPath: /opt/a, options: [bind]}}, \
         {{hostPath: /b, containerPath: /opt/a/b, options: [bind]}}]\n"
    );
    let err = apply_rootless(&nested).unwrap_err();
    assert_eq!(
        (err.code(), err.message()),
        (
            ErrorCode::InvalidArgument,
            "mounts[1]: nested bind mount destinations"
        )
    );
}

/// GPU-1・GPU-2・#5573: usr-merge はホスト側を `host_root`、コンテナ側を bundle の `root.path` で別々に検出する。
#[test]
fn gpu2_5573_usr_merge_layouts_detect_host_and_bundle_rootfs() {
    let scratch = scratch_root::ScratchDir::new("fc-sup-cdi-usrmerge", Duration::from_secs(10));
    let host = scratch.path().join("host");
    let bundle = scratch.path().join("bundle");
    let rootfs = bundle.join("rootfs");
    std::fs::create_dir_all(host.join("usr/lib")).unwrap();
    std::fs::create_dir_all(rootfs.join("usr/sbin")).unwrap();
    std::fs::create_dir(host.join("bin")).unwrap();
    symlink("usr/lib", host.join("lib")).unwrap();
    symlink("/usr/sbin", rootfs.join("sbin")).unwrap();
    symlink("usr/other", rootfs.join("lib")).unwrap();
    std::fs::write(
        bundle.join("config.json"),
        br#"{"ociVersion":"1.2.0","root":{"path":"rootfs"}}"#,
    )
    .unwrap();
    let layouts = usr_merge_layouts(&host, &bundle, None).unwrap();
    let expected = PathLayouts::new(
        UsrMergeLayout::split().with(UsrMergedDir::Lib),
        UsrMergeLayout::split().with(UsrMergedDir::Sbin),
    );
    assert_eq!(layouts, expected);
    // rootfs が symlink なら core の固定と同じく拒否する（パスを含まない固定文言）。
    std::fs::rename(&rootfs, bundle.join("real")).unwrap();
    symlink("real", &rootfs).unwrap();
    let err = usr_merge_layouts(&host, &bundle, None).unwrap_err();
    assert!(!err.message().contains("bundle"), "{}", err.message());
    assert_ne!(err.code(), ErrorCode::Internal);
}

/// メモリ上の監査の記録先。`fail` なら記録に失敗する。
struct VecSink {
    records: Mutex<Vec<AuditRecord>>,
    fail: bool,
}

impl AuditSink for VecSink {
    fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
        if self.fail {
            return Err(TraitError::new(ErrorCode::Internal, "sink failed"));
        }
        self.records.lock().unwrap().push(record.clone());
        Ok(())
    }
}

/// SEC-4・GPU-2・#5573: 検証後に rootfs を差し替えると、usr-merge の検出の固定で拒否し、層 `mount`・理由コードつき・
/// コンテナ ID つきの 1 件を記録する。記録の失敗でも同じ拒否を返す。監査先が無ければ記録せず同じ拒否。
#[test]
fn sec4_5573_rootfs_swap_after_validation_is_audited_before_rejection() {
    let scratch = scratch_root::ScratchDir::new("fc-sup-cdi-pinaudit", Duration::from_secs(10));
    let host = scratch.path().join("host");
    std::fs::create_dir(&host).unwrap();
    let id = ContainerId::new("c1").unwrap();
    for (name, to_symlink, reason) in [
        ("symlink", true, "path_symlink_or_not_directory"),
        ("missing", false, "path_missing"),
    ] {
        for fail in [false, true] {
            let bundle = scratch.path().join(format!("{name}-{fail}"));
            std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
            std::fs::write(
                bundle.join("config.json"),
                br#"{"ociVersion":"1.2.0","root":{"path":"rootfs"}}"#,
            )
            .unwrap();
            let swap = || {
                std::fs::remove_dir(bundle.join("rootfs")).unwrap();
                if to_symlink {
                    symlink("/", bundle.join("rootfs")).unwrap();
                }
            };
            let sink = VecSink {
                records: Mutex::new(Vec::new()),
                fail,
            };
            let err =
                usr_merge_layouts_with_swap_for_test(&host, &bundle, Some((&id, &sink)), swap)
                    .unwrap_err();
            assert_eq!(
                (err.code(), err.message()),
                (
                    ErrorCode::PermissionDenied,
                    "rootfs changed after validation"
                ),
                "{reason}"
            );
            let recs = sink.records.lock().unwrap().clone();
            assert_eq!(recs.len(), usize::from(!fail), "{reason}");
            if let Some(rec) = recs.first() {
                assert_eq!(rec.layer(), AuditLayer::Mount);
                assert_eq!(rec.reason().map(|r| r.as_str()), Some(reason));
                assert_eq!(rec.path(), None);
                assert_eq!(rec.container_id().map(|c| c.as_str()), Some("c1"));
            }
        }
    }
    let bundle = scratch.path().join("no-audit");
    std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
    std::fs::write(
        bundle.join("config.json"),
        br#"{"ociVersion":"1.2.0","root":{"path":"rootfs"}}"#,
    )
    .unwrap();
    let err = usr_merge_layouts_with_swap_for_test(&host, &bundle, None, || {
        std::fs::remove_dir(bundle.join("rootfs")).unwrap();
    })
    .unwrap_err();
    assert_eq!(err.message(), "rootfs changed after validation");
}

/// GPU-2・SUP-12・#2774: CDI の env は `process.env` を上書きし、同じキーの `--env` がさらに上書きする
/// （`--env` を先に設定しても同じ）。ノードと一緒に載る。
#[test]
fn gpu2_2774_cdi_env_is_overridden_by_user_env() {
    let spec = format!("{CHAR_NODES}      env: [GPU_VISIBLE=0, GPU_MODE=cdi]\n");
    let map = single_id_mapping(1000).expect("single id mapping");
    let plan = CdiStartPlan::from_edits(&edits(&spec)).unwrap();
    let user = LaunchOptions::try_default()
        .unwrap()
        .with_env(vec!["GPU_MODE=user".to_owned()])
        .unwrap();
    let options = plan
        .apply_to_launch_options(user, DevptsGidSource::Rootless(&map))
        .unwrap();
    let base = ["PATH=/bin".to_owned(), "GPU_VISIBLE=all".to_owned()];
    assert_eq!(
        options.merged_env(&base),
        ["PATH=/bin", "GPU_VISIBLE=0", "GPU_MODE=user"]
    );
    let debug = format!("{options:?}");
    assert!(debug.contains("cdi_env_count: 2"), "{debug}");
    assert!(debug.contains("cdi_device_node_count: 2"), "{debug}");
    assert!(!debug.contains("GPU_MODE"), "{debug}");
    assert!(!format!("{plan:?}").contains("GPU_VISIBLE"));
}

/// GPU-2・#2774: ノードの無い env だけの計画は、申告（rootless・rootful）に依らず env だけを載せる。
#[test]
fn gpu2_2774_env_only_plan_is_applied_for_any_declaration() {
    let spec = "cdiVersion: \"0.7.0\"\nkind: example.com/gpu\ndevices:\n  - name: \"0\"\n    containerEdits:\n      env: [GPU_VISIBLE=0]\n";
    let plan = CdiStartPlan::from_edits(&edits(spec)).unwrap();
    let map = single_id_mapping(1000).expect("single id mapping");
    for source in [DevptsGidSource::Rootless(&map), DevptsGidSource::Rootful] {
        let options = plan
            .apply_to_launch_options(LaunchOptions::try_default().unwrap(), source)
            .unwrap();
        assert_eq!(
            options.merged_env(&["GPU_VISIBLE=all".to_owned()]),
            ["GPU_VISIBLE=0"]
        );
        assert!(format!("{options:?}").contains("cdi_device_node_count: 0"));
    }
}

/// GPU-2・A09・#2774: 形式の誤った CDI の env は core が固定文言の `InvalidArgument` で拒否する（値を含まない）。
#[test]
fn gpu2_2774_malformed_cdi_env_is_rejected_by_core() {
    let spec = format!("{CHAR_NODES}      env: [\"=SECRET_VALUE\"]\n");
    let err = apply_rootless(&spec).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert_eq!(err.message(), "invalid CDI env");
}

/// GPU-2・#2774: ノードの検証の失敗は gpu の分類と固定文言のまま返す（`/dev` の外のパス）。
#[test]
fn gpu2_2774_invalid_device_node_keeps_gpu_code() {
    let spec = NODES_ONLY.replace("/dev/gpu0", "/etc/gpu0");
    let err = CdiStartPlan::from_edits(&edits(&spec)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert_eq!(err.message(), "device node path must be under /dev/");
}

/// CRI-2・GPU-1・REPAIR-4・#2774: 形式の違う名前は spec を読む前に `InvalidArgument`（名前を文言に含めない）。
/// 計画作りの失敗は 1 件として記録され、spec は読まない。
#[test]
fn cri2_repair4_2774_malformed_name_is_rejected_and_recorded() {
    let recorder = OpRecorder::new();
    let err = CdiStartPlan::resolve_with_recorder(&["no-equals-sign"], &recorder).unwrap_err();
    assert_eq!(err.code(), ErrorCode::InvalidArgument);
    assert_eq!(
        err.message(),
        "CDI device name is not a fully qualified vendor/class=name"
    );

    let plan = recorder
        .snapshot_op(&OpName::new(CDI_PLAN_OP).unwrap())
        .unwrap();
    assert_eq!((plan.success(), plan.failure()), (0, 1));
    assert!(plan.latency().is_some());
    assert_eq!(
        recorder.snapshot_op(&OpName::new(CDI_SPEC_READ_OP).unwrap()),
        None
    );
}

/// `char` だけの spec（rootless の bind の要求として受け付けられる形。ホストに無いパスで完全指定）。
const CHAR_NODES: &str = r#"
cdiVersion: "0.7.0"
kind: example.com/gpu
devices:
  - name: "0"
    containerEdits:
      deviceNodes:
        - {path: /dev/gpu0, type: c, major: 195, minor: 0, fileMode: 0o666}
        - {path: /dev/fc-gpu/ctl, type: c, major: 195, minor: 255, permissions: rw}
"#;

/// gpu の `device_node_supply` から core の検証までを通した結果（rootless の申告）。
fn apply_rootless(spec: &str) -> Result<LaunchOptions, fandhe_container_core::traits::TraitError> {
    let map = single_id_mapping(1000).expect("single id mapping");
    let plan = CdiStartPlan::from_edits(&edits(spec)).unwrap();
    plan.apply_to_launch_options(
        LaunchOptions::try_default().unwrap(),
        DevptsGidSource::Rootless(&map),
    )
}

/// GPU-2・CORE-6・SEC-5・#2774: rootless では gpu が解決したノードが core の検証を通って起動オプションに載る
/// （ホストのノードとの照合は init が pivot 前に行うため、ここではホストに無いパスでも受け付ける）。
#[test]
fn gpu2_core6_2774_rootless_char_nodes_reach_launch_options() {
    let options = apply_rootless(CHAR_NODES).expect("rootless char nodes");
    assert!(format!("{options:?}").contains("cdi_device_node_count: 2"));
    assert_ne!(options, LaunchOptions::try_default().unwrap());
}

/// GPU-2・SEC-5・#2774: core の検証の拒否（Q2 の FIFO・既定の名前との衝突）は `InvalidArgument` のまま返り、
/// `message` はパスを含まない固定文言（CRI へ返しうる。A09）。
#[test]
fn gpu2_sec5_2774_invalid_nodes_are_rejected_by_core() {
    let fifo = apply_rootless(NODES_ONLY).unwrap_err();
    assert_eq!(fifo.code(), ErrorCode::InvalidArgument);
    let reserved = apply_rootless(&CHAR_NODES.replace("/dev/gpu0", "/dev/pts/9")).unwrap_err();
    assert_eq!(reserved.code(), ErrorCode::InvalidArgument);
    for err in [&fifo, &reserved] {
        assert_eq!(err.message(), "invalid CDI device nodes");
        assert!(!err.message().contains("/dev"), "{}", err.message());
    }
}

/// GPU-2・#2774: rootful の申告は `mknod` の配線が無いため `Unimplemented`。ノードが無ければ起動オプションを変えない。
#[test]
fn gpu2_2774_rootful_is_unimplemented_and_empty_is_unchanged() {
    let plan = CdiStartPlan::from_edits(&edits(CHAR_NODES)).unwrap();
    let err = plan
        .apply_to_launch_options(
            LaunchOptions::try_default().unwrap(),
            DevptsGidSource::Rootful,
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::Unimplemented);

    let no_nodes = CHAR_NODES
        .split("      deviceNodes:")
        .next()
        .unwrap()
        .to_owned()
        + "      env: []\n";
    let empty = CdiStartPlan::from_edits(&edits(&no_nodes)).unwrap();
    let map = single_id_mapping(1000).expect("single id mapping");
    let options = empty
        .apply_to_launch_options(
            LaunchOptions::try_default().unwrap(),
            DevptsGidSource::Rootless(&map),
        )
        .unwrap();
    assert_eq!(options, LaunchOptions::try_default().unwrap());
}

/// GPU-2・CORE-5・#2774: ノードか中間ディレクトリを覆う `--tmpfs` は、起動オプションへ載せる段で `InvalidArgument`
/// （`message` は core の固定文言でパスを含まない。A09）。重ならない tmpfs とは載る。
#[test]
fn gpu2_core5_2774_nodes_overlapping_tmpfs_are_rejected() {
    use fandhe_container_core::injected_files::InjectedFileSet;
    use fandhe_container_core::oci_runtime::LaunchIpcMode;
    use fandhe_container_core::tmpfs::{TmpfsMountSet, TmpfsMountSpec};
    let map = single_id_mapping(1000).expect("single id mapping");
    let plan = CdiStartPlan::from_edits(&edits(CHAR_NODES)).unwrap();
    let with_tmpfs = |dest: &str| {
        let mut tmpfs = TmpfsMountSet::new();
        for d in ["/dev/shm", dest] {
            tmpfs.push(TmpfsMountSpec::new(d, None).unwrap()).unwrap();
        }
        let options =
            LaunchOptions::new(tmpfs, InjectedFileSet::new(), LaunchIpcMode::Private).unwrap();
        plan.apply_to_launch_options(options, DevptsGidSource::Rootless(&map))
    };
    for dest in ["/dev/fc-gpu", "/dev/fc-gpu/sub", "/dev/gpu0"] {
        let err = with_tmpfs(dest).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument, "{dest}");
        assert_eq!(err.message(), "invalid CDI device nodes", "{dest}");
    }
    let apart = with_tmpfs("/dev/fc-other").expect("apart");
    assert!(format!("{apart:?}").contains("cdi_device_node_count: 2"));
}

/// GPU-2・SUP-12・A09・#2774: create の時点で記録した env と解決し直した env が件数・順・値まで同じなら通り、
/// 違えば固定文言の `FailedPrecondition`（キー・値を含まない）。
#[test]
fn gpu2_sup12_2774_recorded_env_must_match() {
    let spec = format!("{CHAR_NODES}      env: [GPU_VISIBLE=0, GPU_MODE=cdi]\n");
    let plan = CdiStartPlan::from_edits(&edits(&spec)).unwrap();
    let rec = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    plan.check_recorded_env(&rec(&["GPU_VISIBLE=0", "GPU_MODE=cdi"]))
        .expect("same env");
    for recorded in [
        rec(&["GPU_MODE=cdi", "GPU_VISIBLE=0"]),
        rec(&["GPU_VISIBLE=0"]),
        rec(&["GPU_VISIBLE=0", "GPU_MODE=cdi", "EXTRA=1"]),
        rec(&["GPU_VISIBLE=1", "GPU_MODE=cdi"]),
        rec(&[]),
    ] {
        let err = plan.check_recorded_env(&recorded).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition, "{recorded:?}");
        assert_eq!(
            err.message(),
            "CDI env differs from the one recorded at create"
        );
    }
}

/// GPU-2・SUP-12・#2774: start の解決は、名前が無ければ spec を読まず `None`（計画も記録しない）。
#[test]
fn gpu2_sup12_2774_start_without_names_reads_no_spec() {
    let recorder = OpRecorder::new();
    // bundle も読まない（無いパスでも `None`）。
    let missing = Path::new("/nonexistent-fandhe-bundle");
    let none =
        CdiStartPlan::resolve_for_start(&ContainerOptions::default(), missing, None, &recorder);
    assert_eq!(none.expect("no names"), None);
    for op in [CDI_PLAN_OP, CDI_SPEC_READ_OP] {
        assert_eq!(
            recorder.snapshot_op(&OpName::new(op).unwrap()),
            None,
            "{op}"
        );
    }
}

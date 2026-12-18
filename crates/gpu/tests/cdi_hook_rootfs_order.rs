//! hook が書ける rootfs で走り、その後に rootfs が読み取り専用になる順番の root 前提の結合試験（GPU-8・TASK-131.3）。
//!
//! 順番の約束（D1 案 A）と、hook の時点で書けない rootfs を hook の前に断ること（D2）を、実のマウントで確かめる
//! （docs/design/gpu-rootfs-overlay.md）。core への配線（#5573）が済むまでは試験が `unshare --mount` の下で
//! 自己 bind と `<rootfs>/proc` を組み、pivot 後の `make_root_read_only` の代わりに自己 bind を `remount,bind,ro` する。
//! hook は PoC-14 の 7 件と同じパスへ書く `/bin/sh -c` の stub。本物の `nvidia-cdi-hook` での確認は `cuda_workload.rs`。
//! 実行: `docs/verification/real-machine-tests.md` の `cdi_hook_rootfs_order`。
#![cfg(target_os = "linux")]

#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

// 子の待ちを期限つきにする（期限切れは kill して回収し失敗。REPAIR-5）。
#[path = "../../core/tests/support/reap.rs"]
mod reap;

use std::fs;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use fandhe_container_gpu::cdi_apply::CdiApplyErrorCode;
use fandhe_container_gpu::cdi_apply::hooks::{
    CdiCreateContainerHook, CdiHookState, run_create_container_hooks,
    validate_create_container_hooks, verify_hook_stage,
};
use fandhe_container_gpu::cdi_edits::aggregate_container_edits;
use fandhe_container_gpu::cdi_spec::parse_cdi_spec;

const ENV_INNER: &str = "FANDHE_GPU8_ORDER_INNER";
const EROFS: i32 = 30;
const LIB: &str = "usr/lib/x86_64-linux-gnu";

/// PoC-14 の 7 hook（`nvidia-cdi-hook` の副コマンドの順）に相当する書き込み。`$1` は rootfs。
/// `enable-cuda-compat` は PoC-14 で書き込みが無かったため何も書かない。
const STUBS: [&str; 7] = [
    "mkdir -p usr/lib/x86_64-linux-gnu/gbm usr/lib/x86_64-linux-gnu/nvidia/xorg && ln -s ../libnvidia-allocator.so.1 usr/lib/x86_64-linux-gnu/gbm/nvidia-drm_gbm.so",
    "mkdir -p usr/lib/x86_64-linux-gnu/vdpau && ln -s libcuda.so.1 usr/lib/x86_64-linux-gnu/libcuda.so && ln -s libvdpau_nvidia.so.1 usr/lib/x86_64-linux-gnu/vdpau/libvdpau_nvidia.so",
    "true",
    "mkdir -p run/nvidia-ctk-hook/u1 etc/ld.so.conf.d && echo /usr/lib/x86_64-linux-gnu > etc/ld.so.conf.d/00-nvcr-1.conf && : > etc/ld.so.cache",
    "mkdir -p run/nvidia-ctk-hooku2 && echo 'ModifyDeviceFiles: 0' > run/nvidia-ctk-hooku2/nvct-params",
    "mkdir -p etc/nvidia/nvidia-application-profiles-rc.d && echo '{}' > etc/nvidia/nvidia-application-profiles-rc.d/10-container.conf",
    "mkdir -p dev/dri/by-path && ln -s ../card1 dev/dri/by-path/pci-0000:01:00.0-card",
];

fn is_root() -> bool {
    fs::metadata("/proc/self")
        .map(|m| m.uid() == 0)
        .unwrap_or(false)
}

/// 外側: root を確かめて一時ディレクトリを作り、自分を `unshare --mount` の下で `name` だけ再実行する。
/// 内側（戻り値 `Some`）はそのディレクトリで本体を走らせる。マウントは内側の namespace と共に消えるため、
/// 外側の後始末はマウントを辿らない。
fn reexec_in_mount_ns(name: &str) -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os(ENV_INNER) {
        return Some(PathBuf::from(dir));
    }
    assert!(
        is_root(),
        "this test must run as root (--ignored under sudo)"
    );
    let t = test_root::test_root_at(
        std::env::temp_dir().join(format!("fandhe-gpu8-{}", std::process::id())),
    );
    let st = reap::run_within(
        Command::new("unshare")
            .args(["--mount", "--propagation", "private", "--"])
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", name, "--ignored", "--nocapture"])
            .env(ENV_INNER, &*t),
        reap::reap_within(),
    )
    .unwrap_or_else(|e| panic!("inner {name}: {e}"));
    assert!(st.success(), "inner {name} failed: {st}");
    None
}

fn mount(args: &[&str]) {
    let st = reap::run_within(Command::new("mount").args(args), reap::reap_within())
        .unwrap_or_else(|e| panic!("mount {args:?}: {e}"));
    assert!(st.success(), "mount {args:?} failed: {st}");
}

/// `t` の下に自己 bind と `<rootfs>/proc` を組んだ rootfs（core の `prepare_rootfs` 相当）と、hook の作業ディレクトリを作る。
fn prepare(t: &Path) -> (PathBuf, PathBuf) {
    let rootfs = t.join("rootfs");
    let work = t.join("work");
    for d in [&rootfs, &rootfs.join("proc"), &work] {
        fs::DirBuilder::new().mode(0o700).create(d).unwrap();
    }
    let r = rootfs.to_str().unwrap();
    mount(&["--bind", r, r]);
    mount(&["-t", "proc", "proc", &format!("{r}/proc")]);
    (rootfs, work)
}

/// `/bin/sh -c <body> h <rootfs>` の createContainer hook を、実際の経路（spec の解析 → 集計 → 検証）で作る。
fn hooks(bodies: &[String], rootfs: &Path) -> Vec<CdiCreateContainerHook> {
    let list: Vec<String> = bodies
        .iter()
        .map(|b| {
            let args = ["h", "-c", b.as_str(), "h", rootfs.to_str().unwrap()];
            format!(
                "{{\"hookName\":\"createContainer\",\"path\":\"/bin/sh\",\"args\":{:?}}}",
                args
            )
        })
        .collect();
    let json = format!(
        "{{\"cdiVersion\":\"0.5.0\",\"kind\":\"nvidia.com/gpu\",\"devices\":[{{\"name\":\"all\",\"containerEdits\":{{\"deviceNodes\":[{{\"path\":\"/dev/null\"}}]}}}}],\"containerEdits\":{{\"hooks\":[{}]}}}}",
        list.join(",")
    );
    let spec = parse_cdi_spec(&json).unwrap();
    let agg = aggregate_container_edits(&spec, &["all"]).unwrap();
    validate_create_container_hooks(agg.hooks()).unwrap()
}

fn erofs(r: std::io::Result<()>) -> Option<i32> {
    r.err().and_then(|e| e.raw_os_error())
}

/// GPU-8（D1 案 A）: 書ける自己 bind の上で 7 hook の stub が全件成功し、その後に読み取り専用にすると
/// rootfs への書き込みは `EROFS` になり、hook の書き込みは残っている。
#[test]
#[ignore = "requires root and mount(8) / unshare(1). GPU-8"]
fn gpu8_hooks_write_before_rootfs_becomes_read_only() {
    let Some(t) = reexec_in_mount_ns("gpu8_hooks_write_before_rootfs_becomes_read_only") else {
        return;
    };
    let (rootfs, work) = prepare(&t);
    let stage = verify_hook_stage(&rootfs).expect("hook stage on a writable self-bind");
    let bodies: Vec<String> = STUBS
        .iter()
        .map(|s| format!("set -e; cd \"$1\"; {s}"))
        .collect();
    let state = CdiHookState::new("gpu8", i32::try_from(std::process::id()).unwrap()).unwrap();
    let reports = run_create_container_hooks(&stage, &hooks(&bodies, &rootfs), &state, &work)
        .unwrap_or_else(|e| panic!("hooks failed: {e} stderr={:?}", e.stderr));
    let got: Vec<(usize, i32, &str)> = reports
        .iter()
        .map(|r| (r.index, r.exit_code, r.stderr.as_str()))
        .collect();
    assert_eq!(got, (0..7).map(|i| (i, 0, "")).collect::<Vec<_>>());

    // pivot 後の `make_root_read_only`（`/` への非再帰の MOUNT_ATTR_RDONLY）の代わり。
    mount(&["-o", "remount,bind,ro", rootfs.to_str().unwrap()]);
    let lib = rootfs.join(LIB);
    assert_eq!(
        fs::read_link(lib.join("gbm/nvidia-drm_gbm.so")).unwrap(),
        Path::new("../libnvidia-allocator.so.1")
    );
    assert_eq!(
        fs::read_link(lib.join("libcuda.so")).unwrap(),
        Path::new("libcuda.so.1")
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("etc/ld.so.conf.d/00-nvcr-1.conf")).unwrap(),
        "/usr/lib/x86_64-linux-gnu\n"
    );
    assert_eq!(
        fs::read_to_string(rootfs.join("run/nvidia-ctk-hooku2/nvct-params")).unwrap(),
        "ModifyDeviceFiles: 0\n"
    );
    assert_eq!(
        fs::read_to_string(
            rootfs.join("etc/nvidia/nvidia-application-profiles-rc.d/10-container.conf")
        )
        .unwrap(),
        "{}\n"
    );
    assert_eq!(
        fs::read_link(rootfs.join("dev/dri/by-path/pci-0000:01:00.0-card")).unwrap(),
        Path::new("../card1")
    );
    assert_eq!(erofs(fs::write(lib.join("workload"), b"x")), Some(EROFS));
    assert_eq!(
        erofs(fs::write(rootfs.join("etc/ld.so.cache"), b"x")),
        Some(EROFS)
    );
    assert_eq!(erofs(fs::create_dir(rootfs.join("etc/new"))), Some(EROFS));
    println!("gpu8_hooks_write_before_rootfs_becomes_read_only: ok");
}

/// GPU-8（D2）: hook の時点で自己 bind が読み取り専用なら、証跡の発行も最初の hook の前の再検証も
/// `FailedPrecondition` で断り、hook を 1 件も走らせない。
#[test]
#[ignore = "requires root and mount(8) / unshare(1). GPU-8"]
fn gpu8_read_only_rootfs_is_rejected_before_any_hook() {
    let Some(t) = reexec_in_mount_ns("gpu8_read_only_rootfs_is_rejected_before_any_hook") else {
        return;
    };
    let (rootfs, work) = prepare(&t);
    let stage = verify_hook_stage(&rootfs).expect("hook stage on a writable self-bind");
    mount(&["-o", "remount,bind,ro", rootfs.to_str().unwrap()]);
    let want = (
        CdiApplyErrorCode::FailedPrecondition,
        "rootfs is mounted read-only before hooks".to_string(),
    );
    let err = verify_hook_stage(&rootfs).unwrap_err();
    assert_eq!((err.code(), err.message().to_string()), want);

    // 検査の後に読み取り専用になっても、最初の hook の前の再検証で止まる。
    let marker = t.join("ran");
    let body = format!("echo ran > {}", marker.display());
    let state = CdiHookState::new("gpu8", i32::try_from(std::process::id()).unwrap()).unwrap();
    let err = run_create_container_hooks(&stage, &hooks(&[body], &rootfs), &state, &work)
        .expect_err("hooks must not run on a read-only rootfs");
    assert_eq!(
        (
            err.index,
            err.error.code(),
            err.error.message().to_string(),
            err.completed.len()
        ),
        (0, want.0, want.1, 0)
    );
    assert!(!marker.exists(), "a hook ran on a read-only rootfs");
    println!("gpu8_read_only_rootfs_is_rejected_before_any_hook: ok");
}

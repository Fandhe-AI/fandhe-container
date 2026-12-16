//! hook の前の rootfs の読み取り専用の事前検査の公開 API 結合試験（GPU-8・TASK-131.2）。root 不要・3 OS。
//!
//! 実の読み取り専用マウントは root を要するため、mountinfo の文面を `check_hook_stage_mountinfo` へ注入する
//! （`verify_hook_stage` と最初の hook の前の再検証が同じ関数を通る）。

use fandhe_container_gpu::cdi_apply::CdiApplyErrorCode;
use fandhe_container_gpu::cdi_apply::hooks::check_hook_stage_mountinfo;

const ROOT: &str = "/run/c/rootfs";
const HOST: &str = "20 1 8:1 / / rw - ext4 /dev/sda1 rw";
const PROC: &str = "31 30 0:5 / /run/c/rootfs/proc rw - proc proc rw";

fn check(bind: &str) -> Result<(), (CdiApplyErrorCode, String)> {
    check_hook_stage_mountinfo(ROOT, &[HOST, bind, PROC].join("\n"))
        .map_err(|e| (e.code(), e.message().to_string()))
}

/// GPU-8: 自己 bind のマウント・superblock が rw なら通る。
#[test]
fn gpu8_writable_rootfs_is_accepted() {
    let bind =
        "30 20 8:1 /run/c/rootfs /run/c/rootfs rw,nosuid,relatime - ext4 /dev/sda1 rw,seclabel";
    assert_eq!(check(bind), Ok(()));
}

/// GPU-8: マウント側か superblock 側の `ro` は、hook の前に FailedPrecondition で拒否する。
#[test]
fn gpu8_read_only_rootfs_is_rejected() {
    for bind in [
        "30 20 8:1 /run/c/rootfs /run/c/rootfs ro,relatime - ext4 /dev/sda1 rw",
        "30 20 7:0 / /run/c/rootfs rw,relatime - squashfs /dev/loop0 ro",
    ] {
        assert_eq!(
            check(bind),
            Err((
                CdiApplyErrorCode::FailedPrecondition,
                "rootfs is mounted read-only before hooks".to_string()
            )),
            "{bind}"
        );
    }
}

/// GPU-8: `ro`・`rw` が読めない自己 bind の行は判定不能として FailedPrecondition で拒否する。
#[test]
fn gpu8_undeterminable_rootfs_is_rejected() {
    for bind in [
        "30 20 8:1 /run/c/rootfs /run/c/rootfs rw - ext4 /dev/sda1",
        "30 20 8:1 /run/c/rootfs /run/c/rootfs relatime - ext4 /dev/sda1 rw",
    ] {
        assert_eq!(
            check(bind),
            Err((
                CdiApplyErrorCode::FailedPrecondition,
                "rootfs writability cannot be determined".to_string()
            )),
            "{bind}"
        );
    }
}

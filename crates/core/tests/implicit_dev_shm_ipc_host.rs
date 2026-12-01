//! `--ipc=host` での `mounts[]` の `/dev/shm` の照合の結合試験（OCI-4・SEC-1・#4716）。
//!
//! `parse_config_bytes` で作った config と `LaunchOptions` を、結合試験専用の入口
//! `check_dev_shm_mounts_for_test`（`exec-test-support`）へ渡し、code と message を具体値で照合する。
//! 入口は借用した config と起動オプションだけを受け、状態ルート・launcher・子プロセスを持たない純粋な検査のため、
//! 拒否してもプロセスも状態も残らない（本番の `start` へは fork の前の検証として #4717 で結線する）。
//! 実機権限は不要で 3 OS の既定のテスト集合で動く。

use fandhe_container_core::injected_files::InjectedFileSet;
use fandhe_container_core::oci_runtime::{
    LaunchIpcMode, LaunchOptions, OciConfig, check_dev_shm_mounts_for_test, parse_config_bytes,
};
use fandhe_container_core::tmpfs::TmpfsMountSet;
use fandhe_container_core::traits::ErrorCode;

fn config(mounts: &str) -> OciConfig {
    let json = format!(r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs"}},"mounts":{mounts}}}"#);
    parse_config_bytes(json.as_bytes()).expect("valid config")
}

fn host() -> LaunchOptions {
    LaunchOptions::new(
        TmpfsMountSet::new(),
        InjectedFileSet::new(),
        LaunchIpcMode::Host,
    )
    .expect("host options")
}

fn private_default() -> LaunchOptions {
    let mut t = TmpfsMountSet::new();
    t.ensure_default_dev_shm().expect("default /dev/shm");
    LaunchOptions::new(t, InjectedFileSet::new(), LaunchIpcMode::Private).expect("private options")
}

/// runc の `Example()`・moby の `DefaultLinuxSpec()` と同じ `/dev/shm` の項目（許可表に収まる値）。
const SHM: &str = r#"{"destination":"/dev/shm","type":"tmpfs","source":"shm","options":["nosuid","noexec","nodev","mode=1777","size=65536k"]}"#;
const PROC: &str = r#"{"destination":"/proc","type":"proc","source":"proc"}"#;
const BIND_SHM: &str =
    r#"{"destination":"/dev/shm","type":"bind","source":"/secret-host-shm","options":["rbind"]}"#;

/// OCI-4・SEC-1・#4716: `--ipc=host` で config に `/dev/shm` の tmpfs があれば、位置と固定の英文だけの message で
/// `InvalidArgument` を返す（config の値を含めない）。繰り返しても同じ結果で、起動オプションも変わらない。
#[test]
fn oci4_sec1_4716_ipc_host_rejects_dev_shm_item() {
    let c = config(&format!("[{PROC},{SHM}]"));
    let opts = host();
    for _ in 0..2 {
        let e = check_dev_shm_mounts_for_test(&c, &opts).expect_err("ipc=host with /dev/shm");
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            e.message(),
            "mounts[1]: /dev/shm is not mounted with --ipc=host"
        );
    }
    assert_eq!(opts.ipc(), LaunchIpcMode::Host);
    assert_eq!(opts.tmpfs().mounts().len(), 0);
}

/// OCI-4・SEC-1・#4716: `--ipc=host` でも `/dev/shm` の tmpfs が無ければ従来どおり受ける。bind の `/dev/shm` は
/// 照合の対象外で受ける（#4888）。
#[test]
fn oci4_sec1_4716_ipc_host_without_dev_shm_tmpfs_is_unchanged() {
    assert_eq!(
        check_dev_shm_mounts_for_test(&config("[]"), &host()),
        Ok(())
    );
    assert_eq!(
        check_dev_shm_mounts_for_test(&config(&format!("[{PROC}]")), &host()),
        Ok(())
    );
    assert_eq!(
        check_dev_shm_mounts_for_test(&config(&format!("[{PROC},{BIND_SHM}]")), &host()),
        Ok(())
    );
}

/// OCI-4・SEC-1・#4716: 既定の IPC（private）では、許可表に収まる `/dev/shm` の項目を受ける（退行しない）。
/// 大きさが供給と違えば従来どおり `--shm-size` の経路を案内して拒否する（#4715）。
#[test]
fn oci4_sec1_4716_default_ipc_accepts_dev_shm_item() {
    let opts = private_default();
    assert_eq!(
        check_dev_shm_mounts_for_test(&config(&format!("[{PROC},{SHM}]")), &opts),
        Ok(())
    );
    let big = SHM.replace("size=65536k", "size=131072k");
    let e = check_dev_shm_mounts_for_test(&config(&format!("[{big}]")), &opts)
        .expect_err("size differs");
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    assert_eq!(
        e.message(),
        "mounts[0]: /dev/shm size is controlled by --shm-size and differs from the config"
    );
}

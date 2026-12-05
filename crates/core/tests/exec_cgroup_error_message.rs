//! exec の cgroup 段の失敗が、公開の入口を通って `ExecError` に載る形の結合試験（CORE-3・ERR-4・#4766）。
//!
//! 非公開の `ExecError::from_cgroup` の単体試験（`exec.rs` の `core3_task32_4_*`）と対で、公開の入口
//! `exec_child_cgroup_presence_in`（`exec-test-support`。plugin-cri の消滅確認と同じ実体）に不正な cgroup パスを
//! 渡し、`code`・`stage` が保たれ、message の段名が `CgroupStep::as_str` の語彙（snake_case）で、Debug の
//! CamelCase（`OpenRoot`）を含まないことを具体値で照合する。パスの検証は cgroupfs を開く前に行うため、
//! root・委譲 cgroup は不要で、既定のテスト集合で実行する（Linux 限定。exec モジュールが Linux 限定のため）。

#[cfg(target_os = "linux")]
mod linux {
    use fandhe_container_core::exec::{
        ExecCgroupName, IsolationStage, exec_child_cgroup_presence_in,
    };
    use fandhe_container_core::traits::ErrorCode;

    #[test]
    fn core3_err4_4766_exec_cgroup_failure_names_step_in_snake_case() {
        let name = ExecCgroupName::new("exec-1-0").expect("valid exec cgroup name");
        let cases = [
            ("relative/path", "open_root: cgroup path is not absolute"),
            ("/", "open_root: cgroup path must not be the root cgroup"),
        ];
        for (path, want) in cases {
            let err = exec_child_cgroup_presence_in(path, &name).expect_err(path);
            assert_eq!(err.code, ErrorCode::FailedPrecondition, "{path}");
            assert_eq!(err.stage, IsolationStage::CgroupJoin, "{path}");
            assert_eq!(err.message, want, "{path}");
            assert!(!err.message.contains("OpenRoot"), "{path}: {}", err.message);
            assert!(err.violation.is_none(), "{path}");
        }
    }
}

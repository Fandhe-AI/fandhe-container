//! `delete` による cgroup・状態ファイルの削除の結合試験（CORE-3・OCI-6・TASK-30.3）。
//!
//! 実 `DelegatedCgroup`（`ContainerCgroupRemover` の本番実装）と実 `FileStateStore` を `oci_runtime::delete`
//! へ渡し、delete の後にコンテナ用子 cgroup（`<委譲パス>/fc-<id>@<instance>`）と `state.json` が実ファイルシステム上から
//! 消えていることを具体値で照合する（受入基準 1・2）。レコードには create 時の委譲スコープを記録し
//! （`CreateStateRequest::with_cgroup_scope`）、`state.json` の `cgroupScope` が検出した委譲パスと一致することも
//! 確かめる（delete はこの記録と削除側のスコープが一致するときだけ cgroup を削除・不存在確認する）。
//! cgroup は記録された instance を含む名前（`fc-<id>@<instance>`）で作る。
//! 続けて、別の主体（systemd によるスコープの回収など）の `rmdir` と競わせても削除が成功することを確かめる（#5993）。
//!
//! # 実機前提テストとしての分離
//! 一時領域は `support/scratch_root.rs` の `ScratchDir` の子に作る（#3026・tmpfiles の flock 走査から守るため）。
//! 非特権ユーザーに委譲された cgroup v2 サブツリーが必要で、GitHub ホステッド runner では保証できない
//! ため `#[ignore]` で既定のテスト集合から分離する（AGENTS.md「実機前提テスト」・ci.md）。
//! 自プロセスを cgroup 間で移動するため、1 ファイル 1 テストにする。`cargo` を経由せず、
//! ビルド済みのテストバイナリを委譲スコープの中で直接実行する（root 不要）:
//!
//! ```text
//! cargo test -p fandhe-container-core --test cgroup_delete --no-run
//! systemd-run --user --scope -p Delegate=yes <target/debug/deps/cgroup_delete-XXXX> --ignored
//! ```

// 前提欠如を `PRECONDITION FAILED` の 1 行目で失敗させる共有部品（#2888・#2956・REPAIR-12）。
#[cfg(target_os = "linux")]
#[path = "support/precondition.rs"]
mod precondition;

// 一時領域の親を tmpfiles の flock 走査から守る共有部品（#3026・CORE-5・REPAIR-12）。
#[cfg(target_os = "linux")]
#[path = "support/scratch_root.rs"]
mod scratch_root;

#[cfg(target_os = "linux")]
mod linux {
    /// REPAIR-12・#2956: 前提欠如の分類（`precondition`）の自己照合。既定のテスト集合で常に走る。
    /// 純粋計算でプロセスを cgroup 間で移さないため、1 ファイル 1 テストの規約（自プロセスを移す
    /// 試験向け）の対象外。実機の実行は `--ignored` のため本番の試験と同時には走らない。
    #[test]
    fn repair12_precondition_self_check() {
        crate::precondition::self_check();
    }

    use fandhe_container_core::cgroups::{CgroupName, DelegatedCgroup};
    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::oci_runtime::{ContainerCgroupRemover, delete};
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, DeleteRequest, ErrorCode, StateRevision,
        StateStore,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};
    use std::sync::Barrier;

    /// CORE-3・OCI-6（受入基準 1・2）: delete の後、`fc-<id>@<instance>` と `state.json` が消え、2 回目は `NotFound`。
    #[test]
    #[ignore = "requires a delegated cgroup v2 subtree (systemd-run --user --scope -p Delegate=yes)"]
    fn oci6_task30_3_delete_removes_cgroup_and_state_file() {
        let delegated = crate::precondition::delegated_cgroup();
        let parent = PathBuf::from("/sys/fs/cgroup").join(delegated.path().trim_start_matches('/'));

        let id = ContainerId::new(format!("d{}", std::process::id())).expect("id");

        // tmpfiles の flock 走査から守る保護済みの親（#3026）。状態ルートは必ずその子に作り、関数の最後まで保持する。
        let scratch = crate::scratch_root::ScratchDir::new(
            "fandhe-cgroup-delete",
            std::time::Duration::from_secs(10),
        );
        let root_dir = scratch
            .path()
            .join(format!("fandhe-cgroup-delete-{}", id.as_str()));
        fs::create_dir_all(&root_dir).expect("create state root");
        fs::set_permissions(&root_dir, fs::Permissions::from_mode(0o700)).expect("chmod 0700");
        let store = FileStateStore::open(StateRoot::from_override(root_dir.clone()).expect("root"))
            .expect("open store");
        // 本番 launcher の契約どおり、cgroup を作る前にスコープを記録し、返された instance の名前で作る。
        let record = store
            .create(
                &CreateStateRequest::new(
                    ContainerStatus::stopped(id.clone(), Some(0)),
                    root_dir.join("bundle"),
                )
                .expect("req")
                .with_cgroup_scope(delegated.scope().expect("scope")),
            )
            .expect("create record");
        let instance = record.cgroup().expect("placement").instance();
        let name = CgroupName::for_instance(&id, instance).expect("name");
        assert_eq!(
            name.as_str(),
            format!("fc-{}@{}", id.as_str(), instance.value())
        );
        let (_child, _proof) = delegated.prepare(&name).expect("prepare");
        let cgroup_dir = parent.join(name.as_str());
        assert!(cgroup_dir.is_dir());

        let state_json = root_dir.join(id.as_str()).join("state.json");
        assert!(state_json.is_file());
        let state: serde_json::Value =
            serde_json::from_slice(&fs::read(&state_json).expect("read state.json"))
                .expect("parse state.json");
        assert_eq!(state["cgroupScope"], delegated.path());
        assert_eq!(state["cgroupInstance"], instance.value());

        let rec = OpRecorder::new();
        delete(&store, &rec, &delegated, &DeleteRequest::new(id.clone())).expect("delete");

        assert!(
            !cgroup_dir.exists(),
            "cgroup {} remains",
            cgroup_dir.display()
        );
        assert!(!state_json.exists());
        assert!(!root_dir.join(id.as_str()).exists());

        let err = delete(&store, &rec, &delegated, &DeleteRequest::new(id.clone()))
            .expect_err("second delete");
        assert_eq!(err.code(), ErrorCode::NotFound);

        removal_racing_with_rmdir_succeeds(&delegated, &id, instance, &cgroup_dir);

        let _ = fs::remove_dir_all(&root_dir);
    }

    /// 競わせる回数。base では数十回に 1 回以上失敗するため、取りこぼさない回数にする。
    const RACE_ROUNDS: usize = 2_000;

    /// OCI-6・#5993: 別の主体がコンテナ cgroup を子（`exec-*`）から順に消している最中の削除は、どこで重なっても成功し、
    /// cgroup は残らない。
    fn removal_racing_with_rmdir_succeeds(
        delegated: &DelegatedCgroup,
        id: &ContainerId,
        instance: StateRevision,
        cgroup_dir: &Path,
    ) {
        let exec_dir = cgroup_dir.join("exec-1-1");
        let failures: Vec<_> = (0..RACE_ROUNDS)
            .filter_map(|round| {
                fs::create_dir(cgroup_dir).expect("mkdir container cgroup");
                if round % 2 == 0 {
                    fs::create_dir(&exec_dir).expect("mkdir exec child cgroup");
                }
                let start = Barrier::new(2);
                let removed = std::thread::scope(|s| {
                    s.spawn(|| {
                        start.wait();
                        // delete が先に消していれば失敗してよい。
                        let _ = fs::remove_dir(&exec_dir);
                        let _ = fs::remove_dir(cgroup_dir);
                    });
                    start.wait();
                    delegated.remove(id, instance)
                });
                assert!(!cgroup_dir.exists(), "cgroup remains at round {round}");
                removed.err().map(|e| (round, e))
            })
            .collect();
        assert!(
            failures.is_empty(),
            "{} of {RACE_ROUNDS} removals failed; first: {:?}",
            failures.len(),
            failures.first()
        );
    }
}

//! `volume rm` コマンド本体（named volume を中身ごと消す。CRI-7・SEC-5・CLI-1・ERR-1・#5921）。
//!
//! 削除の本体（使用中の拒否・退避の rename・期限・消し残しの回収）は core の `FileVolumeStore::remove` が担い、CLI は
//! 名前の検証・OS と権限モデルの判定・消し方の選択だけを行う。成功時は何も出さない。
//!
//! - スレッド: subuid 所有のファイルは user namespace の子が消し、core はその fork を単一スレッドのプロセスからしか
//!   行わない（SEC-5）。作るスレッドは状態ストアを開く期限つきの作業スレッド（`store_open`）だけで、これはスレッド数が
//!   1 に戻ってから返る（戻らなければ `TIMEOUT`）。削除は core の期限で止まる（REPAIR-5）
//! - 権限（SEC-1）: 消せるのは、呼び出し元の uid と、`/etc/subuid`・`/etc/subgid` がその uid に割り当てた範囲の所有物
//!   だけ。本バイナリを setuid / setgid・file capability つきで導入しない前提
//! - 未実装（REPAIR-3）: `ls`・使用中でも消す指定・rootful の導入・Linux 以外の置き場（#5922）

use fandhe_container_core::traits::{ErrorCode, VolumeName};

use super::CliExit;
use super::args::{GlobalArgs, VolumeArgs};
use crate::error::CliError;

const MSG_INVALID: &str = "invalid volume name";
#[cfg(not(target_os = "linux"))]
const MSG_UNSUPPORTED_OS: &str = "volume commands are not supported on this platform yet";

/// 本番入口。名前の検証（`@` で始まる管理用の項目・パス区切りを含む名前を断る）は、OS の判定と副作用より前に行う。
pub(super) fn run_volume(global: &GlobalArgs, args: &VolumeArgs) -> CliExit {
    let VolumeArgs::Rm(name) = args;
    let Ok(name) = VolumeName::new(name.as_str()) else {
        return CliExit::Error(CliError::new(ErrorCode::InvalidArgument, MSG_INVALID));
    };
    #[cfg(target_os = "linux")]
    {
        linux::run(global, &name)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (global, name);
        CliExit::Error(CliError::new(ErrorCode::Unimplemented, MSG_UNSUPPORTED_OS))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::sync::Arc;

    use fandhe_container_core::exec::IsolationPrivilege;
    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::oci_runtime::{ImageRootfsPrivilege, SubordinateIdSource};
    use fandhe_container_core::traits::{
        ErrorCode, TraitError, VolumeName, VolumeProvider as _, VolumeRemoveRequest,
    };
    use fandhe_container_core::volume_store::{FileVolumeStore, VolumeRoot};
    use fandhe_container_supervisor::start_entry::resolve_self_launch_privilege;

    use super::super::CliExit;
    use super::super::args::GlobalArgs;
    use super::super::create_start::{OP_LOG_ENV, export_ops, open_store};
    use super::super::install_privilege::{InstallPrivilege, resolve_install_privilege};
    use super::super::list_logs::store_open_failure;
    use crate::error::CliError;

    const MSG_ROOTFUL: &str = "named volumes on rootful installations are not supported yet";
    const MSG_NOT_FOUND: &str = "volume not found";
    const MSG_UNRESOLVED: &str = "the id mapping of this installation cannot be resolved";

    /// 置き場と権限を本番の解決で決めて消す。core が記録した計測を出す（REPAIR-4）。
    pub(super) fn run(global: &GlobalArgs, name: &VolumeName) -> CliExit {
        let recorder = Arc::new(OpRecorder::new());
        let exit = remove(
            global,
            name,
            VolumeRoot::resolve_default(),
            &recorder,
            resolve_install_privilege,
            removal_privilege,
        );
        export_ops(&recorder, std::env::var_os(OP_LOG_ENV).as_deref());
        exit
    }

    /// 消し方を `start` と同じ解決で選ぶ（範囲写像なら user namespace の子、単一 uid なら自プロセス。SEC-5）。
    fn removal_privilege() -> Result<ImageRootfsPrivilege, TraitError> {
        removal_for(resolve_self_launch_privilege()?)
    }

    /// 権限モデルと写像の入力元の組を消し方へ写す。
    ///
    /// 範囲写像と単一 uid のほかの組は、消さずに `FAILED_PRECONDITION`。自プロセスで始めると、subuid 所有の中身を
    /// 退避先に残したまま名前だけ失う。
    fn removal_for(
        resolved: (IsolationPrivilege, Option<SubordinateIdSource>),
    ) -> Result<ImageRootfsPrivilege, TraitError> {
        match resolved {
            (IsolationPrivilege::RootlessSubordinateIds, Some(source)) => {
                Ok(ImageRootfsPrivilege::SubordinateIds(source))
            }
            (IsolationPrivilege::RootlessSingleId, _) => Ok(ImageRootfsPrivilege::HostEffectiveIds),
            _ => Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                MSG_UNRESOLVED,
            )),
        }
    }

    fn fail(e: &TraitError) -> CliExit {
        CliExit::Error(CliError::new(e.code(), e.message()))
    }

    /// ボリュームを 1 つ消す本体（置き場と 2 つの解決を差し替えられる）。
    ///
    /// - 判定順: 権限モデル（rootful は `UNIMPLEMENTED`）→ 管理ルートの有無 → 消し方 → 状態ストア → core の削除。
    ///   消し方が決まるまで何も作らず、何も変えない
    /// - 管理ルートが無ければ、作らずに `NOT_FOUND`
    /// - エラー: core のコードと固定文言をそのまま返す（使用中は `FAILED_PRECONDITION`、無い名前は `NOT_FOUND`）
    fn remove(
        global: &GlobalArgs,
        name: &VolumeName,
        root: Result<VolumeRoot, TraitError>,
        recorder: &Arc<OpRecorder>,
        privilege: impl FnOnce() -> Result<InstallPrivilege, TraitError>,
        removal: impl FnOnce() -> Result<ImageRootfsPrivilege, TraitError>,
    ) -> CliExit {
        match privilege() {
            Ok(InstallPrivilege::Rootless) => {}
            Ok(_) => return CliExit::Error(CliError::new(ErrorCode::Unimplemented, MSG_ROOTFUL)),
            Err(e) => return fail(&e),
        }
        let root = match root {
            Ok(r) => r,
            Err(e) => return fail(&e),
        };
        if matches!(root.path().symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            return CliExit::Error(CliError::new(ErrorCode::NotFound, MSG_NOT_FOUND));
        }
        let removal = match removal() {
            Ok(p) => p,
            Err(e) => return fail(&e),
        };
        let state = match open_store(global) {
            Ok(s) => s,
            Err(e) => return store_open_failure(&e),
        };
        let removed = FileVolumeStore::open(&root, &state, Arc::clone(recorder)).and_then(|s| {
            s.with_removal_privilege(removal)
                .remove(&VolumeRemoveRequest::new(name.clone()))
        });
        match removed {
            Ok(_) => CliExit::Success,
            Err(e) => fail(&e),
        }
    }

    #[cfg(test)]
    mod tests {
        use std::cell::Cell;
        use std::path::PathBuf;

        use fandhe_container_core::observability::OpName;
        use fandhe_container_core::traits::{
            AccessMode, ContainerId, GuestPath, VolumeAttachRequest, VolumeCreateRequest,
            VolumeSource,
        };

        use super::*;

        struct Scratch(PathBuf);

        impl Scratch {
            fn new(tag: &str) -> Self {
                use std::os::unix::fs::PermissionsExt as _;
                let dir =
                    std::env::temp_dir().join(format!("fc-vol-rm-{tag}-{}", std::process::id()));
                std::fs::create_dir(&dir).expect("mkdir");
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                    .expect("chmod");
                Self(std::fs::canonicalize(dir).expect("canonicalize"))
            }

            fn global(&self) -> GlobalArgs {
                self.global_at("state")
            }

            fn global_at(&self, state: &str) -> GlobalArgs {
                GlobalArgs {
                    root: Some(self.0.join(state)),
                    ..GlobalArgs::default()
                }
            }

            fn root(&self) -> VolumeRoot {
                VolumeRoot::from_path(&self.0.join("volumes")).expect("root")
            }

            /// 中身を 1 つ持つボリュームを作り、そのファイルのパスを返す。
            fn volume(&self, name: &str) -> (FileVolumeStore, PathBuf) {
                let state = open_store(&self.global()).expect("state");
                let store = FileVolumeStore::open(&self.root(), &state, Arc::default());
                let store = store.expect("store");
                let name = VolumeName::new(name).expect("name");
                store
                    .create(&VolumeCreateRequest::new(name.clone()))
                    .expect("create");
                let file = store.data_path(&name).expect("data").join("kept");
                std::fs::write(&file, "user data").expect("write");
                (store, file)
            }

            /// rootless・自プロセスの資格で消し、終了コード・コード・文言を返す。
            fn rm(&self, name: &str, recorder: &Arc<OpRecorder>) -> (u8, Option<&'static str>) {
                let exit = remove(
                    &self.global(),
                    &VolumeName::new(name).expect("name"),
                    Ok(self.root()),
                    recorder,
                    || Ok(InstallPrivilege::Rootless),
                    || Ok(ImageRootfsPrivilege::HostEffectiveIds),
                );
                (exit.exit_code(), exit.code())
            }
        }

        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }

        fn stderr_of(exit: &CliExit) -> String {
            let mut v = Vec::new();
            exit.write_stderr(&mut v).expect("write");
            String::from_utf8(v).expect("utf8")
        }

        fn json(code: &str, msg: &str) -> String {
            format!(
                "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{code}\",\"message\":\"{msg}\"}}\n"
            )
        }

        /// CRI-7・REPAIR-4・#5921: 使っていないボリュームを中身ごと消し、計測に残す。2 回目は `NOT_FOUND`。
        #[test]
        fn cri7_repair4_5921_rm_removes_an_unattached_volume() {
            let dir = Scratch::new("unattached");
            let (_, file) = dir.volume("shop.db");
            let (_, other) = dir.volume("shop.log");
            let recorder = Arc::new(OpRecorder::new());
            assert_eq!(dir.rm("shop.db", &recorder), (0, None));
            let mut names: Vec<_> = std::fs::read_dir(dir.0.join("volumes"))
                .expect("ls")
                .map(|e| e.expect("entry").file_name())
                .collect();
            names.sort();
            assert_eq!(names, ["@lock", "shop.log"]);
            assert_eq!(std::fs::read(&other).expect("other"), b"user data");
            assert!(!file.exists());
            assert_eq!(dir.rm("shop.db", &recorder), (3, Some("NOT_FOUND")));
            let stats = recorder.snapshot_op(&OpName::new("volume_remove").expect("op"));
            let stats = stats.expect("stats");
            assert_eq!((stats.success(), stats.failure()), (1, 1));
        }

        /// CRI-7・ERR-1・#5921: attach の記録があるボリュームは消さずに `FAILED_PRECONDITION`。記録を外せば消せる。
        #[test]
        fn cri7_err1_5921_rm_refuses_an_attached_volume() {
            let dir = Scratch::new("attached");
            let (store, file) = dir.volume("shop.db");
            let id = ContainerId::new("shop-web").expect("id");
            let name = VolumeName::new("shop.db").expect("name");
            store
                .attach(&VolumeAttachRequest::new(
                    id.clone(),
                    VolumeSource::named(name.clone()),
                    GuestPath::new("/data").expect("path"),
                    AccessMode::ReadWrite,
                ))
                .expect("attach");
            let exit = remove(
                &dir.global(),
                &name,
                Ok(dir.root()),
                &Arc::default(),
                || Ok(InstallPrivilege::Rootless),
                || Ok(ImageRootfsPrivilege::HostEffectiveIds),
            );
            assert_eq!(exit.exit_code(), 5);
            assert_eq!(
                stderr_of(&exit),
                json("FAILED_PRECONDITION", "volume is still attached")
            );
            assert_eq!(std::fs::read(&file).expect("kept"), b"user data");
            store.detach_container(&id).expect("detach");
            assert_eq!(dir.rm("shop.db", &Arc::default()), (0, None));
            assert!(!file.exists());
        }

        /// SEC-5・CLI-1・#5921: rootful・権限や消し方を決められない・管理ルートが無いときは、何も作らず何も消さない。
        #[test]
        fn sec5_cli1_5921_rm_is_refused_before_any_side_effect() {
            let dir = Scratch::new("refused");
            let name = VolumeName::new("shop.db").expect("name");
            let denied = || {
                TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "process status is unreadable",
                )
            };
            let removal_asked = Cell::new(0);
            let run = |privilege: Result<InstallPrivilege, TraitError>, removal_ok: bool| {
                let exit = remove(
                    &dir.global_at("unopened"),
                    &name,
                    Ok(dir.root()),
                    &Arc::default(),
                    || privilege,
                    || {
                        removal_asked.set(removal_asked.get() + 1);
                        if removal_ok {
                            Ok(ImageRootfsPrivilege::HostEffectiveIds)
                        } else {
                            Err(denied())
                        }
                    },
                );
                (exit.exit_code(), stderr_of(&exit))
            };
            // 管理ルートが無い: 状態ルートも管理ルートも作らない。
            assert_eq!(
                run(Ok(InstallPrivilege::Rootless), true),
                (3, json("NOT_FOUND", "volume not found"))
            );
            assert_eq!(removal_asked.get(), 0);
            assert_eq!(std::fs::read_dir(&dir.0).expect("ls").count(), 0);

            let (_, file) = dir.volume("shop.db");
            let rootful = "named volumes on rootful installations are not supported yet";
            for (privilege, removal_ok, exit, code, message, asked) in [
                (
                    Ok(InstallPrivilege::Rootful),
                    true,
                    8,
                    "UNIMPLEMENTED",
                    rootful,
                    0,
                ),
                (
                    Ok(InstallPrivilege::Unavailable),
                    true,
                    8,
                    "UNIMPLEMENTED",
                    rootful,
                    0,
                ),
                (
                    Err(denied()),
                    true,
                    5,
                    "FAILED_PRECONDITION",
                    "process status is unreadable",
                    0,
                ),
                (
                    Ok(InstallPrivilege::Rootless),
                    false,
                    5,
                    "FAILED_PRECONDITION",
                    "process status is unreadable",
                    1,
                ),
            ] {
                assert_eq!(run(privilege, removal_ok), (exit, json(code, message)));
                assert_eq!(removal_asked.get(), asked);
                assert_eq!(std::fs::read(&file).expect("kept"), b"user data");
                assert!(!dir.0.join("unopened").exists());
            }
        }

        /// SEC-5・#5921: 消し方は core の削除へ渡る。範囲写像の削除は、複数スレッドの試験プロセスからは名前を外す前に断られる。
        #[test]
        fn sec5_5921_rm_passes_the_removal_privilege_to_core() {
            let dir = Scratch::new("privilege");
            let (_, file) = dir.volume("shop.db");
            // 試験の枠組みによらず 2 本以上にする（送信側を持つ間、相手のスレッドは終わらない）。
            let (hold, wait) = std::sync::mpsc::channel::<()>();
            let other = std::thread::spawn(move || wait.recv().is_err());
            let exit = remove(
                &dir.global(),
                &VolumeName::new("shop.db").expect("name"),
                Ok(dir.root()),
                &Arc::default(),
                || Ok(InstallPrivilege::Rootless),
                || removal_for((IsolationPrivilege::RootlessSubordinateIds, ids())),
            );
            drop(hold);
            assert!(other.join().expect("join"));
            let message =
                "removing a volume with subordinate ids requires a single-threaded process";
            assert_eq!(exit.exit_code(), 5);
            assert_eq!(stderr_of(&exit), json("FAILED_PRECONDITION", message));
            assert_eq!(std::fs::read(&file).expect("kept"), b"user data");
        }

        fn ids() -> Option<SubordinateIdSource> {
            Some(SubordinateIdSource::system(None).expect("ids"))
        }

        /// SEC-5・#5921: 範囲写像は user namespace の子、単一 uid は自プロセスで消す。ほかの組は消し方を決めずに断る。
        #[test]
        fn sec5_5921_removal_follows_the_launch_privilege() {
            let kind = |privilege, source| match removal_for((privilege, source)) {
                Ok(ImageRootfsPrivilege::SubordinateIds(_)) => "userns",
                Ok(ImageRootfsPrivilege::HostEffectiveIds) => "self",
                Ok(_) => "other",
                Err(e) => {
                    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
                    assert_eq!(e.message(), MSG_UNRESOLVED);
                    "refused"
                }
            };
            for (privilege, source, expected) in [
                (IsolationPrivilege::RootlessSubordinateIds, ids(), "userns"),
                (IsolationPrivilege::RootlessSubordinateIds, None, "refused"),
                (IsolationPrivilege::RootlessSingleId, None, "self"),
                (IsolationPrivilege::RootlessSingleId, ids(), "self"),
                (IsolationPrivilege::RootfulHostRoot, None, "refused"),
                (IsolationPrivilege::RootfulHostRoot, ids(), "refused"),
            ] {
                assert_eq!(kind(privilege, source), expected, "{privilege:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stderr_of(exit: &CliExit) -> String {
        let mut v = Vec::new();
        exit.write_stderr(&mut v).expect("write");
        String::from_utf8(v).expect("utf8")
    }

    /// CLI-1・SEC-1・#5921: 管理用の項目（`@` 始まり）やパスを指す名前は、OS によらず何も開く前に `INVALID_ARGUMENT`。
    #[test]
    fn cli1_sec1_5921_invalid_names_are_rejected_first() {
        // 状態ルートに使えない相対パス。開こうとすれば別のエラーになる。
        let global = GlobalArgs {
            root: Some("relative".into()),
            ..GlobalArgs::default()
        };
        for name in ["", ".", "..", "a/b", "../a", "@trash-1", "@lock", "a b"] {
            let exit = run_volume(&global, &VolumeArgs::Rm(name.to_owned()));
            assert_eq!(exit.exit_code(), 2, "{name:?}");
            assert_eq!(
                stderr_of(&exit),
                "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"INVALID_ARGUMENT\",\"message\":\"invalid volume name\"}\n",
                "{name:?}"
            );
        }
    }

    /// CLI-1・REPAIR-3・#5921: Linux 以外は、正しい名前でも `UNIMPLEMENTED`（置き場が未定。#5922）。
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn cli1_repair3_5921_other_platforms_are_unimplemented() {
        let exit = run_volume(
            &GlobalArgs::default(),
            &VolumeArgs::Rm("shop.db".to_owned()),
        );
        assert_eq!(exit.exit_code(), 8);
        assert_eq!(
            stderr_of(&exit),
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"UNIMPLEMENTED\",\"message\":\"volume commands are not supported on this platform yet\"}\n"
        );
    }
}

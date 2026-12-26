//! `up` / `down` の named volume の結線（STACK-8・CRI-7・SEC-1・TASK-155・MS-12・#4950）。
//!
//! stack の `plan_volumes` が決めた計画を、(1) 副作用の前に bind mount として検査し（[`bind_all`]）、(2) プロジェクトの
//! ロックの中でボリュームの作成と attach を行って実体のパスを埋める（[`provision`]）。`bundle` が `config.json` の
//! `mounts` に書く。`down` はコンテナを消した後に [`detach`] で記録だけを外し、ボリュームは残す。
//!
//! 起動に失敗しても attach の記録は外さない（作成済みのコンテナが残り、外すと使用中のボリュームを消せてしまう）。
//! 残った記録は次の [`provision`] か `down` が外す。

use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use std::sync::Arc;

use fandhe_container_core::observability::OpRecorder;
use fandhe_container_core::oci_runtime::{
    BindMountError, BindMountSet, BindMountSpec, DevBindSourceKind, dev_bind_allowlist_kind,
    parse_config_bytes,
};
use fandhe_container_core::state_store::FileStateStore;
use fandhe_container_core::tmpfs::{DEV_SHM_PATH, TmpfsMountSet};
use fandhe_container_core::traits::{
    AccessMode, ContainerId, ErrorCode, GuestPath, TraitError, VolumeAttachRequest,
    VolumeCreateRequest, VolumeName, VolumeProvider as _, VolumeSource,
};
use fandhe_container_core::volume_store::{FileVolumeStore, VolumeRoot};
use fandhe_container_stack::cli::up::{
    ProjectName, ServiceContainerId, VolumePlan, VolumePlanError, plan_volumes,
};
use fandhe_container_stack::schema::{Service, Volume};
use fandhe_container_supervisor::container_options::document::ContainerOptionsDocument;

use super::super::install_privilege::InstallPrivilege;
use super::bundle::{bounded_io, config_json};
use super::prepare::Prepared;
use super::run::{PREPARE_TIMEOUT, display_name, name_pair};
use crate::error::CliError;

/// サービスの 1 つのボリュームの bind mount。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct VolumeBind {
    volume: VolumeName,
    /// ホスト側の実体。[`provision`] までは、検査に使う見込みのパス。
    pub(super) source: String,
    pub(super) destination: GuestPath,
    pub(super) read_only: bool,
}

/// [`utf8`] の `subject`: ボリュームの管理ルート。
const VOLUME_ROOT: &str = "volume root";

fn from_trait(e: &TraitError) -> CliError {
    CliError::new(e.code(), format!("{} (volumes)", e.message()))
}

/// ホストのパスを文字列にする。UTF-8 でなければ `FAILED_PRECONDITION` で、`message` は直す場所（`subject`）を指す。
fn utf8(path: &Path, subject: &'static str) -> Result<String, CliError> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        CliError::new(
            ErrorCode::FailedPrecondition,
            format!("the {subject} path is not valid UTF-8 (volumes)"),
        )
    })
}

/// サービスの `volumes` を計画する。失敗の `message` には、該当するサービス名・ボリューム名を無害化して添える。
pub(in crate::commands) fn plan(
    project: &ProjectName,
    services: &BTreeMap<String, Service>,
    volumes: &BTreeMap<String, Volume>,
) -> Result<VolumePlan, CliError> {
    plan_volumes(project, services, volumes).map_err(|e| {
        let code = ErrorCode::from_name(e.code()).unwrap_or(ErrorCode::Internal);
        let subject = match &e {
            VolumePlanError::InvalidEntry { service: name }
            | VolumePlanError::UnsupportedEntry { service: name }
            | VolumePlanError::TooManyVolumes { service: name }
            | VolumePlanError::InvalidName { volume: name }
            | VolumePlanError::UnsupportedVolume { volume: name } => display_name(name),
            VolumePlanError::NotDefined { service, volume } => name_pair(service, volume),
            // 名前を運ばない失敗（長すぎる値）。
            _ => return CliError::new(code, e.message()),
        };
        CliError::new(code, format!("{}: {subject}", e.message()))
    })
}

/// 計画を `prepared` の bind mount へ写し、`start` が後で断る組（予約先・重複・入れ子・状態ルートや tmpfs との重なり）を先に断る。
///
/// - 副作用は無い。失敗の `message` には、該当するサービス名を無害化して添える
/// - rootful は `UNIMPLEMENTED`（置き場は rootless の利用者ごとにしか決めていない。SEC-5）
/// - 戻り値は管理ルートで、ボリュームを使うサービスが無ければ `None`（管理ルートに触れない）。
pub(super) fn bind_all(
    plan: &VolumePlan,
    prepared: &mut BTreeMap<String, Prepared>,
    state_root: &Path,
    privilege: impl FnOnce() -> Result<InstallPrivilege, TraitError>,
) -> Result<Option<VolumeRoot>, CliError> {
    if plan.required().next().is_none() {
        return Ok(None);
    }
    if privilege().map_err(|e| from_trait(&e))? != InstallPrivilege::Rootless {
        return Err(CliError::new(
            ErrorCode::Unimplemented,
            "named volumes on rootful installations are not supported yet (volumes)",
        ));
    }
    let root = VolumeRoot::resolve_default().map_err(|e| from_trait(&e))?;
    for (service, p) in prepared {
        bind_service(plan, service, p, &root, state_root).map_err(|e| {
            let message = format!("{}: {}", e.message(), display_name(service));
            CliError::new(e.code(), message)
        })?;
    }
    Ok(Some(root))
}

fn bind_service(
    plan: &VolumePlan,
    service: &str,
    p: &mut Prepared,
    root: &VolumeRoot,
    state_root: &Path,
) -> Result<(), CliError> {
    for m in plan.mounts_for(service) {
        let volume = VolumeName::new(m.volume()).map_err(|e| from_trait(&e))?;
        p.volumes.push(VolumeBind {
            source: utf8(
                &root.path().join(volume.as_str()).join("_data"),
                VOLUME_ROOT,
            )?,
            volume,
            destination: GuestPath::new(m.destination()).map_err(|e| from_trait(&e))?,
            read_only: m.read_only(),
        });
    }
    check_binds(p, state_root)
}

/// 起動時に載る tmpfs（`tmpfs`・`shm_size`・既定の `/dev/shm`）。core の launcher と同じく、`binds` が `/dev/shm` を
/// 受けるときは既定の `/dev/shm` を除く。
fn tmpfs_set(p: &Prepared, binds: &BindMountSet) -> Result<TmpfsMountSet, TraitError> {
    let (shm_size, tmpfs) = (p.spec.shm_size.clone(), p.spec.tmpfs.clone());
    let set = ContainerOptionsDocument::new(vec![], vec![], None, shm_size, tmpfs)?
        .to_container_options()?
        .tmpfs_set()?;
    let on_shm = |m: &BindMountSpec| m.destination().as_str() == DEV_SHM_PATH;
    if binds.mounts().iter().any(on_shm) {
        set.without_default_dev_shm_lenient()
    } else {
        Ok(set)
    }
}

/// 合成した `config.json` の `mounts` を、core の `start` と同じ検査に通す。
fn check_binds(p: &Prepared, state_root: &Path) -> Result<(), CliError> {
    let config = parse_config_bytes(config_json(p).as_bytes()).map_err(|_| {
        CliError::new(
            ErrorCode::InvalidArgument,
            "the volume mounts were rejected by config validation (volumes)",
        )
    })?;
    let state_root = utf8(state_root, "state root")?;
    let rejected =
        |e: BindMountError| CliError::new(e.code(), format!("{} (volumes)", e.message()));
    let set = BindMountSet::from_mounts(config.mounts()).map_err(rejected)?;
    let tmpfs = tmpfs_set(p, &set).map_err(|e| from_trait(&e))?;
    set.check_against_protected_trees(&[&state_root])
        .and_then(|()| set.check_against_tmpfs(&tmpfs))
        .map_err(rejected)?;
    // ボリュームの実体はディレクトリなので、通常ファイルを要る宛先には載らない。
    let file = |d| dev_bind_allowlist_kind(d) == Some(DevBindSourceKind::RegularFile);
    if set.mounts().iter().any(|m| file(m.destination().as_str())) {
        return Err(CliError::new(
            ErrorCode::InvalidArgument,
            "a volume cannot be mounted on /dev/termination-log (volumes)",
        ));
    }
    Ok(())
}

/// ボリュームを用意してコンテナへ attach し、`prepared` の source を実体のパスにする。
///
/// - 前提: プロジェクトのロックを持ち、`prepared` のどのコンテナにも状態の記録が無いことを確かめた後に呼ぶ
///   （前回の残りの attach の記録を外すため）
/// - 別のホストで付けた記録か、確かめられない記録があれば、そのコンテナの記録を何も変えずに `FAILED_PRECONDITION`（SEC-1・#5966）
/// - 既にあるボリュームはそのまま使う。途中で失敗しても、作ったボリュームと記録は残す
/// - 期限: [`PREPARE_TIMEOUT`]（REPAIR-5）
pub(super) fn provision(
    root: VolumeRoot,
    prepared: &mut BTreeMap<String, Prepared>,
    state: &Arc<FileStateStore>,
    recorder: &Arc<OpRecorder>,
) -> Result<(), CliError> {
    let (state, recorder) = (Arc::clone(state), Arc::clone(recorder));
    let mut targets: Vec<(ServiceContainerId, Vec<VolumeBind>)> = prepared
        .values()
        .map(|p| (p.id.clone(), p.volumes.clone()))
        .collect();
    let targets = bounded_io(PREPARE_TIMEOUT, move || {
        let store =
            FileVolumeStore::open(&root, state.as_ref(), recorder).map_err(|e| from_trait(&e))?;
        for (id, binds) in &mut targets {
            let id = ContainerId::new(id.as_str()).map_err(|e| from_trait(&e))?;
            store.detach_container(&id).map_err(|e| {
                let e = from_trait(&e);
                let message = format!("{}: {}", e.message(), display_name(id.as_str()));
                CliError::new(e.code(), message)
            })?;
            for bind in binds {
                attach(&store, &id, bind)?;
            }
        }
        Ok(targets)
    })?;
    for (p, (_, binds)) in prepared.values_mut().zip(targets) {
        p.volumes = binds;
    }
    Ok(())
}

fn attach(
    store: &FileVolumeStore,
    id: &ContainerId,
    bind: &mut VolumeBind,
) -> Result<(), CliError> {
    match store.create(&VolumeCreateRequest::new(bind.volume.clone())) {
        Err(e) if e.code() != ErrorCode::AlreadyExists => return Err(from_trait(&e)),
        _ => {}
    }
    let access = if bind.read_only {
        AccessMode::ReadOnly
    } else {
        AccessMode::ReadWrite
    };
    store
        .attach(&VolumeAttachRequest::new(
            id.clone(),
            VolumeSource::named(bind.volume.clone()),
            bind.destination.clone(),
            access,
        ))
        .map_err(|e| from_trait(&e))?;
    let source = store.data_path(&bind.volume).map_err(|e| from_trait(&e))?;
    bind.source = utf8(&source, VOLUME_ROOT)?;
    Ok(())
}

/// 消したコンテナの attach の記録を外す（`down` 用）。ボリュームは残す。
///
/// - 前提: `id` の状態の記録が無い
/// - 別のホストで付けた記録か、確かめられない記録があれば、何も外さずに `FAILED_PRECONDITION`（SEC-1・#5966）
/// - 管理ルートがまだ無ければ何も作らずに成功する
/// - 計測は `recorder` へ記録し、呼び出し側が出力する（REPAIR-4）
pub(in crate::commands) fn detach(
    root: VolumeRoot,
    state: &Arc<FileStateStore>,
    id: &ServiceContainerId,
    recorder: &Arc<OpRecorder>,
) -> Result<(), CliError> {
    let id = id.clone();
    with_existing_store(root, state, recorder, move |store| {
        store.detach_container(&ContainerId::new(id.as_str())?)?;
        Ok(())
    })
}

/// [`detach`] と同じだが、今の状態ルートで付けたと確かめられない記録があれば、何も外さずに失敗する（SEC-1・#5932）。
pub(in crate::commands) fn detach_owned(
    root: VolumeRoot,
    state: &Arc<FileStateStore>,
    id: &ServiceContainerId,
    recorder: &Arc<OpRecorder>,
) -> Result<(), CliError> {
    let id = id.clone();
    with_existing_store(root, state, recorder, move |store| {
        store.detach_owned_container(&ContainerId::new(id.as_str())?)?;
        Ok(())
    })
}

/// この状態ルートで attach の記録を持つコンテナの ID（`down` 用。読むだけで、管理ルートが無ければ空）。
pub(in crate::commands) fn attached_containers(
    root: VolumeRoot,
    state: &Arc<FileStateStore>,
    recorder: &Arc<OpRecorder>,
) -> Result<HashSet<ContainerId>, CliError> {
    with_existing_store(root, state, recorder, |store| store.attached_containers())
}

/// ボリュームのストアを開いて `f` を期限つきで行う（REPAIR-5）。管理ルートが無ければ何も作らず既定値を返す。
fn with_existing_store<T: Default + Send + 'static>(
    root: VolumeRoot,
    state: &Arc<FileStateStore>,
    recorder: &Arc<OpRecorder>,
    f: impl FnOnce(&FileVolumeStore) -> Result<T, TraitError> + Send + 'static,
) -> Result<T, CliError> {
    let (state, recorder) = (Arc::clone(state), Arc::clone(recorder));
    bounded_io(PREPARE_TIMEOUT, move || {
        match root.path().symlink_metadata() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(T::default()),
            _ => {}
        }
        FileVolumeStore::open(&root, state.as_ref(), recorder)
            .and_then(|store| f(&store))
            .map_err(|e| from_trait(&e))
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use fandhe_container_stack::toml_input::parse_compose_toml;

    /// STACK-8・SEC-5・#4950: rootful ではボリュームを使う定義だけを断る。使わない定義では権限モデルを調べない。
    #[test]
    fn stack8_sec5_4950_rootful_volumes_are_unimplemented() {
        let bind = |volumes: &str| {
            let toml = format!("[services.web]\nimage = \"a\"\n{volumes}");
            let toml = parse_compose_toml(&toml).expect("toml");
            let project = ProjectName::new("shop").expect("project");
            let plan = plan(&project, &toml.services, &toml.volumes).expect("plan");
            let mut asked = false;
            let result = bind_all(&plan, &mut BTreeMap::new(), Path::new("/state"), || {
                asked = true;
                Ok(InstallPrivilege::Rootful)
            });
            let result = result.map(|root| root.is_some());
            (
                asked,
                result.map_err(|e| (e.code(), e.message().to_owned())),
            )
        };
        let message = "named volumes on rootful installations are not supported yet (volumes)";
        assert_eq!(
            bind("volumes = [\"db:/data\"]\n[volumes.db]\n"),
            (true, Err((ErrorCode::Unimplemented, message.to_owned())))
        );
        assert_eq!(bind(""), (false, Ok(false)));
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            use std::os::unix::fs::PermissionsExt as _;
            let dir = std::env::temp_dir().join(format!("fc-up-vol-{tag}-{}", std::process::id()));
            std::fs::create_dir(&dir).expect("mkdir");
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("chmod");
            Self(std::fs::canonicalize(dir).expect("canonicalize"))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// `web` の `volumes` に `entries` を書いた定義の計画と、bind mount が空の `Prepared`。
    fn web(entries: &str) -> (VolumePlan, Prepared) {
        let toml = format!(
            "[services.web]\nimage = \"a\"\nvolumes = [{entries}]\n[volumes.db]\n[volumes.log]\n"
        );
        let toml = parse_compose_toml(&toml).expect("toml");
        let project = ProjectName::new("shop").expect("project");
        let plan = plan(&project, &toml.services, &toml.volumes).expect("plan");
        let prepared = Prepared {
            id: ServiceContainerId::derive(&project, "web").expect("id"),
            spec: Service::default(),
            args: vec!["/bin/true".to_owned()],
            cwd: "/".to_owned(),
            image_env: vec![],
            uid: 0,
            gid: 0,
            env_files: vec![],
            volumes: vec![],
        };
        (plan, prepared)
    }

    /// STACK-8・CRI-7・REPAIR-4・#4950: ボリュームを作って attach し、実体のパスを埋める。2 回目は中身を残したまま、前回の
    /// 残りの attach の記録を付け直す。どちらも計測に残る。
    #[test]
    fn stack8_cri7_repair4_4950_provision_is_repeatable_and_recorded() {
        use fandhe_container_core::observability::OpName;
        use fandhe_container_core::state_store::StateRoot;

        let dir = Scratch::new("provision");
        let root = VolumeRoot::from_path(&dir.0.join("volumes")).expect("root");
        let state_root = dir.0.join("state");
        let state = StateRoot::from_override(state_root.clone()).expect("state root");
        let state = Arc::new(FileStateStore::open(state).expect("state"));
        let recorder = Arc::new(OpRecorder::new());
        let kept = dir.0.join("volumes/shop.db/_data/kept");
        for round in 1..=2 {
            let (plan, mut p) = web("\"db:/data\", \"log:/log:ro\"");
            bind_service(&plan, "web", &mut p, &root, &state_root).expect("bind");
            let mut prepared = BTreeMap::from([("web".to_owned(), p)]);
            provision(root.clone(), &mut prepared, &state, &recorder).expect("provision");
            let bind = |name: &str, destination: &str, read_only| VolumeBind {
                volume: VolumeName::new(name).expect("volume"),
                source: format!("{}/volumes/{name}/_data", dir.0.display()),
                destination: GuestPath::new(destination).expect("path"),
                read_only,
            };
            assert_eq!(
                prepared["web"].volumes,
                [
                    bind("shop.db", "/data", false),
                    bind("shop.log", "/log", true)
                ],
                "round {round}"
            );
            for volume in ["shop.db", "shop.log"] {
                let records = dir.0.join("volumes").join(volume).join("_attachments");
                let records = std::fs::read_dir(records).expect("records").count();
                assert_eq!(records, 1, "round {round}: {volume}");
            }
            if round == 1 {
                std::fs::write(&kept, "user data").expect("write");
            }
        }
        assert_eq!(std::fs::read(&kept).expect("kept"), b"user data");
        for (op, expected) in [
            ("volume_create", (2, 2)),
            ("volume_attach", (4, 0)),
            ("volume_detach_container", (2, 0)),
        ] {
            let stats = recorder.snapshot_op(&OpName::new(op).expect("op"));
            let stats = stats.expect("stats");
            assert_eq!((stats.success(), stats.failure()), expected, "{op}");
        }
    }

    /// STACK-8・SEC-1・#4950: `start` が後で断る宛先と、状態ルートと重なる管理ルートを、副作用の前に断る。
    #[test]
    fn stack8_sec1_4950_bind_service_rejects_what_start_would() {
        let bind = |entries: &str, root: &str| {
            let root = VolumeRoot::from_path(Path::new(root)).expect("root");
            let (plan, mut p) = web(entries);
            bind_service(&plan, "web", &mut p, &root, Path::new("/state")).map_err(|e| e.code())
        };
        assert_eq!(bind("\"db:/data\"", "/volumes"), Ok(()));
        for (entries, root) in [
            ("\"db:/proc\"", "/volumes"),
            ("\"db:/data\", \"log:/data\"", "/volumes"),
            ("\"db:/dev/termination-log\"", "/volumes"),
            ("\"db:/data\"", "/state/volumes"),
        ] {
            let result = bind(entries, root);
            assert_eq!(result, Err(ErrorCode::InvalidArgument), "{entries} {root}");
        }
    }

    /// STACK-8・CRI-7・ERR-1・#5930: UTF-8 でないパスの文言は、管理ルートと状態ルートのうち悪い方を指す。
    #[test]
    fn stack8_cri7_err1_5930_non_utf8_path_names_the_root_to_fix() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt as _;

        let bad = Path::new(OsStr::from_bytes(b"/bad\xff"));
        let bind = |root: &Path, state_root: &Path| {
            let root = VolumeRoot::from_path(root).expect("root");
            let (plan, mut p) = web("\"db:/data\"");
            let e = bind_service(&plan, "web", &mut p, &root, state_root).expect_err("rejected");
            (e.code(), e.message().to_owned())
        };
        for (root, state_root, message) in [
            (
                bad,
                Path::new("/state"),
                "the volume root path is not valid UTF-8 (volumes)",
            ),
            (
                Path::new("/volumes"),
                bad,
                "the state root path is not valid UTF-8 (volumes)",
            ),
        ] {
            assert_eq!(
                bind(root, state_root),
                (ErrorCode::FailedPrecondition, message.to_owned())
            );
        }
    }

    /// STACK-8・SEC-1・#4950: サービスの tmpfs と重なる宛先を断る。ボリュームが `/dev/shm` を受けるときに外れるのは、
    /// 既定の tmpfs だけ（`start` の検査と同じ）。
    #[test]
    fn stack8_sec1_4950_bind_service_rejects_tmpfs_overlap() {
        let bind = |entry: &str, tmpfs: &[&str], shm_size: Option<&str>| {
            let root = VolumeRoot::from_path(Path::new("/volumes")).expect("root");
            let (plan, mut p) = web(entry);
            p.spec.tmpfs = tmpfs.iter().map(|s| (*s).to_owned()).collect();
            p.spec.shm_size = shm_size.map(str::to_owned);
            bind_service(&plan, "web", &mut p, &root, Path::new("/state")).map_err(|e| e.code())
        };
        for (entry, tmpfs, shm_size) in [
            ("\"db:/data\"", &["/run", "/database"][..], Some("128m")),
            ("\"db:/dev/shm/\"", &[], None),
        ] {
            assert_eq!(bind(entry, tmpfs, shm_size), Ok(()), "{entry}");
        }
        for (entry, tmpfs, shm_size) in [
            ("\"db:/data\"", &["/data"][..], None),
            ("\"db:/data\"", &["/data/cache:size=1m"], None),
            ("\"db:/data/db\"", &["/data"], None),
            ("\"db:/dev/shm\"", &[], Some("128m")),
        ] {
            let result = bind(entry, tmpfs, shm_size);
            let expected = Err(ErrorCode::InvalidArgument);
            assert_eq!(result, expected, "{entry} {tmpfs:?} {shm_size:?}");
        }
    }
}

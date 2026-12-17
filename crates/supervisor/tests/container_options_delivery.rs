//! CLI の create が保存した起動オプション文書と世代注釈を、supervisor の start 側が読んで検証済みの
//! 入力へ変換する境界の結合照合（SUP-12・CLI-1・SEC-1・NET-6・NET-12・#2713・#3065・REPAIR-12）。
//!
//! 実コンテナは起動しない。実ストア（`open_default_store`）の状態記録と実ファイルの文書を使い、
//! 保存（`store::write_new`）→ 読み取り（`store::read`）→ 世代照合（`select_document`）→ 変換
//! （`to_container_options`・`launch_env_for`）を通す。世代不一致と文書欠落の拒否を具体値で確認する。
//! 書き手の入口（`bind_generation`・`prepare_create`・`PreparedOptions::rollback`。#2774）も同じ実ストアで照合する。
#![cfg(target_os = "linux")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use std::time::Duration;

use fandhe_container_core::traits::{
    Annotations, ContainerId, ContainerStatus, CreateRequest, CreateStateRequest, ErrorCode,
    GetStateRequest, StateRecord,
};
use fandhe_container_supervisor::container_options::document::ContainerOptionsDocument;
use fandhe_container_supervisor::container_options::store::{
    GENERATION_ANNOTATION, LOCKS_DIR_NAME, acquire_lock, bind_generation, launch_env_for,
    options_dir, options_path, prepare_create, read, select_document, write_new,
};
use fandhe_container_supervisor::state::open_default_store;

static COUNTER: AtomicU32 = AtomicU32::new(0);

/// 0700 の一時ディレクトリ（drop で削除）。
struct TmpDir(PathBuf);

impl TmpDir {
    fn new() -> Self {
        let p = loop {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let p = std::env::temp_dir()
                .join(format!("fandhe-sup-delivery-{}-{n}", std::process::id()));
            match fs::create_dir(&p) {
                Ok(()) => break p,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create temp dir: {e}"),
            }
        };
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).unwrap();
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn doc(generation: Option<&str>) -> ContainerOptionsDocument {
    let d = ContainerOptionsDocument::new(
        vec!["nofile=1024:2048".into()],
        vec!["TOKEN=dummy-value".into()],
        None,
        Some("64m".into()),
        vec!["/run:rw,noexec,size=65536k".into()],
    )
    .unwrap();
    match generation {
        Some(g) => d.with_generation(g.into()).unwrap(),
        None => d,
    }
}

/// 状態記録を作って読み戻す（`generation` が `Some` なら世代注釈を付ける）。
fn record(root: &Path, id: &ContainerId, generation: Option<&str>) -> StateRecord {
    let store = open_default_store(Some(root.to_path_buf())).unwrap();
    let mut req = CreateStateRequest::new(
        ContainerStatus::created(id.clone(), None),
        std::env::temp_dir().join("fandhe-sup-delivery-bundle"),
    )
    .unwrap();
    if let Some(g) = generation {
        let ann = Annotations::new([(GENERATION_ANNOTATION.to_owned(), g.to_owned())]).unwrap();
        req = req.with_annotations(ann);
    }
    store.create(&req).unwrap();
    store.get(&GetStateRequest::new(id.clone())).unwrap()
}

/// 世代が一致する文書は採用され、検証済みの `ContainerOptions` と launch の env に変換される。
#[test]
fn sup12_delivery_matching_generation_reaches_launch_inputs() {
    let t = TmpDir::new();
    let id = ContainerId::new("web").unwrap();
    let rec = record(t.path(), &id, Some("g1"));
    write_new(t.path(), &id, &doc(Some("g1"))).unwrap();
    let read_doc = read(t.path(), &id).unwrap();
    let picked = select_document(read_doc, Some("g1"))
        .unwrap()
        .expect("adopted");
    assert_eq!(picked.generation(), Some("g1"));
    assert_eq!(picked.env(), ["TOKEN=dummy-value".to_owned()]);
    assert_eq!(picked.ulimits(), ["nofile=1024:2048".to_owned()]);
    picked.to_container_options().unwrap();
    assert_eq!(
        launch_env_for(t.path(), &rec).unwrap(),
        vec!["TOKEN=dummy-value".to_owned()]
    );
}

/// 記録の世代と文書の世代が違うときは FailedPrecondition で拒否する（旧文書を新記録に当てない）。
#[test]
fn sup12_delivery_generation_mismatch_is_rejected() {
    let t = TmpDir::new();
    let id = ContainerId::new("web").unwrap();
    let rec = record(t.path(), &id, Some("new"));
    write_new(t.path(), &id, &doc(Some("old"))).unwrap();
    let e = launch_env_for(t.path(), &rec).unwrap_err();
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
}

/// 記録が世代を持つのに文書が無いときは FailedPrecondition で拒否する（オプションを黙って落とさない）。
#[test]
fn sup12_delivery_missing_document_is_rejected() {
    let t = TmpDir::new();
    let id = ContainerId::new("web").unwrap();
    let rec = record(t.path(), &id, Some("g1"));
    assert!(!options_path(t.path(), &id).exists());
    let e = launch_env_for(t.path(), &rec).unwrap_err();
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
}

/// 記録が世代を持たない（CLI 以外の経路で作られた）ときは、残った文書を採用せず既定値になる。
#[test]
fn sup12_delivery_record_without_generation_ignores_leftover_document() {
    let t = TmpDir::new();
    let id = ContainerId::new("web").unwrap();
    let rec = record(t.path(), &id, None);
    write_new(t.path(), &id, &doc(Some("stale"))).unwrap();
    assert_eq!(
        launch_env_for(t.path(), &rec).unwrap(),
        Vec::<String>::new()
    );
}
/// network 系を載せた文書(世代つき)。
fn net_doc(
    generation: &str,
    network: &str,
    add_hosts: &[&str],
    dns: &[&str],
) -> ContainerOptionsDocument {
    ContainerOptionsDocument::new(vec![], vec![], None, None, vec![])
        .unwrap()
        .with_network(
            Some(network.to_owned()),
            add_hosts.iter().map(|s| (*s).to_owned()).collect(),
            dns.iter().map(|s| (*s).to_owned()).collect(),
        )
        .unwrap()
        .with_generation(generation.to_owned())
        .unwrap()
}

/// 保存→読み取り→世代照合→`ContainerOptions`→`LaunchOptions` までを通した結果を返す。
fn deliver(
    d: &ContainerOptionsDocument,
) -> Result<
    fandhe_container_core::oci_runtime::LaunchOptions,
    fandhe_container_core::traits::TraitError,
> {
    let t = TmpDir::new();
    let id = ContainerId::new("web").unwrap();
    let _rec = record(t.path(), &id, Some("g1"));
    write_new(t.path(), &id, d).unwrap();
    let picked = select_document(read(t.path(), &id).unwrap(), Some("g1"))
        .unwrap()
        .expect("adopted");
    assert_eq!(picked.network(), d.network());
    picked.to_container_options()?.launch_options()
}

/// NET-6・SUP-12・#3065: `--network=host` / `none` は配送経路を通って core の `LaunchNetworkMode` になる。
#[test]
fn net6_delivery_network_host_and_none_reach_launch_options() {
    use fandhe_container_core::oci_runtime::LaunchNetworkMode;
    let host = deliver(&net_doc("g1", "host", &[], &[])).unwrap();
    assert_eq!(host.network(), LaunchNetworkMode::Host);
    let none = deliver(&net_doc("g1", "none", &[], &[])).unwrap();
    assert_eq!(none.network(), LaunchNetworkMode::Loopback);
}

/// NET-12・#1873: `--add-host` / `--dns` は配送後の `launch_options` で hosts / resolv.conf の bind 対象になる。
#[test]
fn net12_delivery_add_host_and_dns_reach_etc_files() {
    use fandhe_container_core::etc_files::EtcFileKind;
    let o = deliver(&net_doc("g1", "host", &["db:10.0.0.5"], &[])).unwrap();
    assert_eq!(o.etc_files().kinds(), vec![EtcFileKind::Hosts]);
    let o = deliver(&net_doc("g1", "none", &["db:10.0.0.5"], &["127.0.0.1"])).unwrap();
    assert_eq!(
        o.etc_files().kinds(),
        vec![EtcFileKind::Hosts, EtcFileKind::ResolvConf]
    );
}

/// NET-12・NET-9・D9(12.7): ユーザー定義名(pasta 構成)は Linux で `--dns` の有無に依らず resolv.conf を bind 対象にし、
/// `--add-host` があれば hosts も載せる(loopback の拒否は `net12_named_dns_rejects_loopback`)。
#[test]
fn net12_delivery_named_network_binds_resolv_conf() {
    #[cfg(target_os = "linux")]
    use fandhe_container_core::etc_files::EtcFileKind;
    let none = deliver(&net_doc("g1", "mynet", &[], &[]));
    let dns = deliver(&net_doc("g1", "mynet", &["db:10.0.0.5"], &["8.8.8.8"]));
    #[cfg(target_os = "linux")]
    {
        assert_eq!(
            none.expect("named").etc_files().kinds(),
            vec![EtcFileKind::ResolvConf]
        );
        assert_eq!(
            dns.expect("named").etc_files().kinds(),
            vec![EtcFileKind::Hosts, EtcFileKind::ResolvConf]
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        // 非 Linux にはユーザー定義名の結線が無いので、DNS の有無に依らず Unimplemented で拒否する。
        assert_eq!(none.unwrap_err().code(), ErrorCode::Unimplemented);
        assert_eq!(dns.unwrap_err().code(), ErrorCode::Unimplemented);
    }
}

/// NET-6・NET-9(#1940): ユーザー定義名のみ(add-host・dns なし)は、Linux では `Attachable`(rootless の pasta 構成)へ
/// 写り、それ以外の OS では結線が無いため Unimplemented で拒否する。
#[test]
fn net6_delivery_named_network_maps_to_attachable_on_linux() {
    let got = deliver(&net_doc("g1", "mynet", &[], &[]));
    #[cfg(target_os = "linux")]
    assert_eq!(
        got.expect("attachable").network(),
        fandhe_container_core::oci_runtime::LaunchNetworkMode::Attachable
    );
    #[cfg(not(target_os = "linux"))]
    assert_eq!(got.unwrap_err().code(), ErrorCode::Unimplemented);
}

/// GPU-2・SUP-12・#2774: 文書の `cdi-device`・`cdi-env` は保存・読み取り・世代照合を通って、start が解決する
/// 名前と照合する env として `ContainerOptions` に届き、exec 用の env では `--env` の前に並ぶ。
#[test]
fn gpu2_sup12_2774_delivery_cdi_records_reach_container_options() {
    let t = TmpDir::new();
    let id = ContainerId::new("gpu").unwrap();
    let rec = record(t.path(), &id, Some("g1"));
    let names = vec![
        "example.com/gpu=0".to_owned(),
        "example.com/gpu=1".to_owned(),
    ];
    let env = vec!["GPU_VISIBLE=0,1".to_owned()];
    let d = doc(Some("g1"))
        .with_cdi(names.clone(), env.clone())
        .unwrap();
    write_new(t.path(), &id, &d).unwrap();
    let picked = select_document(read(t.path(), &id).unwrap(), Some("g1"))
        .unwrap()
        .expect("adopted");
    let options = picked.to_container_options().unwrap();
    assert_eq!(options.cdi_devices(), names.as_slice());
    assert_eq!(options.cdi_env().entries(), env.as_slice());
    assert_eq!(
        launch_env_for(t.path(), &rec).unwrap(),
        vec!["GPU_VISIBLE=0,1".to_owned(), "TOKEN=dummy-value".to_owned()]
    );
}

/// GPU-2・SUP-12・#2713・#2774: exec・stream_exec・healthcheck が使う `launch_env_for` の env を exec と同じ手順
/// （`process.env` に前から `with_var` で後勝ち。`exec::run_in_child_cgroup`）で重ねると、launch の
/// `LaunchOptions::merged_env`（`process.env` → CDI の env → `--env`）と同じ値になる。同じキーは `--env` が勝つ。
#[test]
fn gpu2_sup12_2774_exec_env_matches_launch_with_cdi_env() {
    use fandhe_container_core::exec::ContainerEnv;
    use fandhe_container_core::oci_runtime::LaunchOptions;

    let t = TmpDir::new();
    let id = ContainerId::new("gpu-exec").unwrap();
    let rec = record(t.path(), &id, Some("g1"));
    let cdi_env = vec!["GPU_VISIBLE=0".to_owned(), "TOKEN=from-cdi".to_owned()];
    let d = doc(Some("g1"))
        .with_cdi(vec!["example.com/gpu=0".to_owned()], cdi_env.clone())
        .unwrap();
    write_new(t.path(), &id, &d).unwrap();
    let launch_env = launch_env_for(t.path(), &rec).unwrap();
    assert_eq!(
        launch_env,
        ["GPU_VISIBLE=0", "TOKEN=from-cdi", "TOKEN=dummy-value"]
    );

    let process_env = ["PATH=/usr/bin".to_owned(), "GPU_VISIBLE=image".to_owned()];
    let mut exec_env = ContainerEnv::empty();
    for entry in process_env.iter().chain(&launch_env) {
        let (k, v) = entry.split_once('=').unwrap();
        exec_env = exec_env.with_var(k, v).unwrap();
    }
    let exec_env: Vec<String> = exec_env.iter().map(|(k, v)| format!("{k}={v}")).collect();
    let launch = LaunchOptions::try_default()
        .unwrap()
        .with_cdi_env(cdi_env)
        .unwrap()
        .with_env(d.env().to_vec())
        .unwrap()
        .merged_env(&process_env);
    assert_eq!(
        exec_env,
        ["PATH=/usr/bin", "GPU_VISIBLE=0", "TOKEN=dummy-value"]
    );
    assert_eq!(exec_env, launch);
}

/// 状態ストアにその ID の記録が無いか（書き手の `id_absent` の本番相当）。
fn id_absent(root: &Path, id: &ContainerId) -> bool {
    let store = open_default_store(Some(root.to_path_buf())).unwrap();
    matches!(store.get(&GetStateRequest::new(id.clone())), Err(e) if e.code() == ErrorCode::NotFound)
}

/// 書き手の入口: 世代を付けて書いた文書は、同じ世代の記録を持つ start に採用される。書いた後もロックを保持する。
#[test]
fn sup12_sec1_2774_prepare_create_writes_bound_document_and_holds_lock() {
    let t = TmpDir::new();
    let id = ContainerId::new("web").unwrap();
    // 本番と同じく、文書より先に状態ストアを開く（空でないルートは初期化されない）。
    assert!(id_absent(t.path(), &id));
    let req = CreateRequest::new(id.clone(), t.path().join("bundle")).unwrap();
    let (req, bound) = bind_generation(&req, &doc(None)).unwrap();
    let generation = req.annotations().get(GENERATION_ANNOTATION).unwrap();
    assert_eq!(bound.generation(), Some(generation));

    let prepared = prepare_create(
        t.path(),
        &id,
        &bound,
        || id_absent(t.path(), &id),
        Duration::from_secs(1),
    )
    .unwrap();
    let e = acquire_lock(t.path(), &id, Duration::ZERO).unwrap_err();
    assert_eq!(e.code(), ErrorCode::Timeout);
    drop(prepared);
    drop(acquire_lock(t.path(), &id, Duration::ZERO).unwrap());

    let rec = record(t.path(), &id, Some(generation));
    assert_eq!(
        launch_env_for(t.path(), &rec).unwrap(),
        ["TOKEN=dummy-value"]
    );
}

/// 記録がある ID には書かず `ALREADY_EXISTS`。既存の文書は変えない。
#[test]
fn sup12_2774_prepare_create_refuses_recorded_id_and_keeps_document() {
    let t = TmpDir::new();
    let id = ContainerId::new("web").unwrap();
    assert!(id_absent(t.path(), &id));
    write_new(t.path(), &id, &doc(Some("old"))).unwrap();
    let before = fs::read(options_path(t.path(), &id)).unwrap();
    record(t.path(), &id, Some("old"));
    let e = prepare_create(
        t.path(),
        &id,
        &doc(Some("new")),
        || id_absent(t.path(), &id),
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert_eq!(e.code(), ErrorCode::AlreadyExists);
    assert_eq!(
        e.message(),
        "the container already exists or its state cannot be checked"
    );
    assert_eq!(fs::read(options_path(t.path(), &id)).unwrap(), before);
}

/// 空でないのに世代の無い文書は、ロックも書き込みもせず `INVALID_ARGUMENT`（SEC-1。start が照合できないため）。
#[test]
fn sup12_sec1_2774_prepare_create_rejects_document_without_generation() {
    let t = TmpDir::new();
    let id = ContainerId::new("web").unwrap();
    let e = prepare_create(t.path(), &id, &doc(None), || true, Duration::from_secs(1)).unwrap_err();
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    assert_eq!(
        e.message(),
        "the container options document has no generation"
    );
    assert!(!options_path(t.path(), &id).exists());
    drop(acquire_lock(t.path(), &id, Duration::ZERO).unwrap());
}

/// 記録の無い残骸は空の指定でも消す。巻き戻しは自分が書いた文書とロックファイルを消す。
#[test]
fn sup12_2774_prepare_create_clears_leftover_and_rollback_removes_own() {
    let t = TmpDir::new();
    let id = ContainerId::new("web").unwrap();
    let path = options_path(t.path(), &id);
    let lock_file = options_dir(t.path()).join(LOCKS_DIR_NAME).join("web");
    write_new(t.path(), &id, &doc(Some("old"))).unwrap();
    let empty = ContainerOptionsDocument::default();
    // `id_absent` はロック保持中に評価される。
    let held = || {
        acquire_lock(t.path(), &id, Duration::ZERO)
            .unwrap_err()
            .code()
            == ErrorCode::Timeout
    };
    let prepared = prepare_create(t.path(), &id, &empty, held, Duration::from_secs(1)).unwrap();
    assert!(!path.exists());
    prepared.rollback().unwrap();
    assert!(!lock_file.exists());

    let prepared = prepare_create(
        t.path(),
        &id,
        &doc(Some("g")),
        || true,
        Duration::from_secs(1),
    )
    .unwrap();
    assert!(path.exists());
    prepared.rollback().unwrap();
    assert!(!path.exists());
    assert!(!lock_file.exists());
}

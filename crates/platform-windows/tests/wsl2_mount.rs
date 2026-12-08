//! virtiofs 共有マウントの結合試験（TASK-67.4。WIN-1・WIN-2・ERR-1・REPAIR-5・REPAIR-12）。
//!
//! 偽の `wsl.exe`（`tests/bin/fake_wsl.rs` のマウント系モード）を実際に子プロセスとして起動し、
//! `wsl2::test_support` 経由で公開 API と同じ処理（検出 → mount → mountinfo によるマウント ID・fstype の確認 →
//! 起動ステップ → 解除）と、別プロセスからのコンテナ ID による回収を 3 OS で確かめる。実行器との接続
//! （argv の受け渡し・呼び出しごとのタイムアウト・出力の解析）を通すことが目的で、ゲスト内スクリプトの
//! 振る舞いは模擬ゲストのユニットテスト（`src/wsl2/mount.rs`）と実機確認
//! （tests/wsl2_virtiofs.rs の #[ignore] テスト。TASK-67.6。実行記録は #353）の担当。
//! feature `wsl2-test-support` が必要（`cargo test -p fandhe-container-platform-windows --all-features`）。
//! feature なしでは本ファイル全体を外し、0 件の test target になる（Cargo.toml のコメント参照）。

#![cfg(feature = "wsl2-test-support")]

use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::Duration;

use fandhe_container_platform_windows::instrument::WinWarningCode;
use fandhe_container_platform_windows::wsl2::test_support::{
    launch_with_program, prepare_virtiofs_launch_with_program,
    release_container_mounts_with_program, release_virtiofs_launch_with_program,
};
use fandhe_container_platform_windows::wsl2::{
    DistroName, HostDir, LaunchRequest, MountName, OwnerId, PreparedMount, RecoveryReport,
    SharedMount, SharedTransport, TransportPolicy, Wsl2Error, Wsl2ErrorCode,
};
use fandhe_container_platform_windows::wslconfig::VirtiofsState;

const TIMEOUT: Duration = Duration::from_secs(10);

/// 偽 `wsl.exe` のマウント系モード（テストごとに別の状態ファイルを使うため 1 テスト 1 モード）。
const MODES: [&str; 14] = [
    "mount_ok",
    "mount_9p",
    "mount_9p_unset",
    "mount_9p_applied",
    "mount_9p_launch",
    "mount_launch",
    "mount_unset",
    "mount_slow",
    "mount_recover",
    "mount_recover_other",
    "mount_recover_legacy",
    "mount_recover_slow",
    "mount_recover_ro_run",
    "mount_collide",
];

/// モードごとの名前で偽 `wsl.exe` を置いたディレクトリ（`tests/wsl2_detect.rs` と同じ用意の仕方。
/// 状態ファイルが衝突しないよう別ディレクトリにする）。
fn fake_dir() -> &'static Path {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let src = Path::new(env!("CARGO_BIN_EXE_fake_wsl"));
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("fake_wsl_mount");
        std::fs::create_dir_all(&dir).unwrap();
        for mode in MODES {
            let dst = dir.join(format!("fake_wsl-{mode}{}", std::env::consts::EXE_SUFFIX));
            let _ = std::fs::remove_file(&dst);
            if std::fs::hard_link(src, &dst).is_err() {
                std::fs::copy(src, &dst).unwrap();
            }
        }
        dir
    })
}

/// モードの偽 `wsl.exe` を返し、状態ファイルを削除してマウント表を初期状態（`/` のみ）に戻す。
fn fresh_fake(mode: &str) -> PathBuf {
    assert!(MODES.contains(&mode), "unknown mode {mode}");
    let exe = fake_dir().join(format!("fake_wsl-{mode}{}", std::env::consts::EXE_SUFFIX));
    let _ = std::fs::remove_file(exe.with_extension("state"));
    let _ = std::fs::remove_file(exe.with_extension("records"));
    exe
}

/// 偽 `wsl.exe` のゲスト内の記録（nonce・ID・マウント先・コンテナ ID の 4 列）に残っているマウント先と
/// コンテナ ID の組。
fn records(exe: &Path) -> Vec<(String, String)> {
    std::fs::read_to_string(exe.with_extension("records"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t').skip(2);
            Some((f.next()?.to_string(), f.next()?.to_string()))
        })
        .collect()
}

/// コンテナ ID `owner` が所有する共有マウント 1 件の要求。
fn owned_request(owner: &str, host: &str, name: &str) -> LaunchRequest {
    LaunchRequest::new(
        DistroName::parse("Ubuntu").unwrap(),
        vec![SharedMount::new(
            HostDir::parse(host).unwrap(),
            MountName::parse(name).unwrap(),
            false,
        )],
    )
    .unwrap()
    .with_owner(OwnerId::parse(owner).unwrap())
}

fn ubuntu() -> DistroName {
    DistroName::parse("Ubuntu").unwrap()
}

/// 状態ファイルに残っているマウント先の一覧（`/` を除く）。
fn mounted(exe: &Path) -> Vec<String> {
    std::fs::read_to_string(exe.with_extension("state"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split('\t').nth(1))
        .filter(|p| *p != "/")
        .map(str::to_string)
        .collect()
}

fn request() -> LaunchRequest {
    let m = |h: &str, n: &str, ro: bool| {
        SharedMount::new(HostDir::parse(h).unwrap(), MountName::parse(n).unwrap(), ro)
    };
    LaunchRequest::new(
        DistroName::parse("Ubuntu").unwrap(),
        vec![m("C:\\work", "work", false), m("D:\\data", "data", true)],
    )
    .unwrap()
}

/// WIN-2・REPAIR-12: 準備はマウント ID・読み取り専用の別を具体値で返し、解除で全マウントが外れる。
#[test]
fn prepare_then_release_through_fake_wsl() {
    let exe = fresh_fake("mount_ok");
    let p = prepare_virtiofs_launch_with_program(&exe, VirtiofsState::Enabled, &request(), TIMEOUT)
        .unwrap();
    assert_eq!(p.transport(), Some(SharedTransport::Virtiofs));
    assert_eq!(p.distro().as_str(), "Ubuntu");
    let got: Vec<(&str, Option<u32>, bool)> = p
        .mounts()
        .iter()
        .map(|m: &PreparedMount| (m.guest_path.as_str(), m.mount_id, m.read_only))
        .collect();
    assert_eq!(
        got,
        vec![
            ("/mnt/fandhe/work", Some(100), false),
            ("/mnt/fandhe/data", Some(101), true)
        ]
    );
    assert_eq!(mounted(&exe), ["/mnt/fandhe/work", "/mnt/fandhe/data"]);
    release_virtiofs_launch_with_program(&exe, &p, TIMEOUT).unwrap();
    assert!(mounted(&exe).is_empty());
}

/// WIN-2: 厳格方針（`RequireVirtiofs`）で 9P が成立したら FAILED_PRECONDITION で拒否し、作ったマウントを外してから返す。
#[test]
fn prepare_rejects_9p_and_rolls_back_through_fake_wsl() {
    let exe = fresh_fake("mount_9p");
    let req = request().with_transport_policy(TransportPolicy::RequireVirtiofs);
    let e = prepare_virtiofs_launch_with_program(&exe, VirtiofsState::Enabled, &req, TIMEOUT)
        .unwrap_err();
    assert_eq!(e.code(), Wsl2ErrorCode::FailedPrecondition);
    assert!(
        e.message().contains("not backed by virtiofs"),
        "{}",
        e.message()
    );
    assert!(mounted(&exe).is_empty());
}

/// WIN-2: 厳格方針で `.wslconfig` の virtiofs が有効でなければ、ゲスト内のコマンドを一切実行しない。
#[test]
fn prepare_refuses_without_virtiofs_opt_in() {
    let exe = fresh_fake("mount_unset");
    let req = request().with_transport_policy(TransportPolicy::RequireVirtiofs);
    let e = prepare_virtiofs_launch_with_program(&exe, VirtiofsState::Unset, &req, TIMEOUT)
        .unwrap_err();
    assert_eq!(e.code(), Wsl2ErrorCode::FailedPrecondition);
    assert!(!exe.with_extension("state").exists());
}

/// AC2・REPAIR-5: 起動ステップが失敗したら準備済みマウントを外し、起動ステップのエラーを返す。
/// 成功時は起動ステップの戻り値と解除用の準備済みマウントを返し、マウントは呼び出し側の所有として残る。
#[test]
fn launch_rolls_back_when_start_fails_through_fake_wsl() {
    let exe = fresh_fake("mount_launch");
    let e = launch_with_program(&exe, VirtiofsState::Enabled, &request(), TIMEOUT, |p| {
        assert_eq!(p.mounts().len(), 2);
        Err::<(), _>(Wsl2Error::new(Wsl2ErrorCode::Internal, "start failed"))
    })
    .unwrap_err();
    assert_eq!(
        (e.code(), e.message()),
        (Wsl2ErrorCode::Internal, "start failed")
    );
    assert!(mounted(&exe).is_empty());

    let n = launch_with_program(&exe, VirtiofsState::Enabled, &request(), TIMEOUT, |p| {
        Ok(p.mounts().len())
    })
    .unwrap();
    assert_eq!(n.value, 2);
    assert_eq!(mounted(&exe), ["/mnt/fandhe/work", "/mnt/fandhe/data"]);
    // 戻り値の準備済みマウントで解除できる（解除に必要な所有情報が呼び出し側へ渡る）。
    release_virtiofs_launch_with_program(&exe, &n.prepared, TIMEOUT).unwrap();
    assert!(mounted(&exe).is_empty());
}

/// WIN-2・ERR-1: 既定方針で 9P が成立（設定は有効だが VM に未反映）したら、警告つきで受理し、マウントは残る。
#[test]
fn prepare_falls_back_to_9p_with_not_applied_warning() {
    let exe = fresh_fake("mount_9p_applied");
    let p = prepare_virtiofs_launch_with_program(&exe, VirtiofsState::Enabled, &request(), TIMEOUT)
        .unwrap();
    assert_eq!(p.transport(), Some(SharedTransport::NineP));
    assert_eq!(
        p.warning().map(|w| w.code()),
        Some(WinWarningCode::VirtiofsNotApplied)
    );
    assert_eq!(mounted(&exe), ["/mnt/fandhe/work", "/mnt/fandhe/data"]);
    release_virtiofs_launch_with_program(&exe, &p, TIMEOUT).unwrap();
    assert!(mounted(&exe).is_empty());
}

/// WIN-2: 設定が未有効のまま 9P で成立した場合は `VIRTIOFS_NOT_ENABLED` の警告。
#[test]
fn prepare_falls_back_to_9p_with_not_enabled_warning() {
    let exe = fresh_fake("mount_9p_unset");
    let p = prepare_virtiofs_launch_with_program(&exe, VirtiofsState::Unset, &request(), TIMEOUT)
        .unwrap();
    assert_eq!(p.transport(), Some(SharedTransport::NineP));
    assert_eq!(
        p.warning().map(|w| w.code()),
        Some(WinWarningCode::VirtiofsNotEnabled)
    );
    release_virtiofs_launch_with_program(&exe, &p, TIMEOUT).unwrap();
    assert!(mounted(&exe).is_empty());
}

/// WIN-2・AC1: 9P フォールバックでも起動ステップは呼ばれて起動を継続し、解除できる。
#[test]
fn launch_continues_on_9p_fallback() {
    let exe = fresh_fake("mount_9p_launch");
    let n = launch_with_program(&exe, VirtiofsState::Enabled, &request(), TIMEOUT, |p| {
        Ok(p.mounts().len())
    })
    .unwrap();
    assert_eq!(n.value, 2);
    assert_eq!(n.prepared.transport(), Some(SharedTransport::NineP));
    release_virtiofs_launch_with_program(&exe, &n.prepared, TIMEOUT).unwrap();
    assert!(mounted(&exe).is_empty());
}

/// REPAIR-5・WIN-2: 検出とマウント準備は 1 つの合計期限を共有する。偽 `wsl.exe`（`mount_slow`）は
/// `--version` と準備の最初の mountinfo の応答前に 600 ms ずつ眠るため、合計期限 1 秒では検出（600 ms 以上）の
/// 後に残る 400 ms 未満で mountinfo を読み切れず、マウント前に `TIMEOUT` で止まる（起動ステップは呼ばれず、
/// マウントも残らない。検出と準備が別々に 1 秒ずつ持つ実装では、どちらも期限内に終わって止まらない）。期限が十分なら同じ偽 `wsl.exe` で準備・起動・解除が通る。
#[test]
fn launch_shares_one_deadline_between_detect_and_prepare() {
    let exe = fresh_fake("mount_slow");
    let mut started = false;
    let e = launch_with_program(
        &exe,
        VirtiofsState::Enabled,
        &request(),
        Duration::from_secs(1),
        |_| {
            started = true;
            Ok(())
        },
    )
    .unwrap_err();
    assert_eq!(
        (e.code(), e.message()),
        (
            Wsl2ErrorCode::Timeout,
            "wsl.exe did not finish before the deadline"
        )
    );
    assert!(!started);
    assert!(e.unreleased().is_none());
    assert!(mounted(&exe).is_empty());

    // 準備単体（`prepare_virtiofs_launch` の経路）も同じ配分で止まる。
    let e = prepare_virtiofs_launch_with_program(
        &exe,
        VirtiofsState::Enabled,
        &request(),
        Duration::from_secs(1),
    )
    .unwrap_err();
    assert_eq!(e.code(), Wsl2ErrorCode::Timeout);
    assert!(mounted(&exe).is_empty());

    let n = launch_with_program(
        &exe,
        VirtiofsState::Enabled,
        &request(),
        Duration::from_secs(30),
        |p| Ok(p.mounts().len()),
    )
    .unwrap();
    assert_eq!(n.value, 2);
    release_virtiofs_launch_with_program(&exe, &n.prepared, Duration::from_secs(30)).unwrap();
    assert!(mounted(&exe).is_empty());
}

/// WIN-2・PLUG-7・REPAIR-12（A1）: 準備した側の `PreparedLaunch` を捨てても（解除に失敗したまま終わった
/// プロセスの模擬）、偽 `wsl.exe` は呼び出しごとに別プロセスなので、ゲスト側の状態（マウント表と記録）だけを
/// 引き継いだ別の呼び出しがコンテナ ID だけを手がかりにマウントを外し、記録を消す。
#[test]
fn recover_by_container_id_from_another_process() {
    let exe = fresh_fake("mount_recover");
    let req = LaunchRequest::new(
        ubuntu(),
        vec![
            SharedMount::new(
                HostDir::parse("C:\\work").unwrap(),
                MountName::parse("work").unwrap(),
                false,
            ),
            SharedMount::new(
                HostDir::parse("D:\\data").unwrap(),
                MountName::parse("data").unwrap(),
                true,
            ),
        ],
    )
    .unwrap()
    .with_owner(OwnerId::parse("web-1").unwrap());
    let prepared =
        prepare_virtiofs_launch_with_program(&exe, VirtiofsState::Enabled, &req, TIMEOUT).unwrap();
    drop(prepared);
    assert_eq!(mounted(&exe), ["/mnt/fandhe/work", "/mnt/fandhe/data"]);
    assert_eq!(
        records(&exe),
        [
            ("/mnt/fandhe/work".to_string(), "web-1".to_string()),
            ("/mnt/fandhe/data".to_string(), "web-1".to_string())
        ]
    );

    let report = release_container_mounts_with_program(
        &exe,
        &ubuntu(),
        &OwnerId::parse("web-1").unwrap(),
        TIMEOUT,
    )
    .unwrap();
    assert_eq!((report.found, report.released), (2, 2));
    assert!(mounted(&exe).is_empty());
    assert!(records(&exe).is_empty());

    // 回収済みなら記録は無く、何もしない。
    let again = release_container_mounts_with_program(
        &exe,
        &ubuntu(),
        &OwnerId::parse("web-1").unwrap(),
        TIMEOUT,
    )
    .unwrap();
    assert_eq!(again, RecoveryReport::default());
}

/// WIN-2・PLUG-7（A2）: 別のコンテナ ID のマウントと記録には触れない。
#[test]
fn recover_leaves_other_containers_alone() {
    let exe = fresh_fake("mount_recover_other");
    for (owner, host, name) in [("web", "C:\\work", "work"), ("api", "D:\\data", "data")] {
        let p = prepare_virtiofs_launch_with_program(
            &exe,
            VirtiofsState::Enabled,
            &owned_request(owner, host, name),
            TIMEOUT,
        )
        .unwrap();
        drop(p);
    }
    let report = release_container_mounts_with_program(
        &exe,
        &ubuntu(),
        &OwnerId::parse("web").unwrap(),
        TIMEOUT,
    )
    .unwrap();
    assert_eq!((report.found, report.released), (1, 1));
    assert_eq!(mounted(&exe), ["/mnt/fandhe/data"]);
    assert_eq!(
        records(&exe),
        [("/mnt/fandhe/data".to_string(), "api".to_string())]
    );

    // 存在しないコンテナ ID は何も外さない。
    let none = release_container_mounts_with_program(
        &exe,
        &ubuntu(),
        &OwnerId::parse("nobody").unwrap(),
        TIMEOUT,
    )
    .unwrap();
    assert_eq!(none.found, 0);
    assert_eq!(mounted(&exe), ["/mnt/fandhe/data"]);
}

/// WIN-1・SEC-1（#5262）: 共有名のマウント先が別のコンテナの記録で埋まっていれば、所有者つきの準備は
/// `INVALID_ARGUMENT` で拒否し、mount も既存のマウント・記録の変更もしない。自分の記録なら `FAILED_PRECONDITION`。
///
/// 所有者の鍵と共有名は起動役（plugin-windows の `map_path_args_in`）と同じ式で導く。別の ID の鍵から同じ名前は
/// 出ないため、別のコンテナが同じ名前を持つ場面は、鍵 A の共有名を鍵 B の要求に付けて作る。
#[test]
fn prepare_rejects_shared_name_used_by_another_container() {
    let exe = fresh_fake("mount_collide");
    let key = |id: &str| OwnerId::scoped(Some("/s"), &OwnerId::parse(id).unwrap());
    let (a, b) = (key("c1"), key("c2"));
    let name = MountName::for_container(&a);
    assert_eq!(
        (a.as_str(), name.as_str()),
        (
            "7734b86a3e5863f7cb515bc0961d676098c2a66608f40e3355a5b90cdf0ce1c3",
            "b-04359abd9ee3bc30718262c45135e54a"
        )
    );
    let target = format!("/mnt/fandhe/{}", name.as_str());
    let shared = |host: &str, owner: &OwnerId| {
        LaunchRequest::new(
            ubuntu(),
            vec![SharedMount::new(
                HostDir::parse(host).unwrap(),
                name.clone(),
                false,
            )],
        )
        .unwrap()
        .with_owner(owner.clone())
    };
    let p = prepare_virtiofs_launch_with_program(
        &exe,
        VirtiofsState::Enabled,
        &shared("C:\\a", &a),
        TIMEOUT,
    )
    .unwrap();
    let held = (
        vec![target.clone()],
        vec![(target.clone(), a.as_str().to_string())],
    );
    assert_eq!((mounted(&exe), records(&exe)), held);

    let e = prepare_virtiofs_launch_with_program(
        &exe,
        VirtiofsState::Enabled,
        &shared("C:\\b", &b),
        TIMEOUT,
    )
    .unwrap_err();
    assert_eq!(
        (e.code(), e.message()),
        (
            Wsl2ErrorCode::InvalidArgument,
            "the shared mount name is used by another container"
        )
    );
    assert!(e.unreleased().is_none());
    assert_eq!((mounted(&exe), records(&exe)), held);

    // 自分の記録で埋まっているときは名前の衝突ではない。
    let e = prepare_virtiofs_launch_with_program(
        &exe,
        VirtiofsState::Enabled,
        &shared("C:\\a", &a),
        TIMEOUT,
    )
    .unwrap_err();
    assert_eq!(
        (e.code(), e.message()),
        (
            Wsl2ErrorCode::FailedPrecondition,
            "a shared mount target is already mounted"
        )
    );
    assert_eq!((mounted(&exe), records(&exe)), held);

    release_virtiofs_launch_with_program(&exe, &p, TIMEOUT).unwrap();
    assert!(mounted(&exe).is_empty());
}

/// 偽 `wsl.exe` のゲスト内の記録に、所有者欄が `marker`（`@legacy` / `@bad`）の行を直接足す。
fn add_marked_record(exe: &Path, marker: &str) {
    use std::io::Write as _;
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(exe.with_extension("records"))
        .unwrap();
    writeln!(f, "00ee\t99\t/mnt/fandhe/old\t{marker}").unwrap();
}

/// WIN-2・PLUG-7: 旧形式 1 行の記録が混在しても、新形式の所有者の回収は成功する。壊れた記録は拒否する。
#[test]
fn recover_skips_legacy_record_but_rejects_bad_record() {
    let exe = fresh_fake("mount_recover_legacy");
    let p = prepare_virtiofs_launch_with_program(
        &exe,
        VirtiofsState::Enabled,
        &owned_request("web", "C:\\work", "work"),
        TIMEOUT,
    )
    .unwrap();
    drop(p);
    add_marked_record(&exe, "@legacy");
    let web = OwnerId::parse("web").unwrap();
    let report = release_container_mounts_with_program(&exe, &ubuntu(), &web, TIMEOUT).unwrap();
    assert_eq!((report.found, report.released), (1, 1));
    assert!(mounted(&exe).is_empty());

    let p = prepare_virtiofs_launch_with_program(
        &exe,
        VirtiofsState::Enabled,
        &owned_request("web", "C:\\work", "work"),
        TIMEOUT,
    )
    .unwrap();
    drop(p);
    add_marked_record(&exe, "@bad");
    let e = release_container_mounts_with_program(&exe, &ubuntu(), &web, TIMEOUT).unwrap_err();
    assert_eq!(e.code(), Wsl2ErrorCode::FailedPrecondition);
    assert_eq!(mounted(&exe), ["/mnt/fandhe/work"]);
}

/// REPAIR-5（A4）: 回収は検索・mountinfo の読み取り・各 umount で 1 つの合計期限を共有する。偽 `wsl.exe`
/// （`mount_recover_slow`）は検索と全 mountinfo の応答前に 600 ms ずつ眠るため、合計期限 1 秒では検索（600 ms 以上）の
/// 後に残る 400 ms 未満で mountinfo を読み切れず `TIMEOUT` で止まり、何も外さない（呼び出しごとに 1 秒を持つ実装では
/// 止まらない）。期限が十分なら同じ状態から回収できる（期限切れは記録を壊さず、やり直せる）。
#[test]
fn recover_shares_one_deadline_across_calls() {
    let exe = fresh_fake("mount_recover_slow");
    let p = prepare_virtiofs_launch_with_program(
        &exe,
        VirtiofsState::Enabled,
        &owned_request("web", "C:\\work", "work"),
        Duration::from_secs(30),
    )
    .unwrap();
    drop(p);
    let owner = OwnerId::parse("web").unwrap();
    let e = release_container_mounts_with_program(&exe, &ubuntu(), &owner, Duration::from_secs(1))
        .unwrap_err();
    assert_eq!(
        (e.code(), e.message()),
        (
            Wsl2ErrorCode::Timeout,
            "wsl.exe did not finish before the deadline"
        )
    );
    assert_eq!(mounted(&exe), ["/mnt/fandhe/work"]);
    assert_eq!(records(&exe).len(), 1);

    let report =
        release_container_mounts_with_program(&exe, &ubuntu(), &owner, Duration::from_secs(30))
            .unwrap();
    assert_eq!((report.found, report.released), (1, 1));
    assert!(mounted(&exe).is_empty());
    assert!(records(&exe).is_empty());
}

/// REPAIR-5: `/run` が読み取り専用で記録を消せない場合、umount が成立しても `Ok` にせず未完了
/// （`FAILED_PRECONDITION`）で返し、記録を保持する。何度やり直しても記録が残る限り完了を装わない。
#[test]
fn recover_reports_incomplete_when_record_cannot_be_removed() {
    let exe = fresh_fake("mount_recover_ro_run");
    let req = owned_request("web-ro", "C:\\work", "work");
    let prepared =
        prepare_virtiofs_launch_with_program(&exe, VirtiofsState::Enabled, &req, TIMEOUT).unwrap();
    drop(prepared);
    let owner = OwnerId::parse("web-ro").unwrap();
    for _ in 0..2 {
        let e =
            release_container_mounts_with_program(&exe, &ubuntu(), &owner, TIMEOUT).unwrap_err();
        assert_eq!(e.code(), Wsl2ErrorCode::FailedPrecondition);
        assert_eq!(
            records(&exe),
            [("/mnt/fandhe/work".to_string(), "web-ro".to_string())]
        );
    }
}

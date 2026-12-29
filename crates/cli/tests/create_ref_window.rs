//! CLI の実 `create` を「参照の登録から確定まで」の窓の中で止め、参照とゲートを外から見る結合試験（OCI-7・OCI-6・
//! REPAIR-12・TASK-184・#4647）。
//!
//! - 止め方（本体に試験用の口は要らない）:
//!   1. create ゲートの排他を握って `create` を起動し、ゲートの待ちに入るのを `/proc/<pid>/fd` で見る
//!   2. 状態ルートの `@lock` を握ってからゲートを放す。`create` は参照を登録し、`StateStore::create` で待つ
//!   3. 未確定の参照が見えたら SIGSTOP で止め、`@lock` を放す
//! - 前提: `create` はゲートに入る前に `@lock` を使い（起動オプションの準備）、入った後は `StateStore::create` まで
//!   使わない。崩れると `create` が期限切れで終わり、[`Env::enter_window`] が失敗する。
//!
//! # 落ちうる限界
//! - `create` のロック待ち（5 秒）は止めている間も進む。`try_lock` に失敗してから期限を見るまでの間に SIGSTOP が
//!   当たり、`create` が待ち始めてから 5 秒を過ぎて再開すると、再開後に期限切れになる。
//! - 確率（見積もり。計測値ではない）: 再試行の間隔 1ms に対し、その間は 100ns ほどなので、5 秒を超えて止める試験で
//!   1 回あたり約 1 万分の 1。すぐ再開する試験では起きない（計算機が 5 秒近く止まったときを除く）。
//! - 見分け方: 再開の直後の `finish()` の照合で、終了コードが 0 でなく 7（`Timeout`。ERR-2）になる。窓の中の照合は
//!   通った後に落ちる。照合は弱めず、頻度を記録して止め方を見直す。

#![cfg(target_os = "linux")]
// x86_64 musl では CLI が起動時に `Unsupported` で終わる（`src/sys.rs` の代替の `imp`。配布物が無い）ため、対象から外す。
#![cfg(not(all(target_env = "musl", target_arch = "x86_64")))]

use std::collections::BTreeSet;
use std::fs::File;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

#[path = "support/image_fixture.rs"]
mod image_fixture;
// 子の期限つき回収・外部コマンドの期限つき実行の共有補助（REPAIR-5）。
#[path = "../../core/tests/support/reap.rs"]
mod reap;
// 一時領域の親を tmpfiles の flock 走査から守る共有部品（CORE-5・REPAIR-12）。
#[path = "../../core/tests/support/scratch_root.rs"]
mod scratch_root;

use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{
    ContainerId, ContainerState, ErrorCode, GetStateRequest, StateStore as _,
};
use fandhe_container_oci::image_management::{IMAGE_STORE_CREATE_GATE_FILE_NAME, ImageStore};
use image_fixture::{Entry, SeededImage, seed_image, tar_of, three_layer_tars};

/// 子プロセスと観測の待ちの上限（REPAIR-5）。
const LIMIT: Duration = Duration::from_secs(30);
const POLL: Duration = Duration::from_millis(1);
const CONFIG: &str = r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},"process":{"user":{"uid":0,"gid":0},"args":["/bin/echo","it"],"cwd":"/"},"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#;

/// `cond` が真になるまで待つ。期限を過ぎたら panic。
fn wait_for(what: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < LIMIT, "timed out waiting for {what}");
        std::thread::sleep(POLL);
    }
}

/// CLI の実バイナリの子。drop で必ず kill して期限つきで回収する（SIGSTOP 中でも SIGKILL は効く）。
struct Cli {
    child: Child,
    /// stdout・stderr の受け皿。パイプは子孫が握ると EOF が来ず無期限に待つため、ファイルで受ける。
    out: PathBuf,
    err: PathBuf,
}

impl Cli {
    fn spawn(env: &Env, name: &str, args: &[&str]) -> Self {
        let out = env.scratch.path().join(format!("{name}.out"));
        let err = env.scratch.path().join(format!("{name}.err"));
        let child = Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
            .arg("--root")
            .arg(&env.state)
            .args(args)
            .stdin(Stdio::null())
            .stdout(File::create_new(&out).unwrap())
            .stderr(File::create_new(&err).unwrap())
            .spawn()
            .expect("spawn cli");
        Self { child, out, err }
    }

    /// 終了を待ち、（終了コード・stdout・stderr）を返す。
    fn finish(mut self) -> (Option<i32>, String, String) {
        let status = reap::wait_within(&mut self.child, LIMIT).expect("cli exit");
        let read = |p: &Path| std::fs::read_to_string(p).expect("read cli output");
        (status.code(), read(&self.out), read(&self.err))
    }

    /// 自分の子（未回収なので番号は再利用されない）へ signal を送る。
    fn signal(&self, name: &str) {
        let mut kill = Command::new("/bin/sh");
        kill.args(["-c", r#"kill -s "$1" "$2""#, "sh", name])
            .arg(self.child.id().to_string());
        let st = reap::run_within(&mut kill, LIMIT).expect("run kill");
        assert!(st.success(), "kill -s {name} failed");
    }

    fn assert_running(&mut self, id: &str) {
        let exited = self.child.try_wait().expect("try_wait");
        assert!(exited.is_none(), "create {id} left the window: {exited:?}");
    }

    /// `path` を開いているか。
    fn has_open(&self, path: &Path) -> bool {
        std::fs::read_dir(format!("/proc/{}/fd", self.child.id()))
            .expect("fd dir")
            .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
            .any(|p| p == path)
    }

    /// `/proc/<pid>/stat` の状態が停止（`T`）か。
    fn is_stopped(&self) -> bool {
        let stat =
            std::fs::read_to_string(format!("/proc/{}/stat", self.child.id())).expect("stat");
        // comm は括弧を含みうるので、最後の `)` の後ろを読む。
        stat.rsplit(')')
            .next()
            .is_some_and(|r| r.trim_start().starts_with('T'))
    }
}

impl Drop for Cli {
    fn drop(&mut self) {
        reap::reap_on_drop(&mut self.child);
    }
}

struct Env {
    state: PathBuf,
    images: PathBuf,
    store: ImageStore,
    states: FileStateStore,
    // 最後に drop して一時領域を消す。
    scratch: scratch_root::ScratchDir,
}

/// 参照 1 件（キーの末尾の ID・manifest）。
type Ref = (String, String);

impl Env {
    fn new() -> Self {
        let scratch = scratch_root::ScratchDir::new("fc-cli-refwin", Duration::from_secs(10));
        let images = scratch.path().join("images");
        std::fs::create_dir_all(images.join("blobs/sha256")).unwrap();
        std::fs::set_permissions(&images, std::fs::Permissions::from_mode(0o700)).unwrap();
        let state = scratch.path().join("state");
        // `@lock` より先に状態ルートを初期化しておく（`@lock` だけがあるルートは create を拒む）。
        let states =
            FileStateStore::open(StateRoot::from_override(state.clone()).unwrap()).unwrap();
        let store = ImageStore::open(&images).unwrap();
        Self {
            state,
            images,
            store,
            states,
            scratch,
        }
    }

    /// 固有の層と標準の 3 層を持つイメージをタグなしで公開する（参照が無ければ prune の対象）。
    fn seed(&self, name: &str) -> SeededImage {
        let mut tars = three_layer_tars();
        tars.push(tar_of(&[Entry::File("name", name.as_bytes())]));
        seed_image(&self.store, name, &tars, None, true)
    }

    fn create(&self, id: &str, image: &SeededImage) -> Cli {
        let bundle = self.scratch.path().join(format!("bundle-{id}"));
        std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
        std::fs::write(bundle.join("config.json"), CONFIG).unwrap();
        Cli::spawn(
            self,
            id,
            &[
                "create",
                "--image-root",
                self.images.to_str().unwrap(),
                "--image",
                image.manifest.as_str(),
                "--bundle",
                bundle.to_str().unwrap(),
                id,
            ],
        )
    }

    /// 実 CLI の `image prune` を通し、整列した stdout の行を返す。
    fn prune(&self, name: &str) -> Vec<String> {
        let args = [
            "image",
            "prune",
            "--image-root",
            self.images.to_str().unwrap(),
        ];
        let (code, out, err) = Cli::spawn(self, name, &args).finish();
        assert_eq!((code, err.as_str()), (Some(0), ""), "image prune: {out}");
        let mut lines: Vec<String> = out.lines().map(str::to_owned).collect();
        lines.sort();
        lines
    }

    /// （未確定の参照, 確定の参照）。`images` の並び順で返す。
    fn refs(&self, images: &[&SeededImage]) -> (Vec<Ref>, Vec<Ref>) {
        let guard = self.store.lock().expect("image store lock");
        let (mut unbound, mut bound) = (Vec::new(), Vec::new());
        for image in images {
            for key in guard.manifest_references(&image.manifest).containers {
                let is_unbound = guard.unbound_containers().any(|(k, _, _)| *k == key);
                // キーは `<状態ルートのハッシュ>.<ID>`。
                let id = key
                    .as_str()
                    .split_once('.')
                    .expect("scoped key")
                    .1
                    .to_owned();
                let to = if is_unbound { &mut unbound } else { &mut bound };
                to.push((id, image.manifest.as_str().to_owned()));
            }
        }
        (unbound, bound)
    }

    /// `create` を起動し、参照を登録して状態を作る前（窓の中）で待たせる。返す `@lock` を放すまで先へ進まない。
    fn enter_window(&self, id: &str, image: &SeededImage) -> (Cli, File) {
        let gate = self.store.quiesce_container_creates().expect("gate");
        let gate = gate.expect("no create is in progress");
        let mut create = self.create(id, image);
        wait_for("create to reach the gate", || {
            create.assert_running(id);
            create.has_open(&self.images.join(IMAGE_STORE_CREATE_GATE_FILE_NAME))
        });
        assert_eq!(self.refs(&[image]), (vec![], vec![]), "gate is closed");
        // `@lock` はゲートより前の処理で `create` が作っている。
        let lock = File::options()
            .write(true)
            .open(self.state.join("@lock"))
            .unwrap();
        lock.try_lock().expect("state lock is free");
        drop(gate);
        let start = Instant::now();
        wait_for("the unbound reference", || {
            create.assert_running(id);
            self.refs(&[image]).0 == [reference(id, image)]
        });
        println!(
            "info: create {id} entered the window after {:?}",
            start.elapsed()
        );
        (create, lock)
    }

    /// 窓の中の `create` を SIGSTOP で止め、止まったのを見てから `@lock` を放す。
    fn stop_in_window(&self, id: &str, image: &SeededImage) -> Cli {
        let (create, lock) = self.enter_window(id, image);
        let start = Instant::now();
        create.signal("STOP");
        wait_for("create to stop", || create.is_stopped());
        println!("info: create {id} stopped after {:?}", start.elapsed());
        // 子へ複製された fd が残っていても外れるよう、drop でなく明示的に解く。
        lock.unlock().expect("unlock");
        create
    }

    fn state_of(&self, id: &str) -> Result<ContainerState, ErrorCode> {
        self.states
            .get(&GetStateRequest::new(ContainerId::new(id).unwrap()))
            .map(|r| r.status().state())
            .map_err(|e| e.code())
    }

    /// 在庫の manifest と `blobs/sha256` が `images` とちょうど一致する。
    fn assert_inventory(&self, images: &[&SeededImage]) {
        let mut want: Vec<String> = images.iter().map(|i| i.manifest.to_string()).collect();
        want.sort();
        let guard = self.store.lock().expect("image store lock");
        let mut got: Vec<String> = guard.manifests().map(|(d, _)| d.to_string()).collect();
        got.sort();
        assert_eq!(got, want, "manifests");
        let want: BTreeSet<String> = images.iter().flat_map(|i| blobs(i)).collect();
        let got: BTreeSet<String> = std::fs::read_dir(self.images.join("blobs/sha256"))
            .unwrap()
            .map(|e| format!("sha256:{}", e.unwrap().file_name().to_str().unwrap()))
            .collect();
        assert_eq!(got, want, "blobs");
    }
}

fn reference(id: &str, image: &SeededImage) -> Ref {
    (id.to_owned(), image.manifest.as_str().to_owned())
}

/// config とレイヤーの digest。
fn blobs(image: &SeededImage) -> BTreeSet<String> {
    let all = image.layers.iter().chain([&image.config]);
    all.map(|d| d.as_str().to_owned()).collect()
}

fn blob_size(env: &Env, digest: &str) -> u64 {
    let hex = digest.strip_prefix("sha256:").unwrap();
    let path: &Path = &env.images.join("blobs/sha256").join(hex);
    std::fs::metadata(path).unwrap().len()
}

/// OCI-7・OCI-6: 実 `create` の窓の中では参照は未確定の 1 件だけで状態は無く、完了すると確定の 1 件と
/// `created` の状態になる。
#[test]
fn oci7_oci6_real_create_holds_one_unbound_ref_until_state_is_created() {
    let env = Env::new();
    let image = env.seed("a");
    let create = env.stop_in_window("c-a", &image);

    assert_eq!(
        env.refs(&[&image]),
        (vec![reference("c-a", &image)], vec![])
    );
    assert_eq!(env.state_of("c-a"), Err(ErrorCode::NotFound));

    create.signal("CONT");
    assert_eq!(create.finish(), (Some(0), String::new(), String::new()));
    assert_eq!(
        env.refs(&[&image]),
        (vec![], vec![reference("c-a", &image)])
    );
    assert_eq!(env.state_of("c-a"), Ok(ContainerState::Created));
    env.assert_inventory(&[&image]);
}

/// OCI-7・OCI-6: 実 `create` が窓にいる間は、ゲートの排他が取れず `image prune` は未確定の参照を 1 件も外さない。
/// `create` が終わると、強制終了した別の `create` の参照とイメージだけが回収される。
#[test]
fn oci7_oci6_reconcile_waits_for_the_real_create_then_reclaims_only_the_killed_one() {
    let env = Env::new();
    let (a, b) = (env.seed("a"), env.seed("b"));

    // b の create を窓の中で SIGKILL し、未確定の参照を残す。
    let (killed, lock) = env.enter_window("c-b", &b);
    drop(killed);
    lock.unlock().expect("unlock");
    let create = env.stop_in_window("c-a", &a);

    let both = vec![reference("c-a", &a), reference("c-b", &b)];
    // 取れないことを確かめるだけなので、待ちは短くする。
    let store = ImageStore::open(&env.images).unwrap();
    let store = store.with_timeout(Duration::from_secs(1));
    assert!(store.quiesce_container_creates().expect("gate").is_none());
    assert_eq!(env.prune("prune-1"), ["reclaimed-bytes\t0"]);
    assert_eq!(env.refs(&[&a, &b]), (both, vec![]));
    env.assert_inventory(&[&a, &b]);

    create.signal("CONT");
    assert_eq!(create.finish(), (Some(0), String::new(), String::new()));
    // 標準の 3 層は a と共有するので残り、消えるのは b だけの config と 1 層。
    let only_b: Vec<String> = blobs(&b).difference(&blobs(&a)).cloned().collect();
    assert_eq!(only_b.len(), 2);
    let bytes: u64 = only_b.iter().map(|d| blob_size(&env, d)).sum();
    let mut want: Vec<String> = only_b
        .iter()
        .map(|d| format!("deleted-blob\t{d}"))
        .collect();
    want.push(format!("deleted\t{}", b.manifest));
    want.push(format!("reclaimed-bytes\t{bytes}"));
    want.sort();
    assert_eq!(env.prune("prune-2"), want);
    assert_eq!(env.refs(&[&a, &b]), (vec![], vec![reference("c-a", &a)]));
    assert_eq!(env.state_of("c-a"), Ok(ContainerState::Created));
    assert_eq!(env.state_of("c-b"), Err(ErrorCode::NotFound));
    env.assert_inventory(&[&a]);
}

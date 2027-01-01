//! `up` の CLI 結線の結合試験（STACK-8・STACK-10・SEC-1・ERR-1・CLI-1・TASK-155・REPAIR-12・#4638）。
//!
//! 実バイナリ `fandhe-container up` を起動し、**副作用より前の拒否**を具体値で照合する。root・ネットワークは使わず、イメージは試験用の在庫に自前で置く
//! ため既定のテスト集合で走る（Linux のみ。非 Linux は `UNIMPLEMENTED` の固定値だけ照合する）。照合する不変条件は
//! 「拒否されたら子プロセスの起動もネットワークの作成も bundle の作成もゼロ」で、状態ルートに `.stack` が現れないことで確かめる。
//! 例外は `env/` の寿命の試験で、ネットワークを使わないサービスを本物の `create` まで通す。
//! 子プロセスを偽物に差し替えて create → start の argv の列・期限・終了コードを照合する試験は、cli crate の
//! `commands::up::launcher` の単体試験にある。実イメージでの通し確認は実機前提試験（後続 issue）。

#![cfg(unix)]

#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt as _;
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "linux")]
#[path = "../../stack/tests/support/evil_names.rs"]
mod evil_names;
#[cfg(target_os = "linux")]
#[path = "support/image_fixture.rs"]
mod image_fixture;

/// 子の上限（実行が止まっても試験が無期限に待たない。REPAIR-5）。
const RUN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// 子を起動し、期限までに終わらなければ kill して回収し、出力を集めて返す（`Command::output` の期限つき版）。
/// stdout・stderr は別スレッドで読み、満杯の pipe で子が止まらないようにする。
fn output_bounded(cmd: &mut Command) -> std::process::Output {
    use std::io::Read as _;
    use std::process::Stdio;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut so = child.stdout.take().expect("stdout");
    let mut se = child.stderr.take().expect("stderr");
    // 読み手は結果をチャネルで返し、待つ側は `recv_timeout` で期限を持つ（子孫が書き込み端を握っても止まらない。REPAIR-5）。
    let (txo, rxo) = std::sync::mpsc::channel();
    let (txe, rxe) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = so.read_to_end(&mut v);
        let _ = txo.send(v);
    });
    std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = se.read_to_end(&mut v);
        let _ = txe.send(v);
    });
    let reap = std::time::Duration::from_secs(10);
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait().expect("try_wait") {
            Some(st) => break st,
            None if start.elapsed() >= RUN_DEADLINE => {
                let _ = child.kill();
                // kill 後の回収も期限つきのポーリング（割り込み不能な子で止まらない）。
                let k = std::time::Instant::now();
                while child.try_wait().ok().flatten().is_none() && k.elapsed() < reap {
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                panic!("up did not finish within {RUN_DEADLINE:?}");
            }
            None => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    };
    std::process::Output {
        status,
        stdout: rxo
            .recv_timeout(reap)
            .expect("stdout was not collected in time"),
        stderr: rxe
            .recv_timeout(reap)
            .expect("stderr was not collected in time"),
    }
}

#[cfg(target_os = "linux")]
struct Dirs {
    /// 起動する CLI。
    cli: PathBuf,
    base: PathBuf,
    state: PathBuf,
    images: PathBuf,
    project: PathBuf,
}

#[cfg(target_os = "linux")]
impl Dirs {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!("fc-up-wiring-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("base");
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let images = base.join("images");
        std::fs::create_dir_all(images.join("blobs").join("sha256")).expect("images");
        std::fs::set_permissions(&images, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let project = base.join("project");
        std::fs::create_dir_all(&project).expect("project");
        Self {
            cli: PathBuf::from(env!("CARGO_BIN_EXE_fandhe-container")),
            state: base.join("state"),
            images,
            project,
            base,
        }
    }

    /// CLI を特権ランチャーの無いディレクトリへ置き直す。`target/debug` にランチャーもビルドされていると、CLI は
    /// rootful のインストールとみなして named volume を断るため（SUP-14）。
    fn rootless(tag: &str) -> Self {
        let mut d = Self::new(tag);
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("fc-up-wiring-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("cli dir");
        let cli = dir.join("fandhe-container");
        std::fs::hard_link(&d.cli, &cli).expect("link the cli");
        d.cli = cli;
        d
    }

    fn write_toml(&self, body: &str) -> PathBuf {
        let p = self.project.join("stack.toml");
        std::fs::write(&p, body).expect("toml");
        p
    }

    /// `up` を実行し (終了コード, stdout, stderr) を返す。
    fn up(&self, file: &Path, extra: &[&str]) -> (i32, String, String) {
        self.up_env(file, extra, &[])
    }

    /// [`Dirs::up`] に環境変数 `envs` を足して起動する。
    fn up_env(&self, file: &Path, extra: &[&str], envs: &[(&str, &str)]) -> (i32, String, String) {
        let out = output_bounded(
            Command::new(&self.cli)
                .arg("--root")
                .arg(&self.state)
                .arg("up")
                .arg("--file")
                .arg(file)
                .arg("--image-root")
                .arg(&self.images)
                .args(extra)
                .env("XDG_DATA_HOME", self.base.join("data"))
                .envs(envs.iter().copied()),
        );
        (
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// `down --project-name shop` を実行し (終了コード, stdout, stderr) を返す。
    fn down(&self, file: &Path) -> (Option<i32>, String, String) {
        let out = output_bounded(
            Command::new(&self.cli)
                .arg("--root")
                .arg(&self.state)
                .args(["down", "--project-name", "shop", "--file"])
                .arg(file)
                .env("XDG_DATA_HOME", self.base.join("data"))
                .env("FANDHE_CONTAINER_OP_LOG", self.base.join("down-op.jsonl")),
        );
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// `volume rm <name>` を実行し (終了コード, stdout, stderr) を返す。計測は `volume-op.jsonl` へ書き出させる。
    fn volume_rm(&self, name: &str) -> (Option<i32>, String, String) {
        let out = output_bounded(
            Command::new(&self.cli)
                .arg("--root")
                .arg(&self.state)
                .args(["volume", "rm", name])
                .env("XDG_DATA_HOME", self.base.join("data"))
                .env("FANDHE_CONTAINER_OP_LOG", self.base.join("volume-op.jsonl")),
        );
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    }

    /// 手で作った `.stack` を、`up` が作るのと同じ 0700 にする（緩いと状態ストアの一覧が失敗する）。
    fn seal_stack_dir(&self) {
        let mode = std::fs::Permissions::from_mode(0o700);
        std::fs::set_permissions(self.state.join(".stack"), mode).expect("chmod");
    }

    /// 拒否の後も、bundle・ネットワーク定義・コンテナの記録が一切作られていない。
    fn assert_no_side_effects(&self) {
        assert!(
            !self.state.join(".stack").exists(),
            "bundle directory must not exist"
        );
        let entries: Vec<String> = std::fs::read_dir(&self.state)
            .map(|rd| {
                rd.flatten()
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        assert!(
            entries.iter().all(|n| n.starts_with('@')),
            "no container record or network definition: {entries:?}"
        );
    }
}

#[cfg(target_os = "linux")]
impl Drop for Dirs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
        // `rootless` が置き直した CLI だけを消す（元の CLI は `CARGO_TARGET_TMPDIR` の外にある）。
        if self.cli.starts_with(env!("CARGO_TARGET_TMPDIR")) {
            let _ = std::fs::remove_file(&self.cli);
            let _ = self.cli.parent().map(std::fs::remove_dir);
        }
    }
}

#[cfg(target_os = "linux")]
fn code_line(code: &str, message: &str) -> String {
    format!(
        "{{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"{code}\",\"message\":\"{message}\"}}\n"
    )
}

/// SEC-1・STACK-8・#4638: `env_files` の最後の要素が範囲外を指す symlink なら、イメージにも子プロセスにも触れずに
/// `INVALID_ARGUMENT`（2）で拒否する。
#[cfg(target_os = "linux")]
#[test]
fn sec1_4638_env_file_symlink_to_outside_is_rejected_before_any_side_effect() {
    let d = Dirs::new("envlink");
    let secret = d.base.join("outside-secret.env");
    std::fs::write(&secret, "TOKEN=do-not-read\n").expect("secret");
    std::os::unix::fs::symlink(&secret, d.project.join("leak.env")).expect("symlink");
    let toml =
        d.write_toml("[services.web]\nimage = \"example/none:1\"\nenv_files = [\"leak.env\"]\n");
    let (exit, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
    assert_eq!(exit, 2, "{stderr}");
    assert_eq!(stdout, "");
    assert_eq!(
        stderr,
        code_line(
            "INVALID_ARGUMENT",
            "env_files entry must be a plain file under the project directory (env_files)"
        )
    );
    assert!(!stderr.contains("do-not-read"));
    d.assert_no_side_effects();
}

/// SEC-1・STACK-8・#4639: group / other が書き込める `env_files` の元ファイルは、`create --env-file` と同じく副作用の前に
/// `INVALID_ARGUMENT`（2）で拒否する（子の `create` が読む 0600 の複製だけを見ると通ってしまう）。
#[cfg(target_os = "linux")]
#[test]
fn sec1_4639_env_file_writable_by_others_is_rejected_before_any_side_effect() {
    use std::os::unix::fs::PermissionsExt as _;
    let d = Dirs::new("envmode");
    let file = d.project.join("app.env");
    std::fs::write(&file, "TOKEN=do-not-read\n").expect("app.env");
    let toml =
        d.write_toml("[services.web]\nimage = \"example/none:1\"\nenv_files = [\"app.env\"]\n");
    for mode in [0o620, 0o602] {
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).expect("chmod");
        let (exit, _, stderr) = d.up(&toml, &["--project-name", "shop"]);
        assert_eq!(exit, 2, "{mode:o}: {stderr}");
        assert_eq!(
            stderr,
            code_line(
                "INVALID_ARGUMENT",
                "env_files entry must be owned by the current user or root and not writable by group or others (env_files)"
            )
        );
        d.assert_no_side_effects();
    }
}

/// SEC-1・#4638: 途中のディレクトリが範囲外へ向く symlink でも同様に拒否する。
#[cfg(target_os = "linux")]
#[test]
fn sec1_4638_env_file_through_symlinked_directory_is_rejected() {
    let d = Dirs::new("envdir");
    let outside = d.base.join("outside");
    std::fs::create_dir_all(&outside).expect("outside");
    std::fs::write(outside.join("a.env"), "X=1\n").expect("a.env");
    std::os::unix::fs::symlink(&outside, d.project.join("sub")).expect("symlink");
    let toml =
        d.write_toml("[services.web]\nimage = \"example/none:1\"\nenv_files = [\"sub/a.env\"]\n");
    let (exit, _, stderr) = d.up(&toml, &["--project-name", "shop"]);
    assert_eq!(exit, 2, "{stderr}");
    assert!(stderr.contains("\"code\":\"INVALID_ARGUMENT\""), "{stderr}");
    d.assert_no_side_effects();
}

/// SEC-1・#4638: 字句で範囲外（`..`・絶対パス）の `env_files` は argv の組み立ての段で `INVALID_ARGUMENT`。
#[cfg(target_os = "linux")]
#[test]
fn sec1_4638_lexically_escaping_env_file_is_rejected() {
    for bad in ["../x.env", "/etc/hostname"] {
        let d = Dirs::new("envlex");
        let toml = d.write_toml(&format!(
            "[services.web]\nimage = \"example/none:1\"\nenv_files = [\"{bad}\"]\n"
        ));
        let (exit, _, stderr) = d.up(&toml, &["--project-name", "shop"]);
        assert_eq!(exit, 2, "{bad}: {stderr}");
        assert_eq!(
            stderr,
            code_line("INVALID_ARGUMENT", "service field is invalid (env_files)"),
            "{bad}"
        );
        d.assert_no_side_effects();
    }
}

/// OCI-7・STACK-8・#4638: 在庫に無いイメージは起動ゼロで `NOT_FOUND`（3）。`up` は pull しない。
#[cfg(target_os = "linux")]
#[test]
fn oci7_4638_missing_image_is_not_found_without_side_effects() {
    let d = Dirs::new("noimage");
    let toml = d.write_toml("[services.web]\nimage = \"example/none:1\"\n");
    let (exit, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
    assert_eq!(exit, 3, "{stderr}");
    assert_eq!(stdout, "");
    assert!(stderr.contains("\"code\":\"NOT_FOUND\""), "{stderr}");
    d.assert_no_side_effects();
}

/// STACK-1・CLI-1・ERR-1・MVM-1・WIN-1・#2283・#5439: Linux で受けない TOML の `isolation` は、イメージの解決
/// （未 pull なら `NOT_FOUND`）より前に `UNIMPLEMENTED`（8）で断る。Windows ホストからの中継の印があれば
/// `shared-vm` は省略時と同じく解決まで進む。値の誤りは TOML の解析で `INVALID_ARGUMENT`（2）。
#[cfg(target_os = "linux")]
#[test]
fn stack1_cli1_2283_toml_isolation_is_rejected_before_any_side_effect() {
    for value in ["vm", "shared-vm"] {
        let d = Dirs::new("isolation");
        let toml = d.write_toml(&format!(
            "[services.web]\nimage = \"example/none:1\"\nisolation = \"{value}\"\n"
        ));
        let (exit, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
        assert_eq!(exit, 8, "{value}: {stderr}");
        assert_eq!(stdout, "");
        assert_eq!(
            stderr,
            code_line(
                "UNIMPLEMENTED",
                "isolation mode is not implemented on this platform"
            ),
            "{value}"
        );
        d.assert_no_side_effects();
    }
    // WIN-1・#5439: Windows ホストからの中継の印があれば `shared-vm` は省略時と同じ段（イメージの解決の
    // `NOT_FOUND`）まで進み、`vm` は印があっても 8。
    for (value, exit_want, code) in [("shared-vm", 3, "NOT_FOUND"), ("vm", 8, "UNIMPLEMENTED")] {
        let d = Dirs::new("isolation-relayed");
        let toml = d.write_toml(&format!(
            "[services.web]\nimage = \"example/none:1\"\nisolation = \"{value}\"\n"
        ));
        let (exit, _, stderr) = d.up_env(
            &toml,
            &["--project-name", "shop"],
            &[("FANDHE_CONTAINER_INTERNAL_WINDOWS_HOST_RELAY", "1")],
        );
        assert_eq!(exit, exit_want, "{value}: {stderr}");
        assert!(
            stderr.contains(&format!("\"code\":\"{code}\"")),
            "{value}: {stderr}"
        );
        d.assert_no_side_effects();
    }
    let d = Dirs::new("isolation-bad");
    let toml = d.write_toml("[services.web]\nimage = \"example/none:1\"\nisolation = \"VM\"\n");
    let (exit, _, stderr) = d.up(&toml, &["--project-name", "shop"]);
    assert_eq!(exit, 2, "{stderr}");
    assert!(stderr.contains("\"code\":\"INVALID_ARGUMENT\""), "{stderr}");
    d.assert_no_side_effects();
}

/// STACK-8・#4630・#4638: プロジェクト名は flag ＞ TOML ＞ ディレクトリ名で決まり、不正な値は正規化せずに拒否する。
/// ディレクトリ名が規則に反し他の段が無ければ `INVALID_ARGUMENT`。flag があればディレクトリ名は見ない。
#[cfg(target_os = "linux")]
#[test]
fn stack8_4630_4638_project_name_resolution_from_the_cli() {
    let d = Dirs::new("projname");
    let bad_dir = d.base.join("My App");
    std::fs::create_dir_all(&bad_dir).expect("dir");
    let toml = bad_dir.join("stack.toml");
    std::fs::write(&toml, "[services.web]\nimage = \"example/none:1\"\n").expect("toml");
    // ディレクトリ名 `My App` は不正で、他の段が無い。
    let (exit, _, stderr) = d.up(&toml, &[]);
    assert_eq!(exit, 2, "{stderr}");
    assert_eq!(
        stderr,
        code_line("INVALID_ARGUMENT", "project name is invalid")
    );
    // flag が上位: ディレクトリ名は見ず、次の段（イメージの解決）へ進んで NOT_FOUND になる。
    let (exit, _, stderr) = d.up(&toml, &["--project-name", "shop"]);
    assert_eq!(exit, 3, "{stderr}");
    // TOML の [project].name が dir 名より上位。
    std::fs::write(
        &toml,
        "[project]\nname = \"toml-x\"\n[services.web]\nimage = \"example/none:1\"\n",
    )
    .expect("toml");
    let (exit, _, stderr) = d.up(&toml, &[]);
    assert_eq!(exit, 3, "{stderr}");
    // flag の不正は TOML の正しい値へ落とさず拒否する。
    let (exit, _, stderr) = d.up(&toml, &["--project-name", "Bad Name"]);
    assert_eq!(exit, 2, "{stderr}");
    d.assert_no_side_effects();
}

/// STACK-10・#4638: 存在しないサービスの明示対象・不正な TOML・存在しないファイルを起動ゼロで拒否する。
#[cfg(target_os = "linux")]
#[test]
fn stack10_4638_unknown_target_bad_toml_and_missing_file_are_rejected() {
    let d = Dirs::new("inputs");
    let toml = d.write_toml("[services.web]\nimage = \"example/none:1\"\n");
    let (exit, _, stderr) = d.up(&toml, &["--project-name", "shop", "ghost"]);
    assert_eq!(exit, 2, "{stderr}");
    let bad = d.project.join("bad.toml");
    std::fs::write(&bad, "[services.web]\nunknown_key = 1\n").expect("bad");
    let (exit, _, stderr) = d.up(&bad, &["--project-name", "shop"]);
    assert_eq!(exit, 2, "{stderr}");
    let (exit, _, stderr) = d.up(&d.project.join("none.toml"), &[]);
    assert_eq!(exit, 3, "{stderr}");
    assert_eq!(stderr, code_line("NOT_FOUND", "project file was not found"));
    d.assert_no_side_effects();
}

/// STACK-6・SEC-1・ERR-1・#3611: `cap_add` の既定外・`ALL`・未知名・`cap_drop` との同名を、`create --cap-add` と同じ
/// コード・文言・終了コードで副作用の前に拒否する。既定の範囲で戻す形は検査を通り、次のイメージの解決まで進む。
#[cfg(target_os = "linux")]
#[test]
fn stack6_3611_cap_add_is_checked_before_any_side_effect() {
    let d = Dirs::new("capadd");
    let deny = "adding capabilities outside the OCI default set is not allowed";
    for (caps, exit, code, message) in [
        ("cap_add = [\"SYS_ADMIN\"]", 6, "PERMISSION_DENIED", deny),
        ("cap_add = [\"ALL\"]", 6, "PERMISSION_DENIED", deny),
        (
            "cap_add = [\"CAP_BOGUS\"]",
            2,
            "INVALID_ARGUMENT",
            "capability add or drop list is invalid",
        ),
        (
            "cap_drop = [\"chown\"]\ncap_add = [\"CAP_CHOWN\"]",
            2,
            "INVALID_ARGUMENT",
            "a capability is both added and dropped; remove it from one of the lists",
        ),
        (
            "cap_drop = [\"ALL\"]\ncap_add = [\"NET_BIND_SERVICE\"]",
            3,
            "NOT_FOUND",
            "image tag not found",
        ),
    ] {
        let toml = d.write_toml(&format!(
            "[services.web]\nimage = \"example/none:1\"\n{caps}\n"
        ));
        let (got, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
        assert_eq!(stderr, code_line(code, message), "{caps}");
        assert_eq!((got, stdout.as_str()), (exit, ""), "{caps}");
        d.assert_no_side_effects();
    }
}

/// STACK-8・SEC-1・#4638: pasta のフラグはユーザー定義ネットワークに付くサービスが無ければ拒否する。
#[cfg(target_os = "linux")]
#[test]
fn stack8_4638_pasta_flag_without_user_network_is_rejected() {
    let d = Dirs::new("pasta");
    let toml = d.write_toml("[services.web]\nimage = \"example/none:1\"\n");
    let out = output_bounded(
        Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
            .arg("--root")
            .arg(&d.state)
            .arg("--pasta-path-search")
            .arg("up")
            .arg("--file")
            .arg(&toml)
            .arg("--image-root")
            .arg(&d.images)
            .args(["--project-name", "shop"]),
    );
    assert_eq!(out.status.code(), Some(2));
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        code_line(
            "INVALID_ARGUMENT",
            "pasta flags require a service on a user-defined network"
        )
    );
    d.assert_no_side_effects();
}

/// STACK-8・NET-9・REPAIR-5・#4638: 存在しない pasta の実行ファイルは、依存サービスの起動より前（副作用ゼロ）に拒否する。
#[cfg(target_os = "linux")]
#[test]
fn stack8_4638_missing_pasta_binary_is_rejected_before_any_side_effect() {
    let d = Dirs::new("pasta-bin");
    let toml = d.write_toml(
        "[networks.n]\n[services.db]\nimage = \"example/none:1\"\n\
         [services.web]\nimage = \"example/none:1\"\nnetworks = [\"n\"]\n[services.web.depends_on]\ndb = \"started\"\n",
    );
    let out = output_bounded(
        Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
            .arg("--root")
            .arg(&d.state)
            .args(["--pasta-path", "/nonexistent-dir/pasta"])
            .arg("up")
            .arg("--file")
            .arg(&toml)
            .arg("--image-root")
            .arg(&d.images)
            .args(["--project-name", "shop"]),
    );
    assert_ne!(out.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.to_lowercase().contains("pasta"), "{stderr}");
    assert!(
        !stderr.contains("info:"),
        "no service may have started: {stderr}"
    );
    d.assert_no_side_effects();
}

/// CLI-1・ERR-1・#4638: 使い方エラー（必須オプションの欠落・重複・相対の `--image-root`・未知のオプション）は 2。
#[test]
fn cli1_4638_usage_errors_exit_2() {
    let bin = env!("CARGO_BIN_EXE_fandhe-container");
    for argv in [
        vec!["up"],
        vec!["up", "--file", "a.toml"],
        vec!["up", "--image-root", "/abs"],
        vec!["up", "--file", "a", "--file", "b", "--image-root", "/abs"],
        vec!["up", "--file", "a", "--image-root", "rel"],
        vec!["up", "--file", "a", "--image-root", "/abs", "--bogus"],
        vec![
            "up",
            "--file",
            "a",
            "--image-root",
            "/abs",
            "--unpack",
            "--unpack",
        ],
    ] {
        let out = output_bounded(Command::new(bin).args(&argv));
        assert_eq!(out.status.code(), Some(2), "{argv:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("\"code\":\"INVALID_ARGUMENT\""),
            "{argv:?}"
        );
    }
}

/// 起動順の計画まで進めるための、在庫にあるイメージの digest。
#[cfg(target_os = "linux")]
fn seed(d: &Dirs) -> String {
    let store =
        fandhe_container_oci::image_management::ImageStore::open(&d.images).expect("open images");
    let tars = image_fixture::three_layer_tars();
    let seeded = image_fixture::seed_image(&store, "up-names", &tars, None, true);
    seeded.manifest.as_str().to_owned()
}

/// `[services.<name>]` と、`deps`（依存先の TOML のキーと条件）の表。
#[cfg(target_os = "linux")]
fn service_toml(image: &str, name: &str, deps: &[(&str, &str)]) -> String {
    let mut out = format!(
        "[services.{name}]\nimage = \"{image}\"\ncommand = [\"/bin/true\"]\n[services.{name}.depends_on]\n"
    );
    for (dep, condition) in deps {
        out.push_str(&format!("{dep} = \"{condition}\"\n"));
    }
    out
}

/// 失敗の stderr・終了コードを照合し、コンテナの記録も bundle も作られていないことを確かめる。
#[cfg(target_os = "linux")]
fn assert_plan_failure(d: &Dirs, body: &str, exit: i32, code: &str, message: &str) {
    let toml = d.write_toml(body);
    let (got, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
    // JSON の文字列では `\` が `\\` になる。
    assert_eq!(stderr, code_line(code, &message.replace('\\', "\\\\")));
    assert_eq!((got, stdout.as_str()), (exit, ""));
    d.assert_no_side_effects();
}

/// STACK-8・STACK-2・ERR-1・SEC-1・#5766: 未定義の依存先の名前は、制御文字・bidi 制御・4096 バイト超でも無害化して添える。
#[cfg(target_os = "linux")]
#[test]
fn stack8_5766_undefined_dependency_is_named_and_sanitized() {
    let d = Dirs::new("names-undefined");
    let image = seed(&d);
    let evil = evil_names::evil_names();
    let controls: String = evil[3]
        .chars()
        .filter(|c| c.is_control())
        .map(|c| c.escape_default().to_string())
        .collect();
    let shown = [
        "a\\nb".to_owned(),
        "a\\u{1b}[31mb".to_owned(),
        "a\\u{202e}b".to_owned(),
        format!("a{controls}b"),
        "a".repeat(253),
    ];
    assert_eq!(evil.len(), shown.len());
    for (dep, shown) in evil.iter().zip(&shown) {
        let key: String = dep
            .chars()
            .map(|c| format!("\\U{:08X}", u32::from(c)))
            .collect();
        assert_plan_failure(
            &d,
            &service_toml(&image, "web", &[(&format!("\"{key}\""), "started")]),
            2,
            "INVALID_ARGUMENT",
            &format!("depends_on references an undefined service: web -> {shown}"),
        );
    }
}

/// STACK-8・SUP-9・SEC-1・#5889: 後のサービスの label が予約キーなら、先のサービスを 1 つも作らずに拒否する。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sup9_5889_reserved_label_is_rejected_before_any_service_is_created() {
    let d = Dirs::new("reserved-label");
    let image = seed(&d);
    for key in ["stop-signal", "stop-timeout"] {
        let toml = d.write_toml(&format!(
            "{}{}[services.web.labels]\n\"io.fandhe.container.{key}\" = \"9\"\n",
            service_toml(&image, "db", &[]),
            service_toml(&image, "web", &[("db", "started")]),
        ));
        let (code, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
        let want = code_line("INVALID_ARGUMENT", "the label key is reserved");
        assert_eq!((code, stdout.as_str(), stderr), (2, "", want), "{key}");
        d.assert_no_side_effects();
    }
}

/// SUP-9・STACK-8・ERR-1・#5899: 後のサービスの停止の 2 欄が不正なら、先のサービスを 1 つも作らずに拒否する。
#[cfg(target_os = "linux")]
#[test]
fn sup9_stack8_5899_invalid_stop_fields_are_rejected_before_any_service_is_created() {
    let d = Dirs::new("stop-fields-bad");
    let image = seed(&d);
    let range = "stop timeout is out of range (stop_timeout)";
    for (field, message) in [
        ("stop_signal = \"SIGBOGUS\"", "signal is invalid"),
        ("stop_timeout = 86281", range),
    ] {
        let toml = d.write_toml(&format!(
            "{}[services.web]\nimage = \"{image}\"\ncommand = [\"/bin/true\"]\n{field}\ndepends_on = {{ db = \"started\" }}\n",
            service_toml(&image, "db", &[]),
        ));
        let (code, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
        let want = code_line("INVALID_ARGUMENT", message);
        assert_eq!((code, stdout.as_str(), stderr), (2, "", want), "{field}");
        d.assert_no_side_effects();
    }
}

/// `db` は正しいイメージ、後の `web` は `config_section` のイメージの 2 サービスで `up` を呼び、`db` も作らずに
/// `exit`・`code`・`message` で拒否することを照合する。`web_extra` は `web` の表に足す行。
#[cfg(target_os = "linux")]
fn assert_later_image_rejected(
    tag: &str,
    config_section: &str,
    web_extra: &str,
    (exit, code, message): (i32, &str, &str),
) {
    let d = Dirs::new(tag);
    let image = seed(&d);
    let store =
        fandhe_container_oci::image_management::ImageStore::open(&d.images).expect("open images");
    let tars = image_fixture::three_layer_tars();
    let bad =
        image_fixture::seed_image_with_config(&store, "up-bad", &tars, None, true, config_section);
    let toml = d.write_toml(&format!(
        "{}[services.web]\nimage = \"{}\"\ncommand = [\"/bin/true\"]\n{web_extra}\ndepends_on = {{ db = \"started\" }}\n",
        service_toml(&image, "db", &[]),
        bad.manifest.as_str(),
    ));
    let (got, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
    let want = code_line(code, message);
    assert_eq!((got, stdout.as_str(), stderr), (exit, "", want), "{tag}");
    d.assert_no_side_effects();
}

/// OCI-1・SUP-9・STACK-8・#5902: 後のサービスのイメージの `StopSignal` が不正なら、TOML の `stop_signal` の有無に
/// よらず、先のサービスを 1 つも作らずに `create` と同じ文言で拒否する。
#[cfg(target_os = "linux")]
#[test]
fn oci1_sup9_5902_invalid_image_stop_signal_is_rejected_before_any_service_is_created() {
    let want = (2, "INVALID_ARGUMENT", "image stop signal is invalid");
    let section = r#"{"StopSignal":"SIGNOPE"}"#;
    assert_later_image_rejected("image-signal", section, "", want);
    let toml_signal = "stop_signal = \"SIGINT\"";
    assert_later_image_rejected("image-signal-toml", section, toml_signal, want);
}

/// ERR-1・OCI-1・STACK-8・#5898: イメージの config の上限超えは、在庫の走査の上限ではなく config の上限の文言になる。
#[cfg(target_os = "linux")]
#[test]
fn err1_oci1_5898_image_config_limit_is_reported_as_the_config_limit() {
    let pad = "x".repeat(fandhe_container_oci::config::MAX_CONFIG_BYTES as usize);
    assert_later_image_rejected(
        "image-config-limit",
        &format!(r#"{{"WorkingDir":"/{pad}"}}"#),
        "",
        (10, "RESOURCE_EXHAUSTED", "image config limit exceeded"),
    );
}

/// SUP-9・STACK-8・CLI-1・#5899: 停止の 2 欄は本物の `create` に渡り、`stop` が既定に使う状態記録に残る。
///
/// `start` の失敗の仕方は環境で変わるので照合しない（イメージに `command` の実体が無い）。
#[cfg(target_os = "linux")]
#[test]
fn sup9_stack8_5899_stop_fields_reach_the_state_record() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{ContainerId, GetStateRequest, StateStore as _};
    let d = Dirs::new("stop-fields");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\nstop_signal = \"SIGINT\"\nstop_timeout = 90\n"
    ));
    let (_, _, stderr) = d.up(&toml, &["--project-name", "shop", "--unpack"]);
    assert!(!stderr.contains("create subprocess"), "{stderr}");
    let root = StateRoot::from_override(d.state.clone()).expect("root");
    let store = FileStateStore::open(root).expect("store");
    let id = ContainerId::new("shop.web").expect("id");
    let record = store.get(&GetStateRequest::new(id)).expect("record");
    let get = |key: &str| record.annotations().get(key).map(ToString::to_string);
    assert_eq!(get("io.fandhe.container.stop-signal").as_deref(), Some("2"));
    assert_eq!(
        get("io.fandhe.container.stop-timeout").as_deref(),
        Some("90")
    );
}

/// STACK-8・STACK-2・ERR-1・#5766: 循環の経路（先頭 8 件まで）と、未対応の `completed` の依存先を実バイナリの message で示す。
#[cfg(target_os = "linux")]
#[test]
fn stack8_5766_cycle_and_unsupported_wait_are_named() {
    let d = Dirs::new("names-plan");
    let image = seed(&d);
    let cycle = |n: usize| -> String {
        (0..n)
            .map(|i| {
                let next = format!("s{}", (i + 1) % n);
                service_toml(&image, &format!("s{i}"), &[(&next, "started")])
            })
            .collect()
    };
    for (n, path) in [
        (2, "s0 -> s1 -> s0"),
        (9, "s0 -> s1 -> s2 -> s3 -> s4 -> s5 -> s6 -> s7 (+2 more)"),
    ] {
        assert_plan_failure(
            &d,
            &cycle(n),
            2,
            "INVALID_ARGUMENT",
            &format!("depends_on contains a cycle: {path}"),
        );
    }
    let completed =
        service_toml(&image, "web", &[("db", "completed")]) + &service_toml(&image, "db", &[]);
    assert_plan_failure(
        &d,
        &completed,
        8,
        "UNIMPLEMENTED",
        "dependency condition is not supported yet: web -> db",
    );
}

/// REPAIR-4・OCI-7・STACK-8・#5776: `up` の事前検査のロックが、親の 1 組として op ログに載る。
///
/// 検査は名前順に 1 件ずつ進み最初の失敗で止まるので、最後の `c` だけを失敗させると件数が決まる。
/// 子は起動しないので、ログは親の組だけになる。
#[cfg(target_os = "linux")]
#[test]
fn repair4_5776_up_preflight_records_store_locks() {
    use fandhe_container_oci::image_management::{ImageStore, ImageTagSource, TagKey};
    use fandhe_container_oci::reference::{Digest, ImageReference, Reference};
    let d = Dirs::new("oplog");
    let image = seed(&d);
    let tag = "registry.example/lib/app:v1";
    let r = ImageReference::parse(tag).expect("ref");
    let Reference::Tag(t) = r.reference() else {
        panic!("tag expected")
    };
    ImageStore::open(&d.images)
        .expect("open images")
        .tag_image(
            &ImageTagSource::Manifest(Digest::parse(&image).expect("digest")),
            TagKey::new(r.registry().clone(), r.repository().clone(), t.clone()),
        )
        .expect("tag");
    let toml = d.write_toml(
        &[
            service_toml(tag, "a", &[]),
            service_toml(&image, "b", &[]),
            service_toml("registry.example/lib/app:v2", "c", &[]),
        ]
        .concat(),
    );
    let log = d.base.join("op.jsonl");
    let (exit, _, stderr) = d.up_env(
        &toml,
        &["--project-name", "shop"],
        &[("FANDHE_CONTAINER_OP_LOG", log.to_str().expect("utf8"))],
    );
    assert_eq!(exit, 3, "{stderr}");
    d.assert_no_side_effects();
    let text = std::fs::read_to_string(&log).expect("op log");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    // a はタグの解決と config の読み取り、b は config の読み取り、c は無いタグの解決。
    assert!(
        lines[0].starts_with(
            "{\"event\":\"op_stats\",\"op\":\"oci.store.lock\",\"success\":4,\"failure\":0,\"count\":4,"
        ),
        "{text}"
    );
    assert_eq!(
        lines[1],
        "{\"event\":\"op_stats_meta\",\"ops\":1,\"dropped_records\":0}"
    );
}

/// STACK-8・SEC-1: 本物の `create` に `env_files` と `env` の値が渡り（`env` が勝つ）、`up` の後に `env/` は残らない。
///
/// イメージに `command` の実体が無く、`start` の失敗の仕方は環境（supervisor の有無・user namespace）で変わるので照合しない。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_4787_real_create_receives_env_and_env_dir_is_gone() {
    use fandhe_container_core::traits::ContainerId;
    use fandhe_container_supervisor::container_options::store::read;
    let d = Dirs::new("env-create");
    let image = seed(&d);
    std::fs::write(d.project.join("app.env"), "TOKEN=from-file\nMODE=file\n").expect("app.env");
    std::fs::set_permissions(
        d.project.join("app.env"),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .expect("chmod");
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\nenv_files = [\"app.env\"]\n[services.web.env]\nMODE = \"inline\"\n"
    ));
    let (_, _, stderr) = d.up(&toml, &["--project-name", "shop", "--unpack"]);
    assert!(!stderr.contains("create subprocess"), "{stderr}");
    assert!(!stderr.contains("up_env_removal_failed"), "{stderr}");

    let id = ContainerId::new("shop.web").expect("id");
    let options = read(&d.state, &id).expect("read").expect("created");
    assert_eq!(options.env(), ["TOKEN=from-file", "MODE=inline"]);
    let bundle = d.state.join(".stack/bundles/shop.web");
    assert_eq!(
        std::fs::read(bundle.join("rootfs/etc/os")).expect("rootfs"),
        b"upper"
    );
    assert!(bundle.join("env").symlink_metadata().is_err());
}

/// STACK-8・OCI-7・#5908: `up` → `down` → `up` が、間に `delete` を挟まずに通る。`down` は記録と rootfs を消し、
/// 2 回目の `up` は `ALREADY_EXISTS`（記録・rootfs の残り）で断られずに作り直す。
///
/// `start` の失敗の仕方は環境で変わるので、2 回の `up` の結果が同じことだけを照合する（イメージに `command` の実体が無い）。
#[cfg(target_os = "linux")]
#[test]
fn stack8_oci7_5908_up_down_up_needs_no_delete() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{ContainerId, GetStateRequest, StateStore as _};
    let d = Dirs::new("up-down-up");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\n"
    ));
    let bundle = d.state.join(".stack/bundles/shop.web");
    let up = || {
        let (code, _, stderr) = d.up(&toml, &["--project-name", "shop", "--unpack"]);
        assert!(!stderr.contains("create subprocess"), "{stderr}");
        assert_eq!(
            std::fs::read(bundle.join("rootfs/etc/os")).expect("rootfs"),
            b"upper"
        );
        (code, stderr.lines().last().map(str::to_owned))
    };
    let first = up();
    std::fs::write(bundle.join("rootfs/marker"), "written").expect("marker");
    // 起動できなかったコンテナには子の `stop` の断りの行が出るので、stderr は警告が無いことだけを見る。
    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!(
        (code, stdout.as_str()),
        (
            Some(0),
            "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tremoved\n"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("\"level\":\"warn\""), "{stderr}");
    assert!(!bundle.join("rootfs").exists());
    let store = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("store");
    let get = GetStateRequest::new(ContainerId::new("shop.web").expect("id"));
    assert!(store.get(&get).is_err());

    assert_eq!(up(), first);
    assert!(store.get(&get).is_ok());
    assert!(!bundle.join("rootfs/marker").exists());
}

/// STACK-8・OCI-7・ERR-2・#5908: 記録の image root が無いと子の `delete` は記録を残したまま `NOT_FOUND` で断る。
/// `down` はこれを「消えていた」にせず失敗（3）で終わり、戻せば次の `down` が消す。
#[cfg(target_os = "linux")]
#[test]
fn stack8_oci7_err2_5908_down_fails_while_the_image_root_is_missing() {
    let d = Dirs::new("down-no-images");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\n"
    ));
    d.up(&toml, &["--project-name", "shop", "--unpack"]);
    let rootfs = d.state.join(".stack/bundles/shop.web/rootfs");
    let moved = d.base.join("moved");
    std::fs::rename(&d.images, &moved).expect("move images");
    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!((code, stdout.as_str()), (Some(3), ""), "{stderr}");
    assert_eq!(
        stderr.lines().last(),
        Some(
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"NOT_FOUND\",\"message\":\"stopped 1 service(s); failed to remove 1 container(s): web\"}"
        )
    );
    assert!(rootfs.exists());

    std::fs::rename(&moved, &d.images).expect("restore images");
    let (code, _, stderr) = d.down(&toml);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(!rootfs.exists());
}

/// STACK-8・SEC-1・#5908: 中断された `up` が残した `env/` は `down` が消す。`down` 自身がプロジェクトの lock を持つ間も
/// 残さず、警告も出さない。ほかのプロジェクトの `env/` は触らない。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_5908_down_removes_env_left_by_an_interrupted_up() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, StateStore as _,
    };
    let d = Dirs::new("down-env");
    let store = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("store");
    let env_of = |id: &str| d.state.join(".stack/bundles").join(id).join("env");
    for id in ["shop.web", "shop2.web"] {
        let status = ContainerStatus::created(ContainerId::new(id).expect("id"), None);
        let req = CreateStateRequest::new(status, d.base.join("bundle")).expect("request");
        store.create(&req).expect("record");
        std::fs::create_dir_all(env_of(id)).expect("env");
        std::fs::write(env_of(id).join("0.env"), "TOKEN=dummy\n").expect("0.env");
    }
    let toml = d.write_toml("[services.web]\nimage = \"i\"\n");
    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!(
        (code, stdout.as_str()),
        (
            Some(0),
            "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tremoved\n"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("up_env_removal_failed"), "{stderr}");
    assert!(!env_of("shop.web").exists());
    assert!(env_of("shop2.web").join("0.env").exists());
}

/// STACK-8・SEC-1・#5949: 別の ID の記録が使う bundle の `env/` は `down` が残し、`ALREADY_EXISTS` の警告を出す。
/// 終了コードと結果の表は変わらない。相手の bundle を確かめられないとき・別の bundle のときは今までどおり消す。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_5949_down_keeps_env_of_a_bundle_used_by_another_container() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, StateStore as _,
    };
    let d = Dirs::new("down-foreign");
    let store = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("store");
    let record = |id: &str, bundle: &Path| {
        let status = ContainerStatus::created(ContainerId::new(id).expect("id"), None);
        let req = CreateStateRequest::new(status, bundle.to_path_buf()).expect("request");
        store.create(&req).expect("record");
    };
    let toml = d.write_toml("[services.app]\nimage = \"i\"\n[services.web]\nimage = \"i\"\n");
    let bundles = d.state.join(".stack/bundles");
    let bundle = bundles.join("shop.web");
    let (app_env, web_env) = (bundles.join("shop.app/env"), bundle.join("env"));
    std::fs::create_dir_all(&bundle).expect("bundle");
    let alias = d.base.join("alias");
    std::os::unix::fs::symlink(&bundle, &alias).expect("alias");
    // 通常ファイルの下の経路は、実行者の権限に依らず `NotFound` 以外で stat に失敗する。
    let unreadable = toml.join("bundle");
    let elsewhere = d.base.join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("elsewhere");

    let warning = "\"event\":\"up_env_removal_failed\",\"code\":\"ALREADY_EXISTS\"";
    for (path, kept) in [
        (&bundle, true),
        (&alias, true),
        (&unreadable, false),
        (&elsewhere, false),
    ] {
        for env in [&app_env, &web_env] {
            std::fs::create_dir_all(env).expect("env");
            std::fs::write(env.join("mine.env"), "TOKEN=dummy\n").expect("mine.env");
        }
        d.seal_stack_dir();
        record("shop.web", &bundle);
        record("other", path);
        let (code, stdout, stderr) = d.down(&toml);
        assert_eq!(code, Some(0), "{path:?}: {stderr}");
        assert!(stdout.contains("web\tshop.web\tremoved\n"), "{stdout}");
        assert_eq!(web_env.join("mine.env").exists(), kept, "{path:?}");
        assert_eq!(stderr.contains(warning), kept, "{path:?}: {stderr}");
        assert!(!app_env.exists(), "{path:?}");
        assert!(d.state.join("other").exists(), "{path:?}");
        std::fs::remove_dir_all(d.state.join("other")).expect("remove the record");
    }
}

/// STACK-8・OCI-7・ERR-2・#5908・#5911・#5999: 子の `delete` が 0 で終わっても bundle の `rootfs/`（共有なら
/// `.fandhe-overlay`）が残っていれば、`down` は `removed` と言わず `FAILED_PRECONDITION`（5）で終わる。記録が消えた 2 回目も同じで、手で消せば成功する。
///
/// 記録はイメージの展開の印を持たないので、本物の `delete` は rootfs に触れずに成功する（実行者の権限に依らない）。
#[cfg(target_os = "linux")]
#[test]
fn stack8_oci7_5911_down_fails_while_a_rootfs_remains() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, StateStore as _,
    };
    let d = Dirs::new("down-residue");
    let store = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("store");
    let status = ContainerStatus::created(ContainerId::new("shop.web").expect("id"), None);
    let req = CreateStateRequest::new(status, d.base.join("bundle")).expect("request");
    store.create(&req).expect("record");
    let rootfs = d.state.join(".stack/bundles/shop.web/rootfs");
    std::fs::create_dir_all(&rootfs).expect("rootfs");
    let toml = d.write_toml("[services.web]\nimage = \"i\"\n");
    for round in ["with a record", "without a record"] {
        let (code, stdout, stderr) = d.down(&toml);
        assert_eq!((code, stdout.as_str()), (Some(5), ""), "{round}: {stderr}");
        assert_eq!(
            stderr.lines().last(),
            Some(
                "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"stopped 1 service(s); failed to remove 1 container(s): web\"}"
            ),
            "{round}"
        );
        assert!(!d.state.join("shop.web").exists(), "{round}");
    }
    std::fs::remove_dir(&rootfs).expect("remove rootfs");
    let layers = d.state.join(".stack/bundles/shop.web/.fandhe-overlay");
    std::fs::create_dir(&layers).expect("layers");
    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!((code, stdout.as_str()), (Some(5), ""), "{stderr}");
    std::fs::remove_dir(&layers).expect("remove layers");
    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!(
        (code, stdout.as_str()),
        (
            Some(0),
            "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tabsent\n"
        ),
        "{stderr}"
    );
}

/// 本物の `up --unpack` を 1 回行い、(終了コード, stderr の最後の行) を返す。`create` の子は成功していること
/// （共有の `create` は、user namespace に入れないホストでは断られるので使わない）。
///
/// イメージに `command` の実体が無く、`start` の失敗の仕方は環境で変わるので、呼び出し側は 2 回の結果の一致だけを見る。
#[cfg(target_os = "linux")]
fn up_shop(d: &Dirs, toml: &Path) -> (i32, Option<String>) {
    let (code, _, stderr) = d.up(toml, &["--project-name", "shop", "--unpack"]);
    assert!(!stderr.contains("create subprocess"), "{stderr}");
    (code, stderr.lines().last().map(str::to_owned))
}

/// STACK-8・OCI-2・OCI-7・ERR-1・#5999: 既定の `up` は rootfs を共有し（bundle の `rootfs/` は空で、層は `.fandhe-overlay`）、
/// `down` の後にもう一度通る。`start` が失敗したら `--unpack` を案内する。`up --unpack` は複製し、案内しない。
///
/// user namespace に入れないホストでは、共有の `create` が残骸を残さずに断る。どちらになるかは実行環境で決まる。
#[cfg(target_os = "linux")]
#[test]
fn stack8_oci2_oci7_5999_up_shares_the_rootfs_unless_unpack() {
    let d = Dirs::new("up-shared");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\n"
    ));
    let bundle = d.state.join(".stack/bundles/shop.web");
    let hint = "up with --unpack";
    for round in 0..2 {
        let (code, _, stderr) = d.up(&toml, &["--project-name", "shop"]);
        if !stderr.contains("create subprocess") {
            assert!(bundle.join(".fandhe-overlay/upper").is_dir(), "{stderr}");
            let mut rootfs = std::fs::read_dir(bundle.join("rootfs")).expect("rootfs");
            assert!(rootfs.next().is_none(), "{round}");
            assert!(stderr.contains(hint), "{stderr}");
            let (code, _, stderr) = d.down(&toml);
            assert_eq!(code, Some(0), "{round}: {stderr}");
        } else {
            assert_eq!(code, 5, "{stderr}");
            let refused = "cannot extract image layers in a user namespace";
            assert!(stderr.contains(refused), "{stderr}");
        }
        for left in ["rootfs", ".fandhe-overlay"] {
            assert!(!bundle.join(left).exists(), "{round}: {left}");
        }
    }

    let (_, last) = up_shop(&d, &toml);
    assert!(!last.expect("start fails").contains(hint));
    assert!(!bundle.join(".fandhe-overlay").exists());
    let body = std::fs::read(bundle.join("rootfs/etc/os")).expect("rootfs");
    assert_eq!(body, b"upper");
}

/// STACK-8・OCI-7・#5911: 記録だけが消えて `rootfs/` が残った（rootfs を消し切る前に止まった `delete` と同じ形）後、
/// `down` は 5 で失敗を知らせ、次の `up` は断らずに通る。core が孤児と確かめた木を回収し、展開し直す。
#[cfg(target_os = "linux")]
#[test]
fn stack8_oci7_5911_up_reclaims_a_rootfs_left_without_a_record() {
    let d = Dirs::new("up-reclaim");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\n"
    ));
    let rootfs = d.state.join(".stack/bundles/shop.web/rootfs");
    let first = up_shop(&d, &toml);
    std::fs::write(rootfs.join("written"), "by the container").expect("written");
    std::fs::remove_dir_all(d.state.join("shop.web")).expect("remove the record");

    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!((code, stdout.as_str()), (Some(5), ""), "{stderr}");
    assert!(rootfs.join("written").exists());

    assert_eq!(up_shop(&d, &toml), first);
    assert!(d.state.join("shop.web").exists());
    assert_eq!(
        std::fs::read(rootfs.join("etc/os")).expect("rootfs"),
        b"upper"
    );
    assert!(!rootfs.join("written").exists());
}

/// STACK-8・OCI-7・SEC-1・#5911: 展開の印が無い `rootfs/`（core が作ったと確かめられない木）は、`up` が消さない。
/// 子の `create` が `ALREADY_EXISTS`（4）で断り、中身は残り、記録は作られない。
#[cfg(target_os = "linux")]
#[test]
fn stack8_oci7_sec1_5911_up_keeps_a_rootfs_it_cannot_verify() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    let d = Dirs::new("up-unverified");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\n"
    ));
    // 状態ルートは本物のストアに作らせる（手で作ると権限の検査で先に断られる）。
    FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root")).expect("store");
    let rootfs = d.state.join(".stack/bundles/shop.web/rootfs");
    std::fs::create_dir_all(&rootfs).expect("rootfs");
    std::fs::write(rootfs.join("kept"), "user data").expect("kept");
    d.seal_stack_dir();

    let (code, stdout, stderr) = d.up(&toml, &["--project-name", "shop", "--unpack"]);
    assert_eq!((code, stdout.as_str()), (4, ""), "{stderr}");
    assert_eq!(
        stderr.lines().last(),
        Some(
            code_line(
                "ALREADY_EXISTS",
                "failed to launch a service: web (the create subprocess failed)"
            )
            .trim_end()
        )
    );
    assert_eq!(
        std::fs::read(rootfs.join("kept")).expect("kept"),
        b"user data"
    );
    assert!(!d.state.join("shop.web").exists());
}

/// STACK-8・SEC-1・OCI-7・#5915: `rootfs/` が残る bundle を別の ID の記録が指していれば、`up` は副作用の前に
/// `ALREADY_EXISTS`（4）で断り、`config.json`・`env/`・`rootfs/` に触れない。別名の経路でも、相手の bundle を
/// 確かめられないときも同じ。先に起動するサービス（`app`）の bundle と記録、ボリュームも作らない。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_oci7_5915_up_keeps_a_bundle_used_by_another_container() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, StateStore as _,
    };
    let d = Dirs::rootless("up-foreign");
    let image = seed(&d);
    let service = format!("image = \"{image}\"\ncommand = [\"/no-such-command\"]\n");
    let toml = d.write_toml(&format!(
        "[services.app]\n{service}volumes = [\"db:/data\"]\n[services.web]\n{service}[volumes.db]\n"
    ));
    let store = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("store");
    let other = ContainerId::new("other").expect("id");
    let record = |bundle: &Path| {
        let status = ContainerStatus::created(other.clone(), None);
        let req = CreateStateRequest::new(status, bundle.to_path_buf()).expect("request");
        store.create(&req).expect("record");
    };
    let bundle = d.state.join(".stack/bundles/shop.web");
    let files = ["config.json", "env/mine.env", "rootfs/kept"];
    for f in files {
        let f = bundle.join(f);
        std::fs::create_dir_all(f.parent().expect("parent")).expect("bundle");
        std::fs::write(f, "user data").expect("file");
    }
    d.seal_stack_dir();
    let alias = d.base.join("alias");
    std::os::unix::fs::symlink(&bundle, &alias).expect("alias");
    // 通常ファイルの下の経路は、実行者の権限に依らず `NotFound` 以外で stat に失敗する。
    let unreadable = toml.join("bundle");

    let used = "the service bundle is used by another container (web -> other)";
    let unverified = "cannot verify that no other container uses the service bundle (web)";
    for (path, message) in [(&bundle, used), (&alias, used), (&unreadable, unverified)] {
        record(path);
        let (code, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (4, "", code_line("ALREADY_EXISTS", message).as_str()),
            "{path:?}"
        );
        for f in files {
            let body = std::fs::read(bundle.join(f)).expect(f);
            assert_eq!(body, b"user data", "{path:?}: {f}");
        }
        assert!(!d.state.join(".stack/bundles/shop.app").exists());
        assert!(!d.state.join("shop.app").exists());
        assert!(!volume_root(&d).join("shop.db").exists());
        std::fs::remove_dir_all(d.state.join("other")).expect("remove the record");
    }

    // 相手の bundle がもう無ければ別物とみなし、断らずに進む（`app` の create まで届く）。
    record(&d.base.join("gone"));
    d.up(&toml, &["--project-name", "shop", "--unpack"]);
    assert!(d.state.join("shop.app").exists());
}

/// STACK-8・SEC-1・OCI-7・#5949: `rootfs/` が無くても、別の ID の記録が指す bundle なら `up` は副作用の前に
/// `ALREADY_EXISTS`（4）で断り、`config.json` と `env/` に触れない（別名の経路でも、ディレクトリがまだ無くても）。
/// 相手の bundle を確かめられないだけなら、断らずに進む。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_oci7_5949_up_keeps_a_shared_bundle_without_rootfs() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, StateStore as _,
    };
    let d = Dirs::rootless("up-foreign-no-rootfs");
    let image = seed(&d);
    let service = format!("image = \"{image}\"\ncommand = [\"/no-such-command\"]\n");
    let toml = d.write_toml(&format!(
        "[services.app]\n{service}volumes = [\"db:/data\"]\n[services.web]\n{service}[volumes.db]\n"
    ));
    let store = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("store");
    let other = ContainerId::new("other").expect("id");
    let record = |bundle: &Path| {
        let status = ContainerStatus::created(other.clone(), None);
        let req = CreateStateRequest::new(status, bundle.to_path_buf()).expect("request");
        store.create(&req).expect("record");
    };
    let bundle = d.state.join(".stack/bundles/shop.web");
    let files = ["config.json", "env/mine.env"];
    let alias = d.base.join("alias");
    std::os::unix::fs::symlink(&bundle, &alias).expect("alias");
    let refused = |path: &Path, present: bool| {
        record(path);
        let (code, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
        let message = "the service bundle is used by another container (web -> other)";
        assert_eq!(
            (code, stdout.as_str(), stderr.as_str()),
            (4, "", code_line("ALREADY_EXISTS", message).as_str()),
            "{path:?}"
        );
        assert_eq!(bundle.exists(), present, "{path:?}");
        assert!(!d.state.join(".stack/bundles/shop.app").exists());
        assert!(!d.state.join("shop.app").exists());
        assert!(!volume_root(&d).join("shop.db").exists());
        std::fs::remove_dir_all(d.state.join("other")).expect("remove the record");
    };

    refused(&bundle, false);

    for f in files {
        let f = bundle.join(f);
        std::fs::create_dir_all(f.parent().expect("parent")).expect("bundle");
        std::fs::write(f, "user data").expect("file");
    }
    d.seal_stack_dir();
    for path in [&bundle, &alias] {
        refused(path, true);
        for f in files {
            let body = std::fs::read(bundle.join(f)).expect(f);
            assert_eq!(body, b"user data", "{path:?}: {f}");
        }
        assert!(!bundle.join("rootfs").exists());
    }

    // 通常ファイルの下の経路は、実行者の権限に依らず `NotFound` 以外で stat に失敗する。
    record(&toml.join("bundle"));
    d.up(&toml, &["--project-name", "shop", "--unpack"]);
    assert!(d.state.join("shop.app").exists());
}

/// STACK-8・SEC-1・OCI-7・#5949: 別のプロセスが bundle の所有ロックを持つ間（手の `create` が記録を作る間など）、`up` は
/// `config.json` と `env/` を書き換えず、`rootfs/` も展開しない。ロックが空けば同じ bundle で通る。
///
/// 終了コードだけでは判定しない。書き換えた後に子の `create` が同じロックで断られても 5 になるため。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_oci7_5949_up_does_not_write_into_a_locked_bundle() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    let d = Dirs::new("up-locked");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\n"
    ));
    FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root")).expect("store");
    let bundle = d.state.join(".stack/bundles/shop.web");
    let files = ["config.json", "env/mine.env"];
    for f in files {
        let f = bundle.join(f);
        std::fs::create_dir_all(f.parent().expect("parent")).expect("bundle");
        std::fs::write(f, "user data").expect("file");
    }
    d.seal_stack_dir();
    let holder = std::fs::File::open(&bundle).expect("bundle");
    holder.try_lock().expect("lock");

    let (code, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
    for f in files {
        assert_eq!(
            std::fs::read(bundle.join(f)).ok().as_deref(),
            Some(&b"user data"[..]),
            "{f}: {stderr}"
        );
    }
    assert!(!bundle.join("rootfs").exists(), "{stderr}");
    assert!(!d.state.join("shop.web").exists(), "{stderr}");
    assert_eq!((code, stdout.as_str()), (5, ""), "{stderr}");
    assert_eq!(
        stderr.lines().last(),
        Some(
            code_line(
                "FAILED_PRECONDITION",
                "failed to launch a service: web (failed to prepare the service bundle)"
            )
            .trim_end()
        )
    );

    drop(holder);
    up_shop(&d, &toml);
    assert!(d.state.join("shop.web").exists());
    assert!(bundle.join("rootfs").exists());
    assert!(!bundle.join("env").exists());
}

/// STACK-8・#5911: 起動済みのプロジェクトへの 2 回目の `up` は、記録があるので `ALREADY_EXISTS`（4）で断る。
/// 使用中の `rootfs/` を残りと取り違えず、触れない。
#[cfg(target_os = "linux")]
#[test]
fn stack8_5911_second_up_is_already_exists_and_keeps_the_rootfs() {
    let d = Dirs::new("up-twice");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\n"
    ));
    let rootfs = d.state.join(".stack/bundles/shop.web/rootfs");
    up_shop(&d, &toml);
    std::fs::write(rootfs.join("written"), "by the container").expect("written");

    let (code, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
    assert_eq!((code, stdout.as_str()), (4, ""), "{stderr}");
    assert_eq!(
        stderr.lines().last(),
        Some(
            code_line(
                "ALREADY_EXISTS",
                "a container for the service already exists (web)"
            )
            .trim_end()
        )
    );
    assert!(rootfs.join("written").exists());
}

/// STACK-8・CRI-7・#4950: `down` は消したコンテナの attach の記録だけを外し、ボリュームの中身と、ほかのコンテナの記録は
/// 残す。記録を外せないときは、ボリュームを使う定義なら失敗を知らせ、使わない定義なら `down` を止めない。
#[cfg(target_os = "linux")]
#[test]
fn stack8_cri7_4950_down_detaches_and_keeps_volumes() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        AccessMode, ContainerId, GuestPath, VolumeAttachRequest, VolumeCreateRequest, VolumeName,
        VolumeProvider as _, VolumeSource,
    };
    use fandhe_container_core::volume_store::{FileVolumeStore, VolumeRoot};

    let d = Dirs::new("down-volumes");
    let image = seed(&d);
    let service =
        format!("[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\n");
    let toml = d.write_toml(&service);
    up_shop(&d, &toml);

    let root = volume_root(&d);
    let state = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("state");
    let volume_root = VolumeRoot::from_path(&root).expect("root");
    let store = FileVolumeStore::open(&volume_root, &state, Default::default()).expect("store");
    let volume = VolumeName::new("shop.db").expect("volume");
    store
        .create(&VolumeCreateRequest::new(volume.clone()))
        .expect("create");
    for id in ["shop.web", "other.web"] {
        store
            .attach(&VolumeAttachRequest::new(
                ContainerId::new(id).expect("id"),
                VolumeSource::named(volume.clone()),
                GuestPath::new("/data").expect("path"),
                AccessMode::ReadWrite,
            ))
            .expect("attach");
    }
    let kept = root.join("shop.db/_data/kept");
    std::fs::write(&kept, "user data").expect("kept");
    assert_eq!(attachments(&d, "shop.db"), 2);

    let (code, stdout, stderr) = d.down(&toml);
    let table = |result: &str| format!("SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\t{result}\n");
    assert_eq!((code, stdout), (Some(0), table("removed")), "{stderr}");
    assert_eq!(attachments(&d, "shop.db"), 1);
    assert_eq!(std::fs::read(&kept).expect("kept"), b"user data");
    // 計測は `down` の終わりに書き出す（REPAIR-4）。
    let ops = std::fs::read_to_string(d.base.join("down-op.jsonl")).expect("op log");
    let detached = "\"op\":\"volume_detach_container\",\"success\":1,\"failure\":0,\"count\":1,";
    assert_eq!(ops.matches(detached).count(), 1, "{ops}");

    // 他ユーザーが書ける管理ルートは信頼しない（SEC-4）。定義に無いサービスの記録を確かめられないことは警告で知らせる（#5932）。
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    let warning = "{\"level\":\"warn\",\"event\":\"volume_detach_failed\",\"code\":\"PERMISSION_DENIED\",\"message\":\"volume attachments could not be checked\"}\n";
    assert_eq!(
        d.down(&toml),
        (Some(0), table("absent"), warning.to_owned())
    );
    let toml = d.write_toml(&format!(
        "{service}volumes = [\"db:/data\"]\n[volumes.db]\n"
    ));
    let (code, stdout, stderr) = d.down(&toml);
    let message = "stopped 1 service(s); failed to remove 1 container(s): web";
    assert_eq!(
        (code, stdout, stderr),
        (
            Some(6),
            String::new(),
            warning.to_owned() + &code_line("PERMISSION_DENIED", message)
        )
    );
}

/// STACK-8・CRI-7・SEC-1・#5932: `down` は、定義から消したサービスの attach の記録を、コンテナがもう無いと確かめられた
/// ときだけ外す。状態の記録がある・壊れている・`rootfs/` が残る・ほかの状態ルートやプロジェクトの記録・今の状態ルートで付けたと
/// 確かめられない記録（識別子の不一致・記録や状態ルートに識別子が無い・壊れている・symlink）は残し、
/// `volume rm`・`down --volumes` は中身を消さずに 5 で断る。終了コードと stdout は変えない。
///
/// ボリュームは記録の持ち主の ID と同じ名前にする。消せるようになったボリュームの `volume rm` の成功は、user namespace が
/// 要るので実機前提の試験が確かめる。
#[cfg(target_os = "linux")]
#[test]
fn stack8_cri7_sec1_5932_down_detaches_services_removed_from_the_definition() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        AccessMode, ContainerId, ContainerStatus, CreateStateRequest, GuestPath, StateStore as _,
        VolumeAttachRequest, VolumeCreateRequest, VolumeName, VolumeProvider as _, VolumeSource,
    };
    use fandhe_container_core::volume_store::{FileVolumeStore, VolumeRoot};

    let d = Dirs::rootless("down-stale");
    let root = volume_root(&d);
    let open = |state: &Path| {
        FileStateStore::open(StateRoot::from_override(state.to_path_buf()).expect("root"))
            .expect("state")
    };
    let states = open(&d.state);
    let attach = |state: &FileStateStore, id: &str, volume: &str| {
        let place = VolumeRoot::from_path(&root).expect("root");
        let store = FileVolumeStore::open(&place, state, Default::default()).expect("store");
        let volume = VolumeName::new(volume).expect("volume");
        store
            .create(&VolumeCreateRequest::new(volume.clone()))
            .expect("create");
        store
            .attach(&VolumeAttachRequest::new(
                ContainerId::new(id).expect("id"),
                VolumeSource::named(volume.clone()),
                GuestPath::new("/data").expect("path"),
                AccessMode::ReadWrite,
            ))
            .expect("attach");
        let kept = store.data_path(&volume).expect("data").join("kept");
        std::fs::write(kept, "user data").expect("kept");
    };
    let kept = [
        "shop.live",
        "shop.broken",
        "shop.foreign",
        "shop.legacy",
        "shop.rest",
        "other.old",
    ];
    for id in kept.iter().chain(&["shop.old"]) {
        attach(&states, id, id);
    }
    attach(&open(&d.base.join("state-b")), "shop.old", "shop.elsewhere");
    for id in ["shop.live", "shop.broken"] {
        let status = ContainerStatus::created(ContainerId::new(id).expect("id"), None);
        let req = CreateStateRequest::new(status, d.base.join("bundle")).expect("request");
        states.create(&req).expect("record");
    }
    std::fs::write(d.state.join("shop.broken/state.json"), "{").expect("break the record");
    std::fs::create_dir_all(d.state.join(".stack/bundles/shop.rest/rootfs")).expect("rootfs");
    d.seal_stack_dir();
    // 別のホストの同じパスの状態ルートで付けた記録と、識別子の項目が無い古い記録。
    let id_file = d.state.join("@store-id");
    let id = std::fs::read_to_string(&id_file).expect("store id");
    let field = format!(",\"store_id\":\"{id}\"");
    let foreign = field.replace(&id, &"0".repeat(32));
    for (volume, with) in [("shop.foreign", foreign.as_str()), ("shop.legacy", "")] {
        let mut dir = std::fs::read_dir(root.join(volume).join("_attachments")).expect("records");
        let record = dir.next().expect("record").expect("entry").path();
        let text = std::fs::read_to_string(&record).expect("read");
        assert!(text.contains(&field), "{text}");
        std::fs::write(&record, text.replace(&field, with)).expect("rewrite");
    }
    let assert_kept = |what: &str| {
        for volume in kept.iter().chain(&["shop.elsewhere"]) {
            assert_eq!(attachments(&d, volume), 1, "{what}: {volume}");
            let data = std::fs::read(root.join(volume).join("_data/kept"));
            assert_eq!(data.expect("kept"), b"user data", "{what}: {volume}");
        }
    };

    // 全サービスを消した定義。
    let down = |kept: &str| {
        let warning = format!(
            "{{\"level\":\"warn\",\"event\":\"volume_detach_failed\",\"code\":\"UNAVAILABLE\",\"message\":\"volume attachments of containers outside the project file were kept: {kept}; if nothing uses them, add the services back to the project file and run down\"}}\n"
        );
        let table = "SERVICE\tCONTAINER\tRESULT\n".to_owned();
        assert_eq!(d.down(&d.write_toml("")), (Some(0), table, warning));
    };
    // 状態ルートの識別子を確かめられない間は、どれも外さず、識別子も作らない。
    let all = "shop.broken, shop.foreign, shop.legacy, shop.old, shop.rest";
    let saved = d.base.join("saved-id");
    std::fs::rename(&id_file, &saved).expect("save");
    down(all);
    assert!(!id_file.exists());
    std::os::unix::fs::symlink(&saved, &id_file).expect("symlink");
    down(all);
    std::fs::remove_file(&id_file).expect("unlink");
    std::fs::copy(&saved, &id_file).expect("same mode");
    std::fs::write(&id_file, "broken").expect("broken id");
    down(all);
    assert_eq!(attachments(&d, "shop.old"), 1);
    std::fs::rename(&saved, &id_file).expect("restore");

    down("shop.broken, shop.foreign, shop.legacy, shop.rest");
    assert_eq!(attachments(&d, "shop.old"), 0);
    assert_kept("down");
    let attached = code_line("FAILED_PRECONDITION", "volume is still attached");
    for volume in kept.iter().chain(&["shop.elsewhere"]) {
        let refused = (Some(5), String::new(), attached.clone());
        assert_eq!(d.volume_rm(volume), refused, "{volume}");
    }
    assert_ne!(d.volume_rm("shop.old").0, Some(5));

    // 定義にあるサービスの `rootfs/` の残りは、今までどおり失敗に数え、記録も残す（#5911）。
    let (code, _, stderr) = d.down(&d.write_toml("[services.rest]\nimage = \"i\"\n"));
    let message = "stopped 1 service(s); failed to remove 1 container(s): rest";
    assert_eq!(code, Some(5), "{stderr}");
    assert!(
        stderr.ends_with(&code_line("FAILED_PRECONDITION", message)),
        "{stderr}"
    );
    // 定義の外で動きうるコンテナが使うボリュームは、`--volumes` でも消えない。
    let toml = "[services.web]\nimage = \"i\"\nvolumes = [\"live:/data\"]\n[volumes.live]\n";
    let (code, _, stderr) = down_volumes(&d, &d.write_toml(toml));
    assert_eq!(code, Some(5), "{stderr}");
    assert!(stderr.contains(&attached), "{stderr}");
    assert_kept("after all");

    // 警告の案内どおり、サービスを定義に戻して `down` すると外れる。
    let toml = "[services.legacy]\nimage = \"i\"\nvolumes = [\"legacy:/data\"]\n[volumes.legacy]\n";
    let (code, _, stderr) = d.down(&d.write_toml(toml));
    assert_eq!(code, Some(0), "{stderr}");
    assert_eq!(attachments(&d, "shop.legacy"), 0);
}

/// STACK-8・SEC-1・#5932: 記録を持つコンテナが上限（1024 件）を超えると、`down` は 1 件も外さずに警告を 1 行出し、成功で終わる。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_5932_down_detaches_nothing_over_the_listing_limit() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        AccessMode, ContainerId, GuestPath, VolumeAttachRequest, VolumeCreateRequest, VolumeName,
        VolumeProvider as _, VolumeSource,
    };
    use fandhe_container_core::volume_store::{
        FileVolumeStore, MAX_ATTACHED_CONTAINERS, VolumeRoot,
    };

    let d = Dirs::rootless("down-limit");
    let state = StateRoot::from_override(d.state.clone()).expect("root");
    let state = FileStateStore::open(state).expect("state");
    let place = VolumeRoot::from_path(&volume_root(&d)).expect("root");
    let store = FileVolumeStore::open(&place, &state, Default::default()).expect("store");
    let volume = VolumeName::new("shop.db").expect("volume");
    store
        .create(&VolumeCreateRequest::new(volume.clone()))
        .expect("create");
    let id = |n: usize| ContainerId::new(format!("shop.old{n}")).expect("id");
    for n in 0..=MAX_ATTACHED_CONTAINERS {
        store
            .attach(&VolumeAttachRequest::new(
                id(n),
                VolumeSource::named(volume.clone()),
                GuestPath::new("/data").expect("path"),
                AccessMode::ReadWrite,
            ))
            .expect("attach");
    }
    let table = "SERVICE\tCONTAINER\tRESULT\n";
    let warning = "{\"level\":\"warn\",\"event\":\"volume_detach_failed\",\"code\":\"RESOURCE_EXHAUSTED\",\"message\":\"volume attachments could not be checked\"}\n";
    let file = d.write_toml("");
    assert_eq!(
        d.down(&file),
        (Some(0), table.to_owned(), warning.to_owned())
    );
    assert_eq!(attachments(&d, "shop.db"), 1025);

    // 上限ちょうどなら全部外す。
    store.detach_container(&id(0)).expect("detach one");
    assert_eq!(d.down(&file), (Some(0), table.to_owned(), String::new()));
    assert_eq!(attachments(&d, "shop.db"), 0);
}

/// CRI-7・ERR-1・SEC-4・#5921: 実バイナリの `volume rm` は、使用中のボリュームを消さずに `FAILED_PRECONDITION`（5）で
/// 断り、無い名前・無い管理ルートは何も作らずに `NOT_FOUND`（3）で返す。他ユーザーが書ける管理ルートには触れない。
/// 未使用のボリュームを消す経路は user namespace が要るので、実機前提の試験が確かめる。
#[cfg(target_os = "linux")]
#[test]
fn cri7_err1_5921_volume_rm_refuses_attached_and_missing_volumes() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        AccessMode, ContainerId, GuestPath, VolumeAttachRequest, VolumeCreateRequest, VolumeName,
        VolumeProvider as _, VolumeSource,
    };
    use fandhe_container_core::volume_store::{FileVolumeStore, VolumeRoot};

    let d = Dirs::rootless("volume-rm");
    let not_found = code_line("NOT_FOUND", "volume not found");
    let refused = |name: &str, code: i32, line: &str| {
        assert_eq!(
            d.volume_rm(name),
            (Some(code), String::new(), line.to_owned()),
            "{name}"
        );
    };
    refused("shop.db", 3, &not_found);
    assert!(!d.base.join("data").exists() && !d.state.exists());

    let root = volume_root(&d);
    let state = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("state");
    let volume_root = VolumeRoot::from_path(&root).expect("root");
    let store = FileVolumeStore::open(&volume_root, &state, Default::default()).expect("store");
    let volume = VolumeName::new("shop.db").expect("volume");
    store
        .create(&VolumeCreateRequest::new(volume.clone()))
        .expect("create");
    store
        .attach(&VolumeAttachRequest::new(
            ContainerId::new("shop.web").expect("id"),
            VolumeSource::named(volume),
            GuestPath::new("/data").expect("path"),
            AccessMode::ReadWrite,
        ))
        .expect("attach");
    let kept = root.join("shop.db/_data/kept");
    std::fs::write(&kept, "user data").expect("kept");
    let entries = || {
        let mut names: Vec<_> = std::fs::read_dir(&root)
            .expect("volume root")
            .map(|e| e.expect("entry").file_name())
            .collect();
        names.sort();
        names
    };
    let before = entries();

    let attached = code_line("FAILED_PRECONDITION", "volume is still attached");
    refused("shop.db", 5, &attached);
    // 計測は `volume rm` の終わりに書き出す（REPAIR-4）。
    let ops = std::fs::read_to_string(d.base.join("volume-op.jsonl")).expect("op log");
    let failed = "\"op\":\"volume_remove\",\"success\":0,\"failure\":1,\"count\":1,";
    assert_eq!(ops.matches(failed).count(), 1, "{ops}");
    refused("shop.none", 3, &not_found);

    // 他ユーザーが書ける管理ルートは信頼しない（SEC-4）。
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).expect("chmod");
    let exposed = "volume root must not be accessible by group or others";
    refused("shop.db", 6, &code_line("PERMISSION_DENIED", exposed));
    assert_eq!(
        (entries(), attachments(&d, "shop.db")),
        (before, 1),
        "nothing is removed or left behind"
    );
    assert_eq!(std::fs::read(&kept).expect("kept"), b"user data");
}

/// SUP-14・SEC-5・REPAIR-1・#5934: CLI の隣の特権ランチャーから決まる拒否は、`volume rm`・`up`・`create -p`・
/// `network create` でそろう。信頼できないランチャーは rootless へ落とさず `FAILED_PRECONDITION`（5）、信頼できる
/// ランチャーは rootful として、未対応の操作だけを `UNIMPLEMENTED`（8）で断る。拒否した操作は何も作らない。
#[cfg(target_os = "linux")]
#[test]
fn sup14_sec5_5934_launcher_beside_cli_decides_every_refusal() {
    let d = Dirs::rootless("launcher");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[volumes.db]\n[services.web]\nimage = \"{image}\"\ncommand = [\"/bin/true\"]\nvolumes = [\"db:/data\"]\n"
    ));
    let launcher = LauncherFile(d.cli.with_file_name("fandhe-container-launcher"));
    std::fs::write(&launcher.0, "#!/bin/sh\nexit 1\n").expect("launcher");
    let run = |args: &[&str]| {
        let out = output_bounded(
            Command::new(&d.cli)
                .arg("--root")
                .arg(&d.state)
                .args(args)
                .env("XDG_DATA_HOME", d.base.join("data")),
        );
        assert!(out.stdout.is_empty(), "{args:?}");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let publish = |spec| {
        let bundle = "/nonexistent-bundle";
        run(&[
            "create",
            "--bundle",
            bundle,
            "--network",
            "web",
            "-p",
            spec,
            "c1",
        ])
    };
    let create_line = |code: &str, message: &str| {
        code_line(code, message).replace(
            "\"event\":\"cli_error\",",
            "\"event\":\"oci_runtime_error\",\"op\":\"create\",",
        )
    };
    let refused = |mode: u32, exit: i32, code: &str, [volume, up, create]: [&str; 3]| {
        std::fs::set_permissions(&launcher.0, std::fs::Permissions::from_mode(mode))
            .expect("chmod");
        assert_eq!(
            run(&["volume", "rm", "shop.db"]),
            (Some(exit), code_line(code, volume)),
            "{mode:o}"
        );
        assert_eq!(
            d.up(&toml, &["--project-name", "shop"]),
            (exit, String::new(), code_line(code, up)),
            "{mode:o}"
        );
        // アドレスつきは supervisor が bridge で公開できる書き方。CLI は同じ失敗で断る（#5839 まで）。
        for spec in ["8080:80", "192.0.2.10:8080:80"] {
            assert_eq!(
                publish(spec),
                (Some(exit), create_line(code, create)),
                "{mode:o} {spec}"
            );
        }
        d.assert_no_side_effects();
        assert!(!d.base.join("data").exists(), "{mode:o}");
    };

    // group が書けるランチャーは信頼しない。
    let untrusted = "privileged launcher is not a trusted executable";
    let untrusted_up = format!("{untrusted} (volumes)");
    refused(
        0o775,
        5,
        "FAILED_PRECONDITION",
        [untrusted, &untrusted_up, untrusted],
    );
    assert_eq!(
        run(&["network", "create", "web"]),
        (Some(5), code_line("FAILED_PRECONDITION", untrusted))
    );
    d.assert_no_side_effects();

    refused(
        0o755,
        8,
        "UNIMPLEMENTED",
        [
            "named volumes on rootful installations are not supported yet",
            "named volumes on rootful installations are not supported yet (volumes)",
            "port publishing on rootful installations is not supported yet",
        ],
    );
}

/// 置いた偽のランチャーを、失敗しても消す（`Dirs` が CLI のディレクトリを消せるように、先に落とす）。
#[cfg(target_os = "linux")]
struct LauncherFile(PathBuf);

#[cfg(target_os = "linux")]
impl Drop for LauncherFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// 試験用の named volume の管理ルート（`XDG_DATA_HOME` の下）。
#[cfg(target_os = "linux")]
fn volume_root(d: &Dirs) -> PathBuf {
    d.base.join("data/fandhe-container/volumes")
}

/// `volume` の attach の記録の件数。
#[cfg(target_os = "linux")]
fn attachments(d: &Dirs, volume: &str) -> usize {
    std::fs::read_dir(volume_root(d).join(volume).join("_attachments"))
        .expect("attachments")
        .count()
}

/// STACK-8・CRI-7・#4950: `up` は宣言した named volume を `<project>.<名前>` で作り、`config.json` に bind mount として
/// 載せ、コンテナごとに 1 件の attach を記録する。`down` は記録だけを外して中身を残し、次の `up` は同じ中身を使う。
#[cfg(target_os = "linux")]
#[test]
fn stack8_cri7_4950_volumes_outlive_down() {
    let d = Dirs::rootless("volumes");
    let image = seed(&d);
    let service = |name: &str, volumes: &str| {
        format!(
            "[services.{name}]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\nvolumes = [{volumes}]\n"
        )
    };
    let both = format!(
        "{}[volumes.db]\n[volumes.cache]\n",
        service("web", "\"db:/data\", \"cache:/var/cache/:ro\"")
    );
    let toml = d.write_toml(&both);
    let log = d.base.join("op.jsonl");
    let envs = [("FANDHE_CONTAINER_OP_LOG", log.to_str().expect("utf8"))];
    let (_, _, stderr) = d.up_env(&toml, &["--project-name", "shop", "--unpack"], &envs);
    assert!(!stderr.contains("create subprocess"), "{stderr}");
    let root = std::fs::canonicalize(volume_root(&d)).expect("volume root");
    let config = || {
        std::fs::read_to_string(d.state.join(".stack/bundles/shop.web/config.json"))
            .expect("config.json")
    };
    let mount = |destination: &str, volume: &str, access: &str| {
        format!(
            "{{\"destination\":\"{destination}\",\"type\":\"bind\",\"source\":\"{}/{volume}/_data\",\"options\":[\"bind\",\"{access}\"]}}",
            root.display()
        )
    };
    let mounts = format!(
        "\"mounts\":[{},{}]",
        mount("/data", "shop.db", "rw"),
        mount("/var/cache", "shop.cache", "ro")
    );
    assert!(config().contains(&mounts), "{}", config());
    assert_eq!(
        (attachments(&d, "shop.db"), attachments(&d, "shop.cache")),
        (1, 1)
    );
    let ops = std::fs::read_to_string(&log).expect("op log");
    assert!(
        ops.contains("\"op\":\"volume_attach\",\"success\":2,\"failure\":0"),
        "{ops}"
    );

    let kept = root.join("shop.db/_data/kept");
    std::fs::write(&kept, "user data").expect("kept");
    // 既にコンテナがある間の `up` は、マウント先が変わっていても attach の記録に触れない。
    let records = || {
        let mut names: Vec<_> = std::fs::read_dir(root.join("shop.db/_attachments"))
            .expect("attachments")
            .map(|e| e.expect("entry").file_name())
            .collect();
        names.sort();
        names
    };
    let before = records();
    let moved = d.write_toml(&format!("{}[volumes.db]\n", service("web", "\"db:/srv\"")));
    let (code, _, stderr) = d.up(&moved, &["--project-name", "shop"]);
    let exists = "a container for the service already exists (web)";
    assert_eq!((code, stderr), (4, code_line("ALREADY_EXISTS", exists)));
    assert_eq!(records(), before);
    let toml = d.write_toml(&both);
    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!(
        (code, stdout.as_str()),
        (
            Some(0),
            "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tremoved\n"
        ),
        "{stderr}"
    );
    assert_eq!(
        (attachments(&d, "shop.db"), attachments(&d, "shop.cache")),
        (0, 0)
    );
    assert_eq!(std::fs::read(&kept).expect("kept"), b"user data");

    // 記録を残したままコンテナだけが消えても、次の `up` が付け直す（マウント先が変わっていても残さない）。
    up_shop(&d, &toml);
    std::fs::remove_dir_all(d.state.join("shop.web")).expect("remove the record");
    let toml = d.write_toml(&format!("{}[volumes.db]\n", service("web", "\"db:/srv\"")));
    up_shop(&d, &toml);
    assert_eq!(
        (attachments(&d, "shop.db"), attachments(&d, "shop.cache")),
        (1, 0)
    );
    assert!(config().contains(&mount("/srv", "shop.db", "rw")));
    assert_eq!(std::fs::read(&kept).expect("kept"), b"user data");
}

/// STACK-8・CRI-7・SEC-1・#5966: 別のホストで付けた attach の記録は、`up` も `down` も外さずに 5 で断り、`down --volumes` も
/// 中身を消さない。同じホストの再起動の後（状態ルートと `@store-id` が消えた後）は、今までどおり通る。
///
/// ホストの値（`/etc/machine-id` 由来）が無い環境でも同じ結果になる（別のホストの記録は、記録の側にだけ値がある場合になり、
/// 再起動の後は、記録にも今のホストにも値が無い場合を通る）。
#[cfg(target_os = "linux")]
#[test]
fn stack8_cri7_sec1_5966_records_of_another_host_are_kept() {
    let d = Dirs::rootless("other-host");
    let image = seed(&d);
    let body = format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/no-such-command\"]\nvolumes = [\"db:/data\"]\n[volumes.db]\n"
    );
    let toml = d.write_toml(&body);
    let first = up_shop(&d, &toml);
    let volume = volume_root(&d).join("shop.db");
    let kept = volume.join("_data/kept");
    std::fs::write(&kept, "user data").expect("kept");
    let mut records = std::fs::read_dir(volume.join("_attachments")).expect("records");
    let record = records.next().expect("record").expect("entry").path();
    let own = std::fs::read_to_string(&record).expect("read");
    let (common, _) = own.split_once(",\"store_id\":").expect("store id");
    let other = "0".repeat(32);
    let foreign = format!("{common},\"store_id\":\"{other}\",\"host_id\":\"{other}\"}}");

    // このホストには、状態ルートの中身が何も無い。
    std::fs::remove_dir_all(&d.state).expect("remove the state root");
    std::fs::write(&record, &foreign).expect("rewrite");
    let assert_kept = |what: &str| {
        assert_eq!(attachments(&d, "shop.db"), 1, "{what}");
        let text = std::fs::read_to_string(&record).expect(what);
        assert_eq!(text, foreign, "{what}");
        assert_eq!(std::fs::read(&kept).expect(what), b"user data", "{what}");
    };
    let refused = "attachments of shop.db were recorded on another host or cannot be verified; see docs/setup/volume-attachment-recovery.md (volumes): shop.web";
    let warning = format!(
        "{{\"level\":\"warn\",\"event\":\"volume_detach_failed\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"{refused}\"}}\n"
    );
    let failed = "stopped 1 service(s); failed to remove 1 container(s): web";
    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!((code, stdout.as_str()), (Some(5), ""));
    let line = code_line("FAILED_PRECONDITION", failed);
    assert_eq!(stderr, format!("{warning}{line}"));
    assert_kept("down");
    let (code, stdout, stderr) = down_volumes(&d, &toml);
    assert_eq!((code, stdout.as_str()), (Some(5), ""), "{stderr}");
    assert!(stderr.starts_with(&warning), "{stderr}");
    assert_kept("down --volumes");
    // 定義に `volumes` が無いサービスなら、警告だけ出して `down` は成功する。
    let without = d.write_toml("[services.web]\nimage = \"i\"\n");
    let table = "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tabsent\n";
    assert_eq!(d.down(&without), (Some(0), table.to_owned(), warning));
    assert_kept("down without volumes");
    let toml = d.write_toml(&body);
    let (code, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
    assert_eq!((code, stdout.as_str()), (5, ""));
    assert_eq!(stderr, code_line("FAILED_PRECONDITION", refused));
    assert_kept("up");

    // 同じホストの再起動の後。
    for (what, up) in [("up", true), ("down", false)] {
        std::fs::remove_dir_all(&d.state).expect("remove the state root");
        std::fs::write(&record, &own).expect("restore");
        if up {
            assert_eq!(up_shop(&d, &toml), first, "{what}");
            assert_eq!(attachments(&d, "shop.db"), 1, "{what}");
            let text = std::fs::read_to_string(&record).expect(what);
            assert_ne!(text, own, "the record has the new store id");
        } else {
            let (code, _, stderr) = d.down(&toml);
            assert_eq!((code, stderr.as_str()), (Some(0), ""), "{what}");
            assert_eq!(attachments(&d, "shop.db"), 0, "{what}");
        }
    }
    assert_eq!(std::fs::read(&kept).expect("kept"), b"user data");
}

/// STACK-8・SEC-1・ERR-1・#4950: 使えない `volumes` は、ボリュームもコンテナも作る前に断る。`start` の検査で落ちる
/// マウント先（予約先・重複・入れ子・遡り）も同じ。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_4950_bad_volumes_are_rejected_before_any_side_effect() {
    let d = Dirs::rootless("bad-volumes");
    let image = seed(&d);
    let absolute = "service volume must be <name>:<absolute path>[:ro|:rw]: web";
    let too_long = format!("\"db:/{}\"", "d".repeat(5000));
    let unsupported = "host paths, anonymous volumes, and mount options other than ro and rw are not supported: web";
    for (volumes, exit, code, message) in [
        ("\"db\"", 2, "INVALID_ARGUMENT", absolute),
        ("\"/srv:/data\"", 8, "UNIMPLEMENTED", unsupported),
        (
            "\"nope:/data\"",
            2,
            "INVALID_ARGUMENT",
            "service references an undefined volume: web -> nope",
        ),
        (
            too_long.as_str(),
            2,
            "INVALID_ARGUMENT",
            "service name or service volume is too long",
        ),
        (
            "\"db:/proc/x\"",
            2,
            "INVALID_ARGUMENT",
            "mounts[0]: bind mount destination is reserved (/proc, /sys or /dev) (volumes): web",
        ),
        (
            "\"db:/dev/termination-log\"",
            2,
            "INVALID_ARGUMENT",
            "a volume cannot be mounted on /dev/termination-log (volumes): web",
        ),
        (
            "\"db:/data\", \"db:/data/\"",
            2,
            "INVALID_ARGUMENT",
            "mounts[1]: duplicate bind mount destination (volumes): web",
        ),
        (
            "\"db:/data\", \"db:/data/sub\"",
            2,
            "INVALID_ARGUMENT",
            "mounts[1]: nested bind mount destinations (volumes): web",
        ),
        (
            "\"db:/data/../etc\"",
            2,
            "INVALID_ARGUMENT",
            "guest path must not contain a \\\"..\\\" segment (volumes): web",
        ),
    ] {
        let toml = d.write_toml(&format!(
            "[services.web]\nimage = \"{image}\"\ncommand = [\"/bin/true\"]\nvolumes = [{volumes}]\n[volumes.db]\n"
        ));
        let (got, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
        assert_eq!(
            (got, stdout.as_str(), stderr),
            (exit, "", code_line(code, message)),
            "{volumes}"
        );
        d.assert_no_side_effects();
        assert!(!d.base.join("data").exists(), "{volumes}");
    }
}

/// STACK-8・SEC-1・ERR-1・#4950: 定義だけで決まる失敗（tmpfs との重なり・依存の循環・未対応の `completed`）は、
/// ボリュームもコンテナも作る前に断る。使えないネットワークは pasta の無い環境では手前で落ちるので、stack の `check_up` の試験で見る。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_4950_definition_errors_are_rejected_before_volumes_are_created() {
    let d = Dirs::rootless("volumes-static");
    let image = seed(&d);
    let base = format!("image = \"{image}\"\ncommand = [\"/bin/true\"]\n");
    let web = format!("[volumes.db]\n[services.web]\n{base}volumes = [\"db:/data\"]\n");
    let other = format!("[services.other]\n{base}");
    for (toml, exit, code, message) in [
        (
            format!("{web}tmpfs = [\"/data/cache\"]\n"),
            2,
            "INVALID_ARGUMENT",
            "mounts[0]: bind mount destination overlaps a tmpfs mount (volumes): web",
        ),
        (
            format!(
                "{web}depends_on = {{ other = \"started\" }}\n{other}depends_on = {{ web = \"started\" }}\n"
            ),
            2,
            "INVALID_ARGUMENT",
            "depends_on contains a cycle: other -> web -> other",
        ),
        (
            format!("{web}depends_on = {{ other = \"completed\" }}\n{other}"),
            8,
            "UNIMPLEMENTED",
            "dependency condition is not supported yet: web -> other",
        ),
    ] {
        let path = d.write_toml(&toml);
        let (got, stdout, stderr) = d.up(&path, &["--project-name", "shop"]);
        assert_eq!(
            (got, stdout.as_str(), stderr),
            (exit, "", code_line(code, message)),
            "{toml}"
        );
        d.assert_no_side_effects();
        assert!(!d.base.join("data").exists(), "{toml}");
    }
}

/// STACK-8・SEC-1・#4950: 状態ルートと重なる管理ルートのボリュームは、`start` まで進まずに断る。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_4950_volume_root_inside_the_state_root_is_rejected() {
    let d = Dirs::rootless("volumes-in-state");
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/bin/true\"]\nvolumes = [\"db:/data\"]\n[volumes.db]\n"
    ));
    let state = d.state.to_str().expect("utf8");
    let (code, _, stderr) = d.up_env(
        &toml,
        &["--project-name", "shop"],
        &[("XDG_DATA_HOME", state)],
    );
    assert_eq!(
        (code, stderr),
        (
            2,
            code_line(
                "INVALID_ARGUMENT",
                "mounts[0]: bind mount source is a forbidden host path (volumes): web"
            )
        )
    );
    d.assert_no_side_effects();
}

/// STACK-8・CRI-7・ERR-1・#5930: named volume を使う定義では、UTF-8 でない `--root` を副作用の前に断り、文言が状態ルートを
/// 指す。
#[cfg(target_os = "linux")]
#[test]
fn stack8_cri7_err1_5930_non_utf8_state_root_is_named() {
    use std::os::unix::ffi::OsStrExt as _;
    let mut d = Dirs::rootless("volumes-non-utf8-state");
    d.state = d.base.join(std::ffi::OsStr::from_bytes(b"state\xff"));
    let image = seed(&d);
    let toml = d.write_toml(&format!(
        "[services.web]\nimage = \"{image}\"\ncommand = [\"/bin/true\"]\nvolumes = [\"db:/data\"]\n[volumes.db]\n"
    ));
    let (code, stdout, stderr) = d.up(&toml, &["--project-name", "shop"]);
    assert_eq!(
        (code, stdout, stderr),
        (
            5,
            String::new(),
            code_line(
                "FAILED_PRECONDITION",
                "the state root path is not valid UTF-8 (volumes): web"
            )
        )
    );
    d.assert_no_side_effects();
    assert!(!d.base.join("data").exists());
}

/// STACK-8・NET-6・ERR-1・#5908: 実バイナリの `down` が、参照される定義を消して表に出す。2 回目は `absent`。使用中かを
/// 確かめられない（起動オプションの文書が欠けた記録がある）ときは定義を残して 5 で終わり、その記録を消せば成功する。
#[cfg(target_os = "linux")]
#[test]
fn stack8_net6_5908_down_removes_networks() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        Annotations, ContainerId, ContainerStatus, CreateStateRequest, StateStore as _,
    };
    use fandhe_container_net::network_store::{NetworkDefinition, NetworkStore};
    use fandhe_container_supervisor::container_options::store::GENERATION_ANNOTATION;
    let d = Dirs::new("down-net");
    let cli = |args: &[&str]| {
        let out = output_bounded(
            Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
                .arg("--root")
                .arg(&d.state)
                .args(args),
        );
        assert_eq!(out.status.code(), Some(0), "{args:?}");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let toml = d.write_toml(
        "[networks.app]\n[networks.keep]\nexternal = true\n\
         [services.web]\nimage = \"i\"\nnetworks = [\"app\", \"keep\"]\n",
    );

    let id = ContainerId::new("other.api").expect("id");
    let entry = (GENERATION_ANNOTATION.to_owned(), "g1".to_owned());
    let store = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("store");
    // 実バイナリの `network create` は、隣に特権ランチャーがあると（ワークスペース全体のビルド）bridge の定義を書く。
    let networks = NetworkStore::open(&d.state).expect("networks");
    for name in ["app", "keep"] {
        let def = NetworkDefinition::pasta(name).expect("definition");
        networks.create(&def).expect("create");
    }
    let req = CreateStateRequest::new(ContainerStatus::created(id, None), d.base.join("bundle"))
        .expect("request")
        .with_annotations(Annotations::new([entry]).expect("annotations"));
    store.create(&req).expect("record");
    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!((code, stdout.as_str()), (Some(5), ""), "{stderr}");
    assert_eq!(
        stderr.lines().last(),
        Some(
            "{\"level\":\"error\",\"event\":\"cli_error\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"stopped 1 service(s); failed to remove 1 network(s): app\"}"
        )
    );
    assert!(cli(&["network", "ls"]).contains("app\tpasta\t"));

    cli(&["delete", "other.api"]);
    for result in ["removed", "absent"] {
        let (code, stdout, stderr) = d.down(&toml);
        assert_eq!(
            (code, stdout),
            (
                Some(0),
                format!(
                    "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tabsent\n\nNETWORK\tRESULT\napp\t{result}\nkeep\texternal\n"
                )
            ),
            "{stderr}"
        );
    }
    assert_eq!(
        cli(&["network", "ls"]),
        "NAME\tMODE\tSUBNET\nkeep\tpasta\t-\n"
    );
}

/// STACK-8・SEC-1・ERR-1: 中断された `up` が残した `env/` は、そのコンテナの `delete` が消す。同じプロジェクトの `up` が
/// ロックを持つ間は消さず、delete は成功のまま警告を 1 行出す。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_4787_delete_removes_env_left_by_an_interrupted_up() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, StateStore as _,
    };
    let d = Dirs::new("delete-env");
    let store = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("store");
    let env_of = |id: &str| d.state.join(".stack/bundles").join(id).join("env");
    for id in ["shop.web", "shop.db"] {
        let status = ContainerStatus::stopped(ContainerId::new(id).expect("id"), Some(0));
        let req = CreateStateRequest::new(status, d.base.join("bundle")).expect("request");
        store.create(&req).expect("record");
        std::fs::create_dir_all(env_of(id)).expect("env");
        std::fs::write(env_of(id).join("0.env"), "TOKEN=s3cr3t\n").expect("0.env");
    }
    let delete = |id: &str| {
        let out = output_bounded(
            Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
                .arg("--root")
                .arg(&d.state)
                .args(["delete", id]),
        );
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };

    assert_eq!(delete("shop.web"), (Some(0), String::new()));
    assert!(!env_of("shop.web").exists());
    assert!(env_of("shop.db").join("0.env").exists());

    let lock = std::fs::File::open(d.state.join(".stack/up-shop.lock")).expect("lock file");
    lock.try_lock().expect("lock");
    assert_eq!(
        delete("shop.db"),
        (
            Some(0),
            "{\"level\":\"warn\",\"event\":\"up_env_removal_failed\",\"code\":\"FAILED_PRECONDITION\",\"message\":\"service env files removal failed; leftover files may remain\"}\n".to_owned()
        )
    );
    assert!(env_of("shop.db").join("0.env").exists());
}

/// STACK-8・SEC-1・ERR-1・#5956: 別の ID の記録が使う bundle の `env/` は `delete` が残し、`ALREADY_EXISTS` の警告を 1 行
/// 出す。終了コードは変わらない。別の bundle のとき・確かめられないとき（相手を stat できない・一覧の失敗）は消す。
#[cfg(target_os = "linux")]
#[test]
fn stack8_sec1_5956_delete_keeps_env_of_a_bundle_used_by_another_container() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        ContainerId, ContainerStatus, CreateStateRequest, StateStore as _,
    };
    let d = Dirs::new("delete-foreign");
    let store = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("store");
    let record = |id: &str, bundle: &Path| {
        let status = ContainerStatus::stopped(ContainerId::new(id).expect("id"), Some(0));
        let req = CreateStateRequest::new(status, bundle.to_path_buf()).expect("request");
        store.create(&req).expect("record");
    };
    let bundle = d.state.join(".stack/bundles/shop.web");
    let env = bundle.join("env");
    std::fs::create_dir_all(&bundle).expect("bundle");
    let alias = d.base.join("alias");
    std::os::unix::fs::symlink(&bundle, &alias).expect("alias");
    let elsewhere = d.base.join("elsewhere");
    std::fs::create_dir(&elsewhere).expect("elsewhere");
    // 通常ファイルの下の経路は、実行者の権限に依らず `NotFound` 以外で stat に失敗する。
    let file = d.base.join("file");
    std::fs::write(&file, "x").expect("file");
    let unreadable = file.join("bundle");
    let other = d.state.join("other");

    let warning = "{\"level\":\"warn\",\"event\":\"up_env_removal_failed\",\"code\":\"ALREADY_EXISTS\",\"message\":\"service env files removal failed; leftover files may remain\"}\n";
    for (path, broken, kept) in [
        (&bundle, false, true),
        (&alias, false, true),
        (&elsewhere, false, false),
        (&unreadable, false, false),
        (&bundle, true, false),
    ] {
        let case = format!("{path:?} broken={broken}");
        std::fs::create_dir_all(&env).expect("env");
        std::fs::write(env.join("mine.env"), "TOKEN=dummy\n").expect("mine.env");
        d.seal_stack_dir();
        record("shop.web", &bundle);
        record("other", path);
        if broken {
            let entry = std::fs::read_dir(&other).expect("record dir").next();
            let entry = entry.expect("record file").expect("entry").path();
            std::fs::write(entry, "broken").expect("break the record");
        }
        let out = output_bounded(
            Command::new(env!("CARGO_BIN_EXE_fandhe-container"))
                .arg("--root")
                .arg(&d.state)
                .args(["delete", "shop.web"]),
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        let expected = if kept { warning } else { "" };
        assert_eq!((out.status.code(), &*stderr), (Some(0), expected), "{case}");
        assert_eq!(env.join("mine.env").exists(), kept, "{case}");
        assert_eq!(env.exists(), kept, "{case}");
        assert!(other.exists(), "{case}");
        std::fs::remove_dir_all(&other).expect("remove the record");
    }
}

/// `down --project-name shop --volumes` を実行し (終了コード, stdout, stderr) を返す。
#[cfg(target_os = "linux")]
fn down_volumes(d: &Dirs, file: &Path) -> (Option<i32>, String, String) {
    let out = output_bounded(
        Command::new(&d.cli)
            .arg("--root")
            .arg(&d.state)
            .args(["down", "--project-name", "shop", "--volumes", "--file"])
            .arg(file)
            .env("XDG_DATA_HOME", d.base.join("data")),
    );
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// STACK-8・CRI-7・ERR-1・#5921: `down --volumes` は、`up` が断るボリュームの定義では何にも触れずに同じ理由で断る。
/// 無いボリュームは置き場を作らずに `absent`。定義の外のコンテナが使っているボリュームは中身ごと残して 5 で知らせ、
/// サービスが参照しない定義のボリュームには触れない。
#[cfg(target_os = "linux")]
#[test]
fn stack8_cri7_err1_5921_down_volumes_keeps_volumes_in_use() {
    use fandhe_container_core::state_store::{FileStateStore, StateRoot};
    use fandhe_container_core::traits::{
        AccessMode, ContainerId, GuestPath, VolumeAttachRequest, VolumeCreateRequest, VolumeName,
        VolumeProvider as _, VolumeSource,
    };
    use fandhe_container_core::volume_store::{FileVolumeStore, VolumeRoot};

    let d = Dirs::rootless("down-rm-volumes");
    let service = "[services.web]\nimage = \"example/web:1\"\n\
                   volumes = [\"db:/data\", \"cache:/cache\"]\n[volumes.db]\n[volumes.unused]\n";
    let services = "SERVICE\tCONTAINER\tRESULT\nweb\tshop.web\tabsent\n";

    let toml = d.write_toml(&format!("{service}[volumes.cache]\nexternal = true\n"));
    let unsupported = "external volumes and drivers other than local are not supported: cache";
    assert_eq!(
        down_volumes(&d, &toml),
        (
            Some(8),
            String::new(),
            code_line("UNIMPLEMENTED", unsupported)
        )
    );
    assert!(!d.base.join("data").exists() && !d.state.exists());
    // `--volumes` が無ければ、ボリュームの定義は読まない。
    let (code, stdout, stderr) = d.down(&toml);
    assert_eq!((code, stdout), (Some(0), services.to_owned()), "{stderr}");

    let toml = d.write_toml(&format!("{service}[volumes.cache]\n"));
    let absent = format!("{services}\nVOLUME\tRESULT\nshop.cache\tabsent\nshop.db\tabsent\n");
    assert_eq!(
        down_volumes(&d, &toml),
        (Some(0), absent, String::new()),
        "no child runs for a volume that does not exist"
    );
    assert!(!d.base.join("data").exists());

    let root = volume_root(&d);
    let state = FileStateStore::open(StateRoot::from_override(d.state.clone()).expect("root"))
        .expect("state");
    let volume_root = VolumeRoot::from_path(&root).expect("root");
    let store = FileVolumeStore::open(&volume_root, &state, Default::default()).expect("store");
    for name in ["shop.db", "shop.unused"] {
        let name = VolumeName::new(name).expect("volume");
        store
            .create(&VolumeCreateRequest::new(name))
            .expect("create");
    }
    store
        .attach(&VolumeAttachRequest::new(
            ContainerId::new("other.web").expect("id"),
            VolumeSource::named(VolumeName::new("shop.db").expect("volume")),
            GuestPath::new("/data").expect("path"),
            AccessMode::ReadWrite,
        ))
        .expect("attach");
    let kept = root.join("shop.db/_data/kept");
    std::fs::write(&kept, "user data").expect("kept");

    // 子の `volume rm` の行が先、`down` の行が最後（ERR-1）。
    let message = "stopped 1 service(s); failed to remove 1 volume(s): shop.db";
    let lines = [
        code_line("FAILED_PRECONDITION", "volume is still attached"),
        code_line("FAILED_PRECONDITION", message),
    ];
    assert_eq!(
        down_volumes(&d, &toml),
        (Some(5), String::new(), lines.concat())
    );
    let mut names: Vec<_> = std::fs::read_dir(&root)
        .expect("volume root")
        .map(|e| e.expect("entry").file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["@lock", "shop.db", "shop.unused"]);
    assert_eq!(attachments(&d, "shop.db"), 1);
    assert_eq!(std::fs::read(&kept).expect("kept"), b"user data");
}

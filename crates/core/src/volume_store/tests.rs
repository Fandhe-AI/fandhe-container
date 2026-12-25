//! `volume_store` の単体試験（CRI-7・SEC-4・REPAIR-12・#4950）。

use super::*;
use crate::plugin_discovery::PluginSearchDir;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::time::Duration;

/// 正規化済みの作業ディレクトリと後始末の guard。
fn scratch(tag: &str) -> (PathBuf, crate::scratch_root::ScratchDir) {
    let guard =
        crate::scratch_root::ScratchDir::new(&format!("fandhe-vol-{tag}"), Duration::from_secs(10));
    (fs::canonicalize(guard.path()).expect("temp dir"), guard)
}

fn prepare(root: &Path) -> Result<PathBuf, TraitError> {
    VolumeRoot::from_path(root)
        .expect("root")
        .prepare(&OpRecorder::new())
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).expect("stat").mode() & 0o7777
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

/// 直下の名前を並べて返す。
fn names(dir: &Path) -> Vec<String> {
    let mut found: Vec<String> = fs::read_dir(dir)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("utf-8"))
        .collect();
    found.sort();
    found
}

#[track_caller]
fn assert_err<T: std::fmt::Debug>(r: Result<T, TraitError>, code: &str, message: &str) {
    let e = r.unwrap_err();
    assert_eq!((e.code().as_str(), e.message()), (code, message));
}

/// `~/.local` が symlink でも、解決した先に足りない親ごと 0700 で作る。2 回目も同じ答えを返す。
#[test]
fn cri7_4950_missing_parents_follow_a_symlinked_ancestor() {
    let (d, _guard) = scratch("symlink");
    fs::create_dir(d.join("real")).expect("mkdir");
    chmod(&d.join("real"), 0o755);
    symlink(d.join("real"), d.join("local")).expect("symlink");
    let root = d.join("real").join("share").join("volumes");
    for _ in 0..2 {
        let path = d.join("local").join("share").join("volumes");
        assert_eq!(prepare(&path).expect("prepare"), root);
    }
    assert_eq!(
        (mode(&d.join("real").join("share")), mode(&root)),
        (0o700, 0o700)
    );
}

/// SEC-4: 信頼できないルート・祖先を断る。何も作らず、既にある祖先のモードも直さない。
#[test]
fn sec4_4950_untrusted_root_is_denied() {
    let (d, _guard) = scratch("root");
    let shared = d.join("shared");
    fs::create_dir(&shared).expect("mkdir");
    chmod(&shared, 0o775);
    assert_err(
        prepare(&shared.join("fandhe-container").join("volumes")),
        "PERMISSION_DENIED",
        "ancestor of the volume root must not be writable by group or others",
    );
    assert_err(
        prepare(&shared.join("volumes")),
        "PERMISSION_DENIED",
        "ancestor of the volume root must not be writable by group or others",
    );
    assert_eq!(mode(&shared), 0o775);
    assert_eq!(names(&shared), [""; 0]);
    let wide = d.join("wide");
    fs::create_dir(&wide).expect("mkdir");
    chmod(&wide, 0o755);
    assert_err(
        prepare(&wide),
        "PERMISSION_DENIED",
        "volume root must not be accessible by group or others",
    );
    symlink(&wide, d.join("link")).expect("symlink");
    assert_err(
        prepare(&d.join("link")),
        "PERMISSION_DENIED",
        "volume root must be a directory and not a symlink",
    );
}

/// SEC-4: 祖先を検査した後に第三者が作った親（書き込み可・symlink・ファイル）の配下へは進まない。
#[test]
fn sec4_4950_parent_created_by_another_user_is_denied() {
    let (d, _guard) = scratch("race");
    let (wide, link, file) = (d.join("wide"), d.join("link"), d.join("file"));
    fs::create_dir(&wide).expect("mkdir");
    chmod(&wide, 0o777);
    symlink("/", &link).expect("symlink");
    fs::write(&file, "").expect("write");
    for (path, message) in [
        (
            &wide,
            "ancestor of the volume root must not be writable by group or others",
        ),
        (
            &link,
            "parent of the volume root must be a directory and not a symlink",
        ),
        (
            &file,
            "parent of the volume root must be a directory and not a symlink",
        ),
    ] {
        // 先に作られていても作成は成功扱いになり、直後の検査が断る。
        create_dir(path).expect("already exists");
        assert_err(verify_parent(path), "PERMISSION_DENIED", message);
    }
}

/// 既定のルートは利用者の plugin 置き場の隣。基点が決まらなければほかの場所へ落とさない。
#[test]
fn cri7_4950_default_root_is_next_to_the_user_plugin_dir() {
    let dir = |kind, path: &str| PluginSearchDir::new(kind, PathBuf::from(path));
    let system = dir(
        PluginDirKind::System,
        "/usr/libexec/fandhe-container/plugins",
    );
    let user = dir(
        PluginDirKind::User,
        "/home/u/.local/share/fandhe-container/plugins",
    );
    let root = VolumeRoot::from_plugin_dirs(&[system.clone(), user]).expect("root");
    assert_eq!(
        root.path(),
        Path::new("/home/u/.local/share/fandhe-container/volumes")
    );
    assert_err(
        VolumeRoot::from_plugin_dirs(&[system]),
        "FAILED_PRECONDITION",
        "volume root cannot be resolved; set XDG_DATA_HOME or HOME to an absolute path",
    );
    for bad in ["rel/volumes", "/a/../volumes"] {
        assert_err(
            VolumeRoot::from_path(Path::new(bad)),
            "INVALID_ARGUMENT",
            "volume root must be an absolute path without parent directory components",
        );
    }
}

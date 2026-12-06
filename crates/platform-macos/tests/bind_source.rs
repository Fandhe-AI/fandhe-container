//! 共有ルート配下の bind ソースの検証を公開 API（`VirtiofsSharesSpec::resolve_bind_source`）経由で照合する（MAC-4・#2280）。
//!
//! 3 OS の既定集合。symlink の場面は unix のみ。単体試験は `src/virtiofs.rs` にある。

use std::path::{Path, PathBuf};

use fandhe_container_platform_macos::config::ConfigError;
use fandhe_container_platform_macos::guest_mount::GuestMountPoint;
use fandhe_container_platform_macos::virtiofs::{
    MAX_BIND_SOURCE_ELEMENT_BYTES, ShareAccess, SharedDirectoryPath, VirtiofsShareSpec,
    VirtiofsSharesSpec, VirtiofsTag,
};

#[path = "support/common.rs"]
mod common;
use common::Scratch;

/// ゲスト mount 指定つきの共有ルート（`/mnt/fandhe/<tag>`）。
fn shared_root(tag: &str, dir: &Path) -> VirtiofsShareSpec {
    VirtiofsShareSpec::new(
        VirtiofsTag::try_new(tag).unwrap(),
        SharedDirectoryPath::try_new(dir).unwrap(),
        ShareAccess::ReadWrite,
    )
    .with_guest_mount(GuestMountPoint::try_new(&format!("/mnt/fandhe/{tag}")).unwrap())
}

/// `..` や末尾の区切りを残すため文字列で組み立てる。
fn raw(base: &Path, rest: &str) -> PathBuf {
    let sep = std::path::MAIN_SEPARATOR;
    PathBuf::from(format!("{}{sep}{rest}", base.to_str().unwrap()))
}

/// MAC-4・#2280: 共有ルートの解決（含むルートの tag と相対パス）と、ルート外・`..`・上限超えの拒否。
#[test]
fn mac4_2280_resolves_shared_root_and_rejects_invalid_sources() {
    let s = Scratch::new("bind-source", false);
    let root = s.dir.join("root");
    let outside = s.dir.join("outside");
    std::fs::create_dir_all(root.join("data")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(root.join("data").join("f"), b"x").unwrap();
    let spec = VirtiofsSharesSpec::try_new(vec![shared_root("work", &root)]).unwrap();

    let r = spec
        .resolve_bind_source(&root.join("data").join("f"))
        .unwrap();
    assert_eq!(r.root.tag.as_str(), "work");
    assert_eq!(
        r.root.guest_mount.as_ref().unwrap().as_str(),
        "/mnt/fandhe/work"
    );
    assert_eq!(r.relative, Path::new("data").join("f"));

    assert_eq!(
        spec.resolve_bind_source(&outside),
        Err(ConfigError::BindSourceOutsideSharedRoots {
            path: outside.clone()
        })
    );
    let dotdot = raw(&root, &format!("..{}outside", std::path::MAIN_SEPARATOR));
    assert_eq!(
        spec.resolve_bind_source(&dotdot),
        Err(ConfigError::BindSourceNotNormalized { path: dotdot })
    );
    let long = root.join("a".repeat(MAX_BIND_SOURCE_ELEMENT_BYTES + 1));
    let err = spec.resolve_bind_source(&long).unwrap_err();
    assert_eq!(
        err,
        ConfigError::BindSourceElementTooLong { len: 256, max: 255 }
    );
    assert_eq!(err.code(), "config.bind_source_element_too_long");
}

/// MAC-4・#2280: ルート外を指す symlink を、末尾 `/` の有無によらず symlink の要素を名指しして拒否する。
/// 大小を区別する FS では大小違いの綴りのルート外を指す symlink も拒否する。
#[cfg(unix)]
#[test]
fn mac4_2280_rejects_symlink_sources_with_and_without_trailing_separator() {
    let s = Scratch::new("bind-source-link", false);
    let root = s.dir.join("root");
    let outside = s.dir.join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(outside.join("sub")).unwrap();
    let escape = root.join("escape");
    std::os::unix::fs::symlink(&outside, &escape).unwrap();
    let spec = VirtiofsSharesSpec::try_new(vec![shared_root("work", &root)]).unwrap();

    for source in [escape.clone(), raw(&escape, ""), escape.join("sub")] {
        let err = spec.resolve_bind_source(&source).unwrap_err();
        assert_eq!(
            err,
            ConfigError::BindSourceSymlink {
                path: escape.clone()
            }
        );
        assert_eq!(err.code(), "config.bind_source_symlink");
    }

    // 大小を区別する FS だけで作れる形: `root/sub/` → 大小違いの綴りのルート外 `Root/sub`。
    if std::fs::create_dir(s.dir.join("Root")).is_ok() {
        std::fs::create_dir(s.dir.join("Root").join("sub")).unwrap();
        let sub = root.join("sub");
        std::os::unix::fs::symlink(s.dir.join("Root").join("sub"), &sub).unwrap();
        assert_eq!(
            spec.resolve_bind_source(&raw(&sub, "")),
            Err(ConfigError::BindSourceSymlink { path: sub })
        );
    }
}

//! rootless の CDI `deviceNodes` をホストのノードの bind で供給するための、要求の検証型とホストのノードの照合
//! （方式 A・判断 Q2〜Q7。`docs/design/cdi-rootless-device-nodes.md`。CORE-6・SEC-5・SEC-1・GPU-2）。
//!
//! - [`CdiDeviceNodeRequest`]: 文字デバイスに限り（Q2）、`rw` を含まない `permissions` を拒む（Q4）。
//!   パスは字句検証と長さ上限を通した値だけを持ち、違反記録へそのまま載せてよい（Q6）
//! - [`open_verified_cdi_host_node`]: ホストの `/dev` の fd 起点で辿り、`S_IFCHR`・`rdev`・指定された
//!   `fileMode`・`uid`・`gid`（Q3）・mount ID（Q5）を同じ fd で照合する
//! - [`open_tree_clone_cdi`]: 照合済みの fd だけを複製する。`unsafe` は親の `open_tree_raw` を使い、ここに持たない（Q7）
//! - 起動経路（`crate::exec::devices`）へは未配線で、入口の 4 関数は配線まで試験からだけ呼ばれる（REPAIR-3）

use super::{EINVAL, SysError, consts, makedev, open_dir_path_nofollow, open_path_nofollow_at};
use std::ffi::CString;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};

/// パス全体（`/dev/` を含む）の最大バイト数。違反記録に載せる値の上限を兼ねる（Q6）。
const MAX_PATH_BYTES: usize = 255;
/// `/dev` からの最大の深さ。
const MAX_DEPTH: usize = 8;

/// CDI の `type`。rootless では [`CdiNodeKind::Char`]（`c`・`u`）だけを受ける（Q2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdiNodeKind {
    Char,
    #[cfg_attr(
        not(any(test, feature = "exec-test-support")),
        expect(dead_code, reason = "拒否する種別。gpu からの変換（#5548）まで未構築")
    )]
    Block,
    #[cfg_attr(
        not(any(test, feature = "exec-test-support")),
        expect(dead_code, reason = "拒否する種別。gpu からの変換（#5548）まで未構築")
    )]
    Fifo,
}

/// [`CdiDeviceNodeRequest::new`] の入力（gpu の `resolve_device_nodes` を通った値。省略された `hostPath` は `path` を渡す）。
#[derive(Debug, Clone, Copy)]
pub struct CdiDeviceNodeSpec<'a> {
    pub path: &'a str,
    pub host_path: &'a str,
    pub kind: CdiNodeKind,
    pub major: u32,
    pub minor: u32,
    pub file_mode: Option<u32>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub permissions: Option<&'a str>,
}

/// 検証済みのノードの要求。[`CdiDeviceNodeRequest::new`] だけが作る。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CdiDeviceNodeRequest {
    path: String,
    host_path: String,
    rdev: u64,
    file_mode: Option<u32>,
    uid: Option<u32>,
    gid: Option<u32>,
}

/// 要求の検証と照合の拒否理由（照合した実値を持つ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "exec-test-support",
    expect(
        private_interfaces,
        reason = "crate の外へ出すのは試験専用の入口だけで、`Sys` の SysError は公開しない"
    )
)]
pub enum CdiDeviceNodeError {
    /// 文字デバイス以外の要求（Q2）。
    NotCharKind,
    /// `permissions` が `r`・`w`・`m` 以外を含む、空、または `r` か `w` を欠く（Q4）。
    PermissionsNotReadWrite,
    /// パスが字句検証か長さ上限を通らない。`host` は `hostPath` 側か。
    InvalidPath {
        host: bool,
    },
    /// ホストのノードが文字デバイスでない（`O_NOFOLLOW` で開いた symlink を含む）。`mode` は `st_mode` の実値。
    NotCharDevice {
        mode: u32,
    },
    UnexpectedRdev {
        actual: u64,
        expected: u64,
    },
    /// `fileMode` とホストの権限ビット（`st_mode & 0o7777`）が違う（Q3）。
    ModeMismatch {
        actual: u32,
        expected: u32,
    },
    UidMismatch {
        actual: u32,
        expected: u32,
    },
    GidMismatch {
        actual: u32,
        expected: u32,
    },
    /// ノードの属するマウントがホストの `/dev` のマウントと違う（Q5）。
    MountMismatch {
        actual: u64,
        expected: u64,
    },
    /// fdinfo の `mnt_id` を読めない。
    MountIdUnreadable,
    /// 辿り（途中の symlink・非ディレクトリは `ENOTDIR`）・`fstat` の失敗、または対応外アーキテクチャ。
    Sys(SysError),
}

impl CdiDeviceNodeRequest {
    /// 種別・`permissions`・2 つのパスを検証する。major/minor の範囲はホストの `rdev` との照合で決まる。
    #[cfg_attr(
        not(any(test, feature = "exec-test-support")),
        expect(dead_code, reason = "exec::devices への配線（#5548）まで未使用")
    )]
    pub(crate) fn new(spec: &CdiDeviceNodeSpec<'_>) -> Result<Self, CdiDeviceNodeError> {
        if spec.kind != CdiNodeKind::Char {
            return Err(CdiDeviceNodeError::NotCharKind);
        }
        if let Some(p) = spec.permissions
            && !(p.contains('r') && p.contains('w') && p.chars().all(|c| "rwm".contains(c)))
        {
            return Err(CdiDeviceNodeError::PermissionsNotReadWrite);
        }
        if !is_valid_dev_path(spec.path) {
            return Err(CdiDeviceNodeError::InvalidPath { host: false });
        }
        if !is_valid_dev_path(spec.host_path) {
            return Err(CdiDeviceNodeError::InvalidPath { host: true });
        }
        Ok(Self {
            path: spec.path.to_owned(),
            host_path: spec.host_path.to_owned(),
            rdev: makedev(spec.major, spec.minor),
            file_mode: spec.file_mode,
            uid: spec.uid,
            gid: spec.gid,
        })
    }

    /// コンテナ内のパス（`/dev/` 配下）。検証済みのため違反記録に載せてよい（Q6）。
    #[cfg_attr(
        not(any(test, feature = "exec-test-support")),
        expect(dead_code, reason = "exec::devices への配線（#5548）まで未使用")
    )]
    pub(crate) fn path(&self) -> &str {
        &self.path
    }
}

/// `/dev/` 配下の正規形か（各要素が空・`.`・`..` でなく、印字可能な ASCII〔空白・`/` を除く〕だけ）。
/// 制御文字・非 ASCII を落とし、違反記録へ載せても行や欄を壊さない値に限る（Q6）。
fn is_valid_dev_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/dev/") else {
        return false;
    };
    let mut depth = 0;
    path.len() <= MAX_PATH_BYTES
        && rest.split('/').all(|c| {
            depth += 1;
            !c.is_empty() && c != "." && c != ".." && c.bytes().all(|b| b.is_ascii_graphic())
        })
        && depth <= MAX_DEPTH
}

/// [`open_tree_clone_cdi`] へ渡せる、[`open_verified_cdi_host_node`] が照合したホストのノードの fd。
/// 照合した fd そのものを持ち、パスを開き直さない（検証と複製の対象は同じ inode。TOCTOU なし）。
#[derive(Debug)]
pub(crate) struct VerifiedCdiDeviceNodeFd(OwnedFd);

/// ホストの `/dev`（`host_dev`）の fd 起点で `req` のホストのノードを辿り、照合した fd を返す。
///
/// - 前提: `host_dev` は呼び出し側がホストの `/dev` を開いた fd。`host_dev` もノードも同じ mount namespace の中
///   （`unshare(CLONE_NEWNS)` の後・`pivot_root` の前）で開く（mount ID は namespace ごとに振り直される）
/// - 辿り: 途中は `O_DIRECTORY|O_NOFOLLOW`（symlink は `ENOTDIR`）、末尾は `O_PATH|O_NOFOLLOW`
/// - 照合: `uid`・`gid` は呼び出しスレッドの user namespace から見た値（写像外は overflow uid）と比べる
/// - エラー: 照合の不一致は bind せずに拒否する（呼び出し側が違反として記録する。SEC-4）
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    expect(dead_code, reason = "exec::devices への配線（#5548）まで未使用")
)]
pub(crate) fn open_verified_cdi_host_node(
    host_dev: BorrowedFd<'_>,
    req: &CdiDeviceNodeRequest,
) -> Result<VerifiedCdiDeviceNodeFd, CdiDeviceNodeError> {
    if !consts::SUPPORTED {
        return Err(CdiDeviceNodeError::Sys(SysError::Unsupported));
    }
    let expected_mnt = mnt_id(host_dev)?;
    let rest = req.host_path.strip_prefix("/dev/").unwrap_or_default();
    let mut parts = rest.split('/').peekable();
    let mut dir: Option<OwnedFd> = None;
    let node = loop {
        let name = CString::new(parts.next().unwrap_or_default())
            .map_err(|_| CdiDeviceNodeError::Sys(SysError::Os(EINVAL)))?;
        let parent = dir.as_ref().map_or(host_dev, |d| d.as_fd());
        if parts.peek().is_none() {
            break open_path_nofollow_at(parent, &name).map_err(CdiDeviceNodeError::Sys)?;
        }
        dir = Some(open_dir_path_nofollow(Some(parent), &name).map_err(CdiDeviceNodeError::Sys)?);
    };
    let meta = std::fs::File::from(node.try_clone().map_err(io_err)?)
        .metadata()
        .map_err(io_err)?;
    check_node(
        &NodeMeta::from(&meta),
        mnt_id(node.as_fd())?,
        req,
        expected_mnt,
    )?;
    Ok(VerifiedCdiDeviceNodeFd(node))
}

/// 照合済みのノードを、切り離したマウントとして複製する（非再帰）。呼び出し順・フラグの前提は [`super::open_tree_clone`] と同じ。
#[cfg_attr(
    not(any(test, feature = "exec-test-support")),
    expect(dead_code, reason = "exec::devices への配線（#5548）まで未使用")
)]
pub(crate) fn open_tree_clone_cdi(node: &VerifiedCdiDeviceNodeFd) -> Result<OwnedFd, SysError> {
    super::open_tree_clone_raw(node.0.as_raw_fd())
}

/// 照合に使う `fstat` の値（試験で実ノードなしに不一致を作るため分けている）。
#[derive(Debug, Clone, Copy)]
struct NodeMeta {
    is_char: bool,
    mode: u32,
    rdev: u64,
    uid: u32,
    gid: u32,
}

impl From<&std::fs::Metadata> for NodeMeta {
    fn from(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        Self {
            is_char: m.file_type().is_char_device(),
            mode: m.mode(),
            rdev: m.rdev(),
            uid: m.uid(),
            gid: m.gid(),
        }
    }
}

/// 結合試験 `tests/cdi_device_node_request.rs` 専用の入口（CORE-6・SEC-5。通常の利用者は呼ばない）。
/// `spec` を検証し、`node`（`symlink_metadata` の値）と mount ID を照合する。通れば検証済みのコンテナ側パスを返す。
#[cfg(feature = "exec-test-support")]
pub fn check_cdi_device_node_for_test(
    spec: &CdiDeviceNodeSpec<'_>,
    node: &std::fs::Metadata,
    node_mnt: u64,
    dev_mnt: u64,
) -> Result<String, CdiDeviceNodeError> {
    let req = CdiDeviceNodeRequest::new(spec)?;
    check_node(&NodeMeta::from(node), node_mnt, &req, dev_mnt)?;
    Ok(req.path().to_owned())
}

/// `fstat` の値 `m` とノードの mount ID `actual_mnt` を、要求とホストの `/dev` の mount ID `expected_mnt` に照合する。
fn check_node(
    m: &NodeMeta,
    actual_mnt: u64,
    req: &CdiDeviceNodeRequest,
    expected_mnt: u64,
) -> Result<(), CdiDeviceNodeError> {
    use CdiDeviceNodeError as E;
    if !m.is_char {
        return Err(E::NotCharDevice { mode: m.mode });
    }
    if m.rdev != req.rdev {
        return Err(E::UnexpectedRdev {
            actual: m.rdev,
            expected: req.rdev,
        });
    }
    if let Some(expected) = req.file_mode.filter(|&e| e != m.mode & 0o7777) {
        return Err(E::ModeMismatch {
            actual: m.mode & 0o7777,
            expected,
        });
    }
    if let Some(expected) = req.uid.filter(|&e| e != m.uid) {
        return Err(E::UidMismatch {
            actual: m.uid,
            expected,
        });
    }
    if let Some(expected) = req.gid.filter(|&e| e != m.gid) {
        return Err(E::GidMismatch {
            actual: m.gid,
            expected,
        });
    }
    if actual_mnt != expected_mnt {
        return Err(E::MountMismatch {
            actual: actual_mnt,
            expected: expected_mnt,
        });
    }
    Ok(())
}

fn mnt_id(fd: BorrowedFd<'_>) -> Result<u64, CdiDeviceNodeError> {
    crate::oci_runtime::mountinfo_identity::read_fd_mnt_id(fd)
        .map_err(|_| CdiDeviceNodeError::MountIdUnreadable)
}

fn io_err(e: std::io::Error) -> CdiDeviceNodeError {
    CdiDeviceNodeError::Sys(SysError::Os(e.raw_os_error().unwrap_or(EINVAL)))
}

#[cfg(all(
    test,
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::super::{ENOENT, ENOTDIR, EPERM, cap_get_thread};
    use super::*;

    fn spec(path: &str) -> CdiDeviceNodeSpec<'_> {
        CdiDeviceNodeSpec {
            path,
            host_path: path,
            kind: CdiNodeKind::Char,
            major: 1,
            minor: 3,
            file_mode: None,
            uid: None,
            gid: None,
            permissions: None,
        }
    }

    fn req(s: &CdiDeviceNodeSpec<'_>) -> CdiDeviceNodeRequest {
        CdiDeviceNodeRequest::new(s).expect("valid request")
    }

    fn host_dev() -> OwnedFd {
        open_dir_path_nofollow(None, c"/dev").expect("open /dev")
    }

    /// GPU-2・SEC-1（Q2・Q4）: 文字デバイス以外と、`rw` を欠く・`rwm` 以外を含む `permissions` を拒む。
    #[test]
    fn gpu2_sec1_request_accepts_only_char_with_read_write() {
        for p in [None, Some("rw"), Some("rwm"), Some("mwr")] {
            let s = CdiDeviceNodeSpec {
                permissions: p,
                ..spec("/dev/null")
            };
            assert_eq!(req(&s).path(), "/dev/null", "{p:?}");
        }
        for kind in [CdiNodeKind::Block, CdiNodeKind::Fifo] {
            let s = CdiDeviceNodeSpec {
                kind,
                ..spec("/dev/null")
            };
            assert_eq!(
                CdiDeviceNodeRequest::new(&s),
                Err(CdiDeviceNodeError::NotCharKind)
            );
        }
        for p in ["", "r", "w", "rm", "wm", "rwx", "RW"] {
            let s = CdiDeviceNodeSpec {
                permissions: Some(p),
                ..spec("/dev/null")
            };
            assert_eq!(
                CdiDeviceNodeRequest::new(&s),
                Err(CdiDeviceNodeError::PermissionsNotReadWrite),
                "{p:?}"
            );
        }
    }

    /// SEC-1・SEC-4（Q6）: パスは `/dev/` 配下の正規形で、印字可能な ASCII・255 バイト・深さ 8 以内だけを受ける。
    #[test]
    fn sec1_sec4_request_paths_are_lexically_checked() {
        let at_limit = format!("/dev/{}", "a".repeat(MAX_PATH_BYTES - 5));
        let deep_ok = format!("/dev{}", "/a".repeat(MAX_DEPTH));
        for ok in [
            "/dev/nvidia0",
            "/dev/dri/renderD128",
            "/dev/nvidia-caps/nvidia-cap1",
            &at_limit,
            &deep_ok,
        ] {
            let s = CdiDeviceNodeSpec {
                host_path: "/dev/null",
                ..spec(ok)
            };
            let r = req(&s);
            assert_eq!((r.path(), r.host_path.as_str()), (ok, "/dev/null"));
            let r = req(&CdiDeviceNodeSpec {
                host_path: ok,
                ..spec("/dev/null")
            });
            assert_eq!((r.path(), r.host_path.as_str()), ("/dev/null", ok));
        }
        let too_long = format!("/dev/{}", "a".repeat(MAX_PATH_BYTES - 4));
        let too_deep = format!("/dev{}", "/a".repeat(MAX_DEPTH + 1));
        let bad = [
            "/dev",
            "/dev/",
            "dev/null",
            "/devnull",
            "/dev//null",
            "/dev/null/",
            "/dev/./null",
            "/dev/../etc/passwd",
            "/dev/a b",
            "/dev/a\nb",
            "/dev/a\0b",
            "/dev/é",
            &too_long,
            &too_deep,
        ];
        for b in bad {
            let s = CdiDeviceNodeSpec {
                host_path: "/dev/null",
                ..spec(b)
            };
            assert_eq!(
                CdiDeviceNodeRequest::new(&s),
                Err(CdiDeviceNodeError::InvalidPath { host: false }),
                "{b:?}"
            );
            let s = CdiDeviceNodeSpec {
                host_path: b,
                ..spec("/dev/null")
            };
            assert_eq!(
                CdiDeviceNodeRequest::new(&s),
                Err(CdiDeviceNodeError::InvalidPath { host: true }),
                "{b:?}"
            );
        }
    }

    /// CORE-6・SEC-5（Q3・Q5）: 種別・`rdev`・`fileMode`・`uid`・`gid`・mount ID の不一致を実値つきで拒む。
    #[test]
    fn core6_sec5_check_node_rejects_each_mismatch() {
        let m = NodeMeta {
            is_char: true,
            mode: 0o20_666,
            rdev: makedev(1, 3),
            uid: 0,
            gid: 5,
        };
        let base = spec("/dev/null");
        let with = |s: CdiDeviceNodeSpec<'_>| check_node(&m, 7, &req(&s), 7);
        assert_eq!(with(base), Ok(()));
        let exact = CdiDeviceNodeSpec {
            file_mode: Some(0o666),
            uid: Some(0),
            gid: Some(5),
            ..base
        };
        assert_eq!(with(exact), Ok(()));
        let link = NodeMeta {
            is_char: false,
            mode: 0o120_777,
            ..m
        };
        assert_eq!(
            check_node(&link, 7, &req(&base), 7),
            Err(CdiDeviceNodeError::NotCharDevice { mode: 0o120_777 })
        );
        assert_eq!(
            with(CdiDeviceNodeSpec { minor: 5, ..base }),
            Err(CdiDeviceNodeError::UnexpectedRdev {
                actual: 0x103,
                expected: 0x105
            })
        );
        assert_eq!(
            with(CdiDeviceNodeSpec {
                file_mode: Some(0o600),
                ..base
            }),
            Err(CdiDeviceNodeError::ModeMismatch {
                actual: 0o666,
                expected: 0o600
            })
        );
        assert_eq!(
            with(CdiDeviceNodeSpec {
                uid: Some(1000),
                ..base
            }),
            Err(CdiDeviceNodeError::UidMismatch {
                actual: 0,
                expected: 1000
            })
        );
        assert_eq!(
            with(CdiDeviceNodeSpec {
                gid: Some(0),
                ..base
            }),
            Err(CdiDeviceNodeError::GidMismatch {
                actual: 5,
                expected: 0
            })
        );
        assert_eq!(
            check_node(&m, 8, &req(&base), 7),
            Err(CdiDeviceNodeError::MountMismatch {
                actual: 8,
                expected: 7
            })
        );
    }

    /// CORE-6・SEC-5: 実ホストの `/dev/null` は照合を通り、複製は `CAP_SYS_ADMIN` の有無に従う。
    #[test]
    fn core6_sec5_host_null_is_verified_and_cloned() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
        let dev = host_dev();
        // 前提: /dev/null が /dev と同じマウント上にある（ノードを個別に bind した環境では成り立たない）。
        let null = open_path_nofollow_at(dev.as_fd(), c"null").expect("open /dev/null");
        assert_eq!(
            mnt_id(null.as_fd()),
            mnt_id(dev.as_fd()),
            "/dev/null is a separate mount"
        );

        let mut s = spec("/dev/null");
        s.file_mode = Some(0o600);
        assert_eq!(
            open_verified_cdi_host_node(dev.as_fd(), &req(&s)).err(),
            Some(CdiDeviceNodeError::ModeMismatch {
                actual: 0o666,
                expected: 0o600
            })
        );
        s.file_mode = Some(0o666);
        let node = open_verified_cdi_host_node(dev.as_fd(), &req(&s)).expect("verify /dev/null");

        const CAP_SYS_ADMIN_BIT: u32 = 1 << 21;
        let privileged = cap_get_thread().expect("capget").effective[0] & CAP_SYS_ADMIN_BIT != 0;
        match (privileged, open_tree_clone_cdi(&node)) {
            (_, Err(SysError::Unsupported)) => {}
            (true, Ok(clone)) => {
                let m = std::fs::File::from(clone).metadata().expect("fstat clone");
                assert!(m.file_type().is_char_device(), "clone is not a char device");
                assert_eq!(m.rdev(), 0x103);
            }
            (false, Err(err)) => assert_eq!(err, SysError::Os(EPERM)),
            (p, other) => panic!("privileged={p}: unexpected result: {other:?}"),
        }
    }

    /// CORE-6・SEC-5・SEC-1: 実ホストで、`rdev` の不一致・末尾の symlink・途中の symlink・不在・
    /// 別マウント（devpts の `/dev/pts/ptmx`）を拒む。
    #[test]
    fn core6_sec5_host_walk_rejects_mismatch_symlink_and_other_mount() {
        let dev = host_dev();
        let verify = |s: CdiDeviceNodeSpec<'_>| {
            open_verified_cdi_host_node(dev.as_fd(), &req(&s)).map(|_| ())
        };
        assert_eq!(
            verify(CdiDeviceNodeSpec {
                minor: 5,
                ..spec("/dev/null")
            }),
            Err(CdiDeviceNodeError::UnexpectedRdev {
                actual: 0x103,
                expected: 0x105
            })
        );
        match verify(spec("/dev/stdin")) {
            Err(CdiDeviceNodeError::NotCharDevice { mode }) => {
                assert_eq!(mode & 0o170_000, 0o120_000)
            }
            other => panic!("/dev/stdin: {other:?}"),
        }
        assert_eq!(
            verify(spec("/dev/fd/0")),
            Err(CdiDeviceNodeError::Sys(SysError::Os(ENOTDIR)))
        );
        assert_eq!(
            verify(spec("/dev/no-such-node")),
            Err(CdiDeviceNodeError::Sys(SysError::Os(ENOENT)))
        );
        let pts = open_dir_path_nofollow(None, c"/dev/pts").expect("open /dev/pts");
        let (dev_mnt, pts_mnt) = (mnt_id(dev.as_fd()).unwrap(), mnt_id(pts.as_fd()).unwrap());
        assert_ne!(
            dev_mnt, pts_mnt,
            "precondition: /dev/pts is a separate mount"
        );
        assert_eq!(
            verify(CdiDeviceNodeSpec {
                major: 5,
                minor: 2,
                ..spec("/dev/pts/ptmx")
            }),
            Err(CdiDeviceNodeError::MountMismatch {
                actual: pts_mnt,
                expected: dev_mnt
            })
        );
    }
}

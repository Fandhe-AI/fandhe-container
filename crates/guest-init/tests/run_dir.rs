//! `/run` の tmpfs と状態ルートの用意の結合試験（MAC-4・OCI-5・REPAIR-4・REPAIR-12・#5309）。
//!
//! 手順（順序・最初の失敗での打ち切り・読み戻しの食い違い）は偽の [`RunOps`] で、状態ルートの作成
//! （所有・mode・symlink の拒否）は Linux の一時ディレクトリで照合する。tmpfs の mount の flags と data は
//! src/sys.rs の単体試験（root で走らせたとき）で確かめる。

use std::io;

use fandhe_container_guest_init::report::{Errno, InitOp, InitStage, ReportLine};
use fandhe_container_guest_init::run_dir::{DirMeta, RunOps, STATE_DIR_MODE, prepare};

/// 呼ばれた操作を記録し、`fail_at` 番目（0 始まり）を失敗させる。`meta` を読み戻しとして返す。
struct Fake {
    calls: Vec<String>,
    fail_at: Option<usize>,
    meta: DirMeta,
}

impl Fake {
    fn new() -> Self {
        Self {
            calls: Vec::new(),
            fail_at: None,
            meta: DirMeta {
                is_dir: true,
                uid: 1000,
                gid: 1000,
                mode: 0o700,
            },
        }
    }
    fn step(&mut self, call: String) -> io::Result<()> {
        let n = self.calls.len();
        self.calls.push(call);
        if self.fail_at == Some(n) {
            Err(io::Error::from_raw_os_error(13))
        } else {
            Ok(())
        }
    }
}

impl RunOps for Fake {
    fn mount_tmpfs(&mut self) -> io::Result<()> {
        self.step("mount".into())
    }
    fn create_state_dir(&mut self, uid: u32, gid: u32, mode: u32) -> io::Result<DirMeta> {
        self.step(format!("create {uid}:{gid} {mode:o}"))?;
        Ok(self.meta)
    }
}

/// MAC-4・OCI-5・#5309: mount してから 1000:1000・0700 で作る。
#[test]
fn mac4_oci5_5309_prepare_mounts_then_creates_owned_dir() {
    let mut f = Fake::new();
    prepare(&mut f).expect("prepare");
    assert_eq!(f.calls, ["mount", "create 1000:1000 700"]);
    assert_eq!(STATE_DIR_MODE, 0o700);
}

/// MAC-4・#5309: mount が失敗したら状態ルートを作らない。
#[test]
fn mac4_5309_prepare_stops_at_first_failure() {
    let mut f = Fake::new();
    f.fail_at = Some(0);
    let e = prepare(&mut f).expect_err("mount fails");
    assert_eq!(e.raw_os_error(), Some(13));
    assert_eq!(f.calls, ["mount"]);

    let mut f = Fake::new();
    f.fail_at = Some(1);
    let e = prepare(&mut f).expect_err("create fails");
    assert_eq!(e.raw_os_error(), Some(13));
    assert_eq!(f.calls, ["mount", "create 1000:1000 700"]);
}

/// MAC-4・OCI-5・#5309: 読み戻しの各項目が 1 つでも違えば EINVAL で失敗する。
#[test]
fn mac4_oci5_5309_prepare_rejects_mismatched_meta() {
    let good = Fake::new().meta;
    for bad in [
        DirMeta {
            is_dir: false,
            ..good
        },
        DirMeta { uid: 0, ..good },
        DirMeta { gid: 0, ..good },
        DirMeta {
            mode: 0o755,
            ..good
        },
        DirMeta {
            mode: 0o1700,
            ..good
        },
    ] {
        let mut f = Fake::new();
        f.meta = bad;
        let e = prepare(&mut f).expect_err("mismatch");
        assert_eq!(e.raw_os_error(), Some(22), "{bad:?}");
    }
}

/// MAC-4・REPAIR-4・#5309: 計装行と致命的失敗の診断行は固定の形。
#[test]
fn mac4_5309_run_lines_are_exact() {
    let line = ReportLine::init_op(
        InitOp::RunPrepare,
        Err(Errno::new(28)),
        std::time::Duration::from_micros(9),
    );
    assert_eq!(
        line.as_str(),
        "fandhe-guest: init op=run-prepare result=error errno=28 elapsed_us=9"
    );
    let diag = ReportLine::init_error(InitStage::Run, Errno::new(28));
    assert_eq!(diag.as_str(), "fandhe-guest: init error stage=run errno=28");

    let mut f = Fake::new();
    f.fail_at = Some(0);
    let (r, line) = ReportLine::timed(InitOp::RunPrepare, || prepare(&mut f));
    assert!(r.is_err());
    assert!(
        line.as_str()
            .starts_with("fandhe-guest: init op=run-prepare result=error errno=13 elapsed_us="),
        "{}",
        line.as_str()
    );
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs::{self, File};
    use std::os::fd::AsFd;
    use std::os::unix::fs::{MetadataExt as _, symlink};
    use std::path::PathBuf;

    use fandhe_container_guest_init::run_dir::{DirMeta, create_owned_dir};

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let p = std::env::temp_dir().join(format!("fc-5309-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir(&p).expect("scratch");
            Self(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// root なら 1000:1000、そうでなければ自分の uid・gid（非 root は他者へ chown できない）。
    fn owner(dir: &Scratch) -> (u32, u32) {
        let probe = dir.0.join("probe");
        File::create(&probe).expect("probe");
        let m = fs::metadata(&probe).expect("meta");
        fs::remove_file(&probe).expect("rm probe");
        if m.uid() == 0 {
            (1000, 1000)
        } else {
            (m.uid(), m.gid())
        }
    }

    /// MAC-4・OCI-5・#5309: 作ったディレクトリの所有と mode（umask に依らず 0700）を fd で読み戻す。
    #[test]
    fn mac4_oci5_5309_create_owned_dir_sets_owner_and_mode() {
        let s = Scratch::new("create");
        let (uid, gid) = owner(&s);
        let parent = File::open(&s.0).expect("open parent");
        let got =
            create_owned_dir(parent.as_fd(), "fandhe-container", uid, gid, 0o700).expect("create");
        let want = DirMeta {
            is_dir: true,
            uid,
            gid,
            mode: 0o700,
        };
        assert_eq!(got, want);
        let m = fs::symlink_metadata(s.0.join("fandhe-container")).expect("stat");
        assert_eq!(
            (m.is_dir(), m.uid(), m.gid(), m.mode() & 0o7777),
            (true, uid, gid, 0o700)
        );
    }

    /// MAC-4・SEC-1・#5309: 既存の symlink・ディレクトリは EEXIST で失敗し、先の所有と mode を変えない。
    #[test]
    fn mac4_sec1_5309_create_owned_dir_rejects_existing_entries() {
        let s = Scratch::new("exists");
        let (uid, gid) = owner(&s);
        let target = s.0.join("target");
        fs::create_dir(&target).expect("target");
        fs::set_permissions(&target, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("chmod target");
        let before = fs::metadata(&target).expect("before");
        symlink(&target, s.0.join("link")).expect("symlink");
        let parent = File::open(&s.0).expect("open parent");

        for name in ["link", "target"] {
            let e = create_owned_dir(parent.as_fd(), name, uid, gid, 0o700).expect_err(name);
            assert_eq!(e.raw_os_error(), Some(17), "{name}");
        }
        let after = fs::metadata(&target).expect("after");
        assert_eq!(
            (after.uid(), after.gid(), after.mode() & 0o7777),
            (before.uid(), before.gid(), 0o755)
        );
    }
}

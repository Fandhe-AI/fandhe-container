//! DNS ヘルパーを起動元と別の systemd の scope で起動する（NET-7・SEC-1・`docs/design/network-wiring.md` の D14）。
//!
//! 残ったヘルパーの回収には、同じ slice の下に居る pid を [`helper_pids`] で渡す。
//! 起動元は [`ScopeLaunch`] で `systemd-run` の引数と環境を組み、段 1 は [`verify_own_placement`] で居場所を確かめる。
//! `user@UID.service` の木は user manager の持ち物なので、cgroup を自分では作らず、書き込みもしない。

use std::ffi::{CString, OsStr};
use std::io::{self, Read as _};
use std::os::fd::{AsFd as _, AsRawFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use super::super::{ARG_LAUNCHER_CGROUP, HELPERS_SLICE, MAX_RECOVERY_CANDIDATES};
use super::err;
use crate::dns_helper::identity::read_limited;
use crate::dns_helper::map_io;
use crate::error::{NetError, NetErrorCode};
use crate::sys::{self, SysError};

/// `/proc` の読み込み上限（`status` の `Groups` 行は長くなりうる）。
const PROC_MAX_BYTES: usize = 64 * 1024;
/// `CAP_NET_BIND_SERVICE` だけの集合。出典: `include/uapi/linux/capability.h`（番号 10。libc に無い）。
const ALLOWED_CAPS: u64 = 1 << 10;
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// slice の直下で読む項目数の上限（scope のほかに cgroup の制御ファイルが数十個ある）。
const MAX_SLICE_ENTRIES: usize = 2 * MAX_RECOVERY_CANDIDATES;

fn refuse(msg: &'static str) -> NetError {
    err(NetErrorCode::FailedPrecondition, msg)
}

fn read_proc(path: &str) -> Result<String, NetError> {
    String::from_utf8(read_limited(PathBuf::from(path), PROC_MAX_BYTES)?)
        .map_err(|_| refuse("process information is not valid UTF-8"))
}

/// 解決済みの `systemd-run` での起動。
pub(super) struct ScopeLaunch<'a> {
    systemd_run: &'a Path,
    runtime_dir: PathBuf,
    launcher_cgroup: String,
}

impl<'a> ScopeLaunch<'a> {
    /// 起動の前提を確かめる（副作用なし）。呼び出したスレッドの権限を見る（子はこのスレッドの分を継ぐ）。
    pub(super) fn prepare(systemd_run: &'a Path) -> Result<Self, NetError> {
        if !systemd_run.is_absolute() {
            return Err(err(
                NetErrorCode::InvalidArgument,
                "systemd-run path must be absolute",
            ));
        }
        check_privileges(&read_proc("/proc/thread-self/status")?)?;
        let uid = crate::sys::effective_uid();
        let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
        check_runtime_dir(&runtime_dir, uid)?;
        Ok(Self {
            systemd_run,
            runtime_dir,
            launcher_cgroup: own_cgroup()?,
        })
    }

    /// `systemd-run … -- <program>`。引数は続けて足せる。
    pub(super) fn command(&self, program: &Path) -> Command {
        let mut cmd = Command::new(self.systemd_run);
        // `--collect`: 失敗した scope の unit を user manager に溜めない。
        cmd.args(["--user", "--scope", "--quiet", "--collect"])
            .arg(format!("--slice={HELPERS_SLICE}"))
            .arg("--")
            .arg(program);
        cmd
    }

    /// 段 1 へ渡す起動元の cgroup と、user manager の場所を足す（`DBUS_SESSION_BUS_ADDRESS` は接続先を
    /// 付け替えられるので渡さない）。
    pub(super) fn finish(&self, cmd: &mut Command) {
        cmd.arg(ARG_LAUNCHER_CGROUP)
            .arg(&self.launcher_cgroup)
            .env("XDG_RUNTIME_DIR", &self.runtime_dir);
    }
}

/// 権限が [`ALLOWED_CAPS`] に収まることを確かめる。uid 0 は exec で権限を取り戻すので拒否する。
fn check_privileges(status: &str) -> Result<(), NetError> {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))
            .ok_or_else(|| refuse("process status is unreadable"))
    };
    if field("Uid")?.split_whitespace().any(|u| u == "0") {
        return Err(refuse("dns helper scope must not be started as root"));
    }
    for name in ["CapInh", "CapPrm", "CapEff", "CapAmb"] {
        let caps = u64::from_str_radix(field(name)?.trim(), 16)
            .map_err(|_| refuse("process status is unreadable"))?;
        if caps & !ALLOWED_CAPS != 0 {
            return Err(refuse(
                "dns helper scope must be started without capabilities other than CAP_NET_BIND_SERVICE",
            ));
        }
    }
    Ok(())
}

/// `/run/user/<uid>` が symlink でない自分のディレクトリで、モードが 0700 であることを確かめる。
fn check_runtime_dir(dir: &Path, uid: u32) -> Result<(), NetError> {
    let m = std::fs::symlink_metadata(dir)
        .map_err(|_| refuse("systemd user runtime directory is not available"))?;
    if !m.is_dir() || m.uid() != uid || m.mode() & 0o7777 != 0o700 {
        return Err(refuse(
            "systemd user runtime directory must be owned by the current user with mode 0700",
        ));
    }
    Ok(())
}

fn own_cgroup() -> Result<String, NetError> {
    parse_cgroup(&read_proc("/proc/self/cgroup")?).map(str::to_owned)
}

/// `/proc/<pid>/cgroup` の本文から cgroup v2 のパスを取り出す（v1 との混在は拒否する）。
fn parse_cgroup(text: &str) -> Result<&str, NetError> {
    text.strip_suffix('\n')
        .and_then(|l| l.strip_prefix("0::"))
        .filter(|p| p.starts_with('/') && !p.contains('\n'))
        .ok_or_else(|| refuse("process is not in a pure cgroup v2 hierarchy"))
}

/// 段 1 が、段 2 を起動する前に自分の居場所を確かめる。
pub(super) fn verify_own_placement(launcher_cgroup: &str) -> Result<(), NetError> {
    check_placement(&own_cgroup()?, launcher_cgroup)
}

/// `own` が [`HELPERS_SLICE`] の直下の scope で、起動元やほかの scope の中に無いことを確かめる。
/// slice の名前の `-` は階層になるので、slice より上の段数は決めない。
fn check_placement(own: &str, launcher: &str) -> Result<(), NetError> {
    let inside = |path: &str, dir: &str| {
        path.strip_prefix(dir)
            .is_some_and(|r| r.is_empty() || r.starts_with('/'))
    };
    let placed = own.rsplit_once('/').is_some_and(|(slice, scope)| {
        scope.ends_with(".scope")
            && slice.rsplit('/').next() == Some(HELPERS_SLICE)
            && !slice.split('/').any(|c| c.ends_with(".scope"))
    });
    if !placed || inside(own, launcher) || inside(launcher, own) {
        return Err(refuse("dns helper was not placed in its own systemd scope"));
    }
    Ok(())
}

/// [`HELPERS_SLICE`] の直下の scope に居るプロセスの pid を、残らず返す（ほかのネットワークのヘルパーも含む）。
///
/// slice が無ければ空。途中で消えた scope は飛ばす。上限（`ResourceExhausted`）や期限（`Timeout`）を超えたとき・
/// 読めないときは、途中までの結果を返さず失敗にする。
pub(super) fn helper_pids(deadline: Instant) -> Result<Vec<u32>, NetError> {
    let uid = sys::effective_uid();
    helper_pids_under(Path::new(CGROUP_ROOT), &own_cgroup()?, uid, deadline)
}

fn helper_pids_under(
    root: &Path,
    own: &str,
    uid: u32,
    deadline: Instant,
) -> Result<Vec<u32>, NetError> {
    let root = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_DIRECTORY | sys::O_NOFOLLOW)
        .open(root)
        .map_err(|e| map_io("open cgroup root", &e))?;
    let mut dir = OwnedFd::from(root);
    // user manager の cgroup が見えないのは「slice が無い」ではなく、見る場所の誤りなので失敗にする。
    for name in manager_cgroup(own, uid)?.split('/').skip(1) {
        dir = open_child(&dir, OsStr::new(name))?
            .ok_or_else(|| refuse("systemd user manager cgroup is not visible"))?;
    }
    for name in slice_components(HELPERS_SLICE) {
        match open_child(&dir, OsStr::new(&name))? {
            Some(child) => dir = child,
            None => return Ok(Vec::new()),
        }
    }
    let mut pids = Vec::new();
    let entries =
        std::fs::read_dir(fd_path(&dir)).map_err(|e| map_io("list dns helper scopes", &e))?;
    for (seen, entry) in entries.enumerate() {
        if Instant::now() >= deadline {
            return Err(err(
                NetErrorCode::Timeout,
                "listing dns helper scopes exceeded its deadline",
            ));
        }
        if seen >= MAX_SLICE_ENTRIES {
            return Err(too_many());
        }
        let name = entry
            .map_err(|e| map_io("list dns helper scopes", &e))?
            .file_name();
        if !name.as_bytes().ends_with(b".scope") {
            continue;
        }
        let Some(scope) = open_child(&dir, &name)? else {
            continue;
        };
        read_scope_pids(&scope, &mut pids)?;
        if pids.len() > MAX_RECOVERY_CANDIDATES {
            return Err(too_many());
        }
    }
    Ok(pids)
}

fn too_many() -> NetError {
    err(
        NetErrorCode::ResourceExhausted,
        "too many dns helper scopes or processes",
    )
}

/// `own` のうち `user@<uid>.service` までの道。2 つ以上あれば（入れ子の user manager）、どれの下か決められないので断る。
fn manager_cgroup(own: &str, uid: u32) -> Result<&str, NetError> {
    let unit = format!("/user@{uid}.service");
    let mut found = own
        .match_indices(&unit)
        .map(|(at, _)| at + unit.len())
        .filter(|&end| matches!(own.as_bytes().get(end), None | Some(b'/')));
    match (found.next().and_then(|end| own.get(..end)), found.next()) {
        (Some(path), None) => Ok(path),
        _ => Err(refuse("process is not under a single systemd user manager")),
    }
}

/// slice の名前を、systemd が置く親から順の階層にする（`a-b.slice` → `a.slice`・`a-b.slice`）。
fn slice_components(slice: &str) -> Vec<String> {
    let stem = slice.strip_suffix(".slice").unwrap_or(slice);
    stem.match_indices('-')
        .filter_map(|(at, _)| stem.get(..at))
        .chain([stem])
        .map(|s| format!("{s}.slice"))
        .collect()
}

fn fd_path(fd: &OwnedFd) -> PathBuf {
    PathBuf::from(format!("/proc/thread-self/fd/{}", fd.as_raw_fd()))
}

/// 消えた cgroup を指す失敗か（open は `ENOENT`、開いた後の read は `ENODEV`）。
fn vanished(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(sys::ENOENT | sys::ENODEV))
}

/// `dir` の直下のディレクトリを symlink をたどらずに開く。無ければ `None`。
fn open_child(dir: &OwnedFd, name: &OsStr) -> Result<Option<OwnedFd>, NetError> {
    let name = CString::new(name.as_bytes()).map_err(|_| refuse("invalid cgroup name"))?;
    match sys::open_dir_nofollow_at(dir.as_fd(), &name) {
        Ok(fd) => Ok(Some(fd)),
        Err(SysError::Os(sys::ENOENT)) => Ok(None),
        Err(SysError::Os(e)) => Err(map_io(
            "open dns helper cgroup",
            &io::Error::from_raw_os_error(e),
        )),
        Err(_) => Err(err(NetErrorCode::Internal, "cannot open dns helper cgroup")),
    }
}

/// `scope` の `cgroup.procs` を `pids` へ足す。scope が消えていれば何も足さない。
fn read_scope_pids(scope: &OwnedFd, pids: &mut Vec<u32>) -> Result<(), NetError> {
    let mut text = String::new();
    let read = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(sys::O_NOFOLLOW | sys::O_NONBLOCK)
        .open(fd_path(scope).join("cgroup.procs"))
        .and_then(|f| f.take(PROC_MAX_BYTES as u64 + 1).read_to_string(&mut text));
    match read {
        Ok(n) if n > PROC_MAX_BYTES => return Err(too_many()),
        Ok(_) => {}
        Err(e) if vanished(&e) => return Ok(()),
        Err(e) => return Err(map_io("read dns helper scope", &e)),
    }
    for line in text.lines() {
        // 0 は自分の pid namespace から見えないプロセス。照合できないので「居ない」とは扱わない。
        let pid = line.parse().ok().filter(|&pid| pid != 0).ok_or_else(|| {
            err(
                NetErrorCode::DataLoss,
                "dns helper scope has an unreadable process id",
            )
        })?;
        pids.push(pid);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const OWN: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/run-1.scope";

    /// NET-7・#5837: 道は 1 つだけの `user@<uid>.service` までを取り、slice の名前を `-` ごとの階層にする。
    #[test]
    fn net7_5837_slice_path_follows_the_systemd_layout() {
        const M: &str = "/user.slice/user-1000.slice/user@1000.service";
        for (own, want) in [
            (OWN, Some(M)),
            (M, Some(M)),
            (&format!("{M}/a.slice/user@1000.service/b.scope"), None),
            ("/user.slice/user-1000.slice/session-1.scope", None),
            ("/user.slice/user@1000.servicex/a.scope", None),
            ("/user.slice/user@1001.service/a.scope", None),
            ("/", None),
        ] {
            assert_eq!(manager_cgroup(own, 1000).ok(), want, "{own}");
        }
        assert_eq!(
            slice_components(HELPERS_SLICE),
            [
                "fandhe.slice",
                "fandhe-container.slice",
                "fandhe-container-net.slice",
                "fandhe-container-net-helpers.slice"
            ]
        );
    }

    /// NET-7・SEC-1・REPAIR-5・#5837: 直下の scope の pid だけを残らず返す。slice が無ければ空で、上限・期限・symlink・
    /// 読めない中身は、途中までの結果を返さず失敗にする。
    #[test]
    fn net7_5837_listing_is_complete_or_fails() {
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(format!("fc-dnsh-cg-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir(&root).expect("mkdir");
        let list = |timeout: Duration| {
            let got = helper_pids_under(&root, OWN, 1000, Instant::now() + timeout);
            got.map(|mut pids| {
                pids.sort_unstable();
                pids
            })
            .map_err(|e| e.code())
        };
        let soon = Duration::from_secs(30);
        assert_eq!(list(soon), Err(NetErrorCode::FailedPrecondition));
        let manager = root.join("user.slice/user-1000.slice/user@1000.service");
        std::fs::create_dir_all(&manager).expect("mkdir");
        assert_eq!(list(soon), Ok(vec![]));

        let slice = manager.join(slice_components(HELPERS_SLICE).join("/"));
        let put = |name: &str, procs: &str| {
            let dir = slice.join(name);
            std::fs::create_dir_all(&dir).expect("mkdir");
            std::fs::write(dir.join("cgroup.procs"), procs).expect("write");
            dir
        };
        put("run-1.scope", "11\n12\n");
        put("run-2.scope", "13\n");
        put("run-2.scope/nested.scope", "97\n");
        put("other.slice", "98\n");
        put("", "99\n");
        std::fs::create_dir(slice.join("vanished.scope")).expect("mkdir");
        assert_eq!(list(soon), Ok(vec![11, 12, 13]));
        assert_eq!(list(Duration::ZERO), Err(NetErrorCode::Timeout));

        let full = |n: usize| "7\n".repeat(n);
        let bad = put("bad.scope", &full(MAX_RECOVERY_CANDIDATES - 3));
        assert_eq!(list(soon).map(|p| p.len()), Ok(MAX_RECOVERY_CANDIDATES));
        let procs = bad.join("cgroup.procs");
        for (text, want) in [
            (
                full(MAX_RECOVERY_CANDIDATES - 2),
                NetErrorCode::ResourceExhausted,
            ),
            (
                "1".repeat(PROC_MAX_BYTES + 1),
                NetErrorCode::ResourceExhausted,
            ),
            ("0\n".into(), NetErrorCode::DataLoss),
            ("x\n".into(), NetErrorCode::DataLoss),
        ] {
            std::fs::write(&procs, text).expect("write");
            assert_eq!(list(soon), Err(want));
        }
        std::fs::remove_file(&procs).expect("rm");
        symlink(slice.join("run-1.scope/cgroup.procs"), &procs).expect("symlink");
        assert_eq!(list(soon), Err(NetErrorCode::Internal));
        std::fs::remove_dir_all(&bad).expect("rm");
        symlink(slice.join("run-1.scope"), &bad).expect("symlink");
        assert_eq!(list(soon), Err(NetErrorCode::Internal));
        std::fs::remove_file(&bad).expect("rm");
        for i in 0..MAX_SLICE_ENTRIES {
            std::fs::File::create(slice.join(format!("f{i}"))).expect("create");
        }
        assert_eq!(list(soon), Err(NetErrorCode::ResourceExhausted));
        std::fs::remove_dir_all(&root).expect("cleanup");
    }

    fn status(uid: &str, inh: &str, prm: &str, eff: &str, amb: &str) -> String {
        format!(
            "Name:\tx\nUid:\t{uid}\nCapInh:\t{inh}\nCapPrm:\t{prm}\nCapEff:\t{eff}\nCapBnd:\t1ff\nCapAmb:\t{amb}\n"
        )
    }

    /// SEC-1・#5837: 権限なしか `CAP_NET_BIND_SERVICE` だけを通し、どの集合の余分も uid 0 も読めない本文も断る。
    #[test]
    fn sec1_5837_only_net_bind_service_is_allowed() {
        let uid = "1000\t1000\t1000\t1000";
        for (cap, ok) in [
            ("0", true),
            ("400", true),
            ("1400", false),
            ("200000", false),
        ] {
            for at in 0..4 {
                let c: Vec<&str> = (0..4).map(|i| if i == at { cap } else { "0" }).collect();
                let got = check_privileges(&status(uid, c[0], c[1], c[2], c[3]));
                assert_eq!(got.is_ok(), ok, "{cap} at {at}");
            }
        }
        for bad in [
            status("1000\t0\t0\t0", "0", "0", "0", "0"),
            status(uid, "0", "zz", "0", "0"),
            format!("Uid:\t{uid}\n"),
        ] {
            let e = check_privileges(&bad).expect_err("refused");
            assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        }
    }

    /// NET-7・#5837: 期待の slice の直下の scope だけを通す。slice の上の段数は問わない。
    #[test]
    fn net7_5837_placement_table() {
        const U: &str = "/user.slice/user-1000.slice/user@1000.service";
        let launcher = format!("{U}/app.slice/run-1.scope/fc-runtime");
        for (own, ok) in [
            (
                format!("{U}/fandhe.slice/{HELPERS_SLICE}/run-2.scope"),
                true,
            ),
            (format!("{U}/{HELPERS_SLICE}/run-2.scope"), true),
            (launcher.clone(), false),
            (format!("{U}/app.slice/run-2.scope"), false),
            (format!("{U}/{HELPERS_SLICE}"), false),
            (format!("{U}/{HELPERS_SLICE}/run-2.scope/sub"), false),
            (
                format!("{U}/app.slice/run-1.scope/{HELPERS_SLICE}/run-2.scope"),
                false,
            ),
            (format!("{U}/x-{HELPERS_SLICE}/run-2.scope"), false),
        ] {
            assert_eq!(check_placement(&own, &launcher).is_ok(), ok, "{own}");
        }
        // 起動元と同じ scope（移っていない）・起動元の下は断る。起動元が根に居るときは、名前だけで決まる。
        let own = format!("{U}/{HELPERS_SLICE}/run-2.scope");
        for (launcher, ok) in [
            (own.as_str(), false),
            (U, false),
            ("/", true),
            ("/user.slice/user-1", true),
        ] {
            assert_eq!(check_placement(&own, launcher).is_ok(), ok, "{launcher}");
        }
    }

    /// NET-7・#5837: cgroup v2 だけの 1 行を受け、v1 との混在・空・相対は断る。
    #[test]
    fn net7_5837_cgroup_line_must_be_pure_v2() {
        assert_eq!(parse_cgroup("0::/a/b.scope\n").expect("v2"), "/a/b.scope");
        for bad in [
            "",
            "0::\n",
            "0::a\n",
            "1:cpu:/a\n0::/a\n",
            "0::/a\n1:cpu:/a\n",
        ] {
            assert!(parse_cgroup(bad).is_err(), "{bad:?}");
        }
    }

    /// SEC-1・#5837: 所有者が自分で 0700 の実ディレクトリだけを通す。
    #[test]
    fn sec1_5837_runtime_dir_must_be_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = std::env::temp_dir().join(format!("fc-dnsh-xdg-{}", std::process::id()));
        std::fs::create_dir(&base).expect("mkdir");
        let uid = crate::sys::effective_uid();
        let check = |mode: u32, uid: u32| {
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(mode)).expect("chmod");
            check_runtime_dir(&base, uid).is_ok()
        };
        let got = [check(0o700, uid), check(0o755, uid), check(0o700, uid + 1)];
        let link = base.join("link");
        std::os::unix::fs::symlink(&base, &link).expect("symlink");
        let via_link = check_runtime_dir(&link, uid).is_ok();
        std::fs::remove_dir_all(&base).expect("cleanup");
        assert_eq!((got, via_link), ([true, false, false], false));
    }
}

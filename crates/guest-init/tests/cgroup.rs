//! cgroup の委譲と降格つき起動の公開 API の結合試験（MAC-4・CORE-3・REPAIR-4・REPAIR-12・#4658）。
//!
//! 委譲の手順（順序・最初の失敗での打ち切り・controller の欠け）は操作を記録する偽の [`CgroupOps`] で、
//! `spawn_cli` の失敗停止と計装行は委譲の無い Linux で照合する。root での降格の結果は
//! src/sys.rs の単体試験（root で走らせたとき）と実 VM（#2282）で確かめる。

use std::io;
use std::path::Path;

use fandhe_container_guest_init::cgroup::{CgroupOps, delegate};
use fandhe_container_guest_init::report::{Errno, InitOp, ReportLine};

/// 呼ばれた操作を記録し、`fail_at` 番目（0 始まり）を失敗させる。
#[derive(Default)]
struct Fake {
    calls: Vec<String>,
    fail_at: Option<usize>,
    read_back: Option<String>,
}

impl Fake {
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

impl CgroupOps for Fake {
    fn mount_cgroup2(&mut self) -> io::Result<()> {
        self.step("mount".into())
    }
    fn mkdir(&mut self, rel: &Path) -> io::Result<()> {
        self.step(format!("mkdir {}", rel.display()))
    }
    fn chown_to_guest(&mut self, rel: &Path) -> io::Result<()> {
        self.step(format!("chown {}", rel.display()))
    }
    fn write(&mut self, rel: &Path, data: &str) -> io::Result<()> {
        self.step(format!("write {} {data}", rel.display()))
    }
    fn read(&mut self, rel: &Path) -> io::Result<String> {
        self.step(format!("read {}", rel.display()))?;
        Ok(self
            .read_back
            .clone()
            .unwrap_or_else(|| "cpu io memory pids\n".into()))
    }
}

fn expected() -> Vec<String> {
    let mut v = vec![
        "mount".to_owned(),
        "write cgroup.subtree_control +cpu +memory +pids +io".to_owned(),
    ];
    for (dir, enable) in [
        ("fandhe", true),
        ("fandhe/containers", true),
        ("fandhe/cli", false),
    ] {
        v.push(format!("mkdir {dir}"));
        v.push(format!("chown {dir}"));
        for f in ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"] {
            v.push(format!("chown {dir}/{f}"));
        }
        if enable {
            v.push(format!(
                "write {dir}/cgroup.subtree_control +cpu +memory +pids +io"
            ));
            v.push(format!("read {dir}/cgroup.subtree_control"));
        }
    }
    v
}

/// MAC-4・CORE-3・#4658: 親から順に作り、所有を移し、`fandhe`・`containers` だけ controller を有効にする。
#[test]
fn mac4_core3_4658_delegate_order() {
    let mut f = Fake::default();
    delegate(&mut f).unwrap();
    assert_eq!(f.calls, expected());
}

/// MAC-4・CORE-3・#4658: どの段で失敗しても、その段の errno を返して後の段を行わない。
#[test]
fn mac4_core3_4658_delegate_stops_at_first_failure() {
    let all = expected();
    for i in 0..all.len() {
        let mut f = Fake {
            fail_at: Some(i),
            ..Fake::default()
        };
        let e = delegate(&mut f).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(13), "step {i}");
        assert_eq!(f.calls, all[..=i], "step {i}");
    }
}

/// MAC-4・CORE-3・#4658: 読み戻しに controller が欠けたら `EINVAL` で止め、子を作らない。
#[test]
fn mac4_core3_4658_delegate_rejects_missing_controller() {
    let mut f = Fake {
        read_back: Some("cpu memory pids\n".into()),
        ..Fake::default()
    };
    let e = delegate(&mut f).unwrap_err();
    assert_eq!(e.raw_os_error(), Some(22));
    assert_eq!(
        f.calls.last().unwrap(),
        "read fandhe/cgroup.subtree_control"
    );
    assert!(!f.calls.iter().any(|c| c.contains("containers")));
}

/// MAC-4・CORE-3・REPAIR-4・#4658: 計装は成功でも失敗でも 1 行を作り、失敗では errno を載せる。
#[test]
fn mac4_core3_4658_timed_reports_both_paths() {
    let (r, line) = ReportLine::timed(InitOp::CgroupDelegate, || delegate(&mut Fake::default()));
    r.unwrap();
    let ok = line.as_str();
    assert!(
        ok.starts_with("fandhe-guest: init op=cgroup-delegate result=ok elapsed_us="),
        "{ok}"
    );
    let mut f = Fake {
        fail_at: Some(0),
        ..Fake::default()
    };
    let (r, line) = ReportLine::timed(InitOp::CgroupDelegate, || delegate(&mut f));
    assert_eq!(Errno::from_io(&r.unwrap_err()), Errno::new(13));
    let err = line.as_str();
    assert!(
        err.starts_with("fandhe-guest: init op=cgroup-delegate result=error errno=13 elapsed_us="),
        "{err}"
    );
}

/// MAC-4・CORE-3・#4658: 委譲されていない（`fandhe/cli/cgroup.procs` が無い・開けない）環境では、fork も exec も
/// せずに失敗し、失敗の計装行を返す。
#[cfg(target_os = "linux")]
#[test]
fn mac4_core3_4658_spawn_cli_fails_closed_without_delegation() {
    use fandhe_container_guest_init::cgroup::spawn_cli;
    let marker = std::env::temp_dir().join(format!("fc-4658-spawn-cli-{}", std::process::id()));
    let mut cmd = std::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg("echo ran > \"$1\"")
        .arg("sh")
        .arg(&marker);
    let (r, line) = spawn_cli(cmd);
    let e = r.unwrap_err();
    assert!(!marker.exists());
    let want = format!(
        "fandhe-guest: init op=spawn-cli result=error errno={} elapsed_us=",
        Errno::from_io(&e).get()
    );
    assert!(line.as_str().starts_with(&want), "{}", line.as_str());
}

//! ゲスト内の cgroup v2 の委譲と、ゲスト内 CLI の降格つき起動（MAC-4・CORE-3・CORE-6・#4658）。
//!
//! 設計は docs/design/macos-shared-vm.md の「ゲスト内の実行ユーザー」「ゲスト内の cgroup 委譲と supervisor の起動」。
//!
//! - guest-init（root）が起動時、子を作る前に [`delegate`] を 1 回だけ実行する。1 段でも失敗したら残りを
//!   行わずに失敗を返し、呼び出し元は ready を出さずに止まる（部分的な状態で先へ進まない）
//! - 階層: `fandhe` と `fandhe/containers` は controller を束ねるだけ（no internal process 制約のためプロセスを
//!   置かない）。`fandhe/cli` は CLI 用のリーフで `subtree_control` を有効にしない
//! - 3 つとも [`GUEST_UID`]:[`GUEST_GID`] 所有。ID は数値で扱い `/etc/passwd` を読まない
//! - 未実装（REPAIR-3）: `spawn_cli` の本番の呼び出し（vsock の受け口）は G6（#2273）、実 VM での確認は #2282

use std::io;
use std::path::Path;

/// ゲスト内 CLI・core・supervisor を動かす非特権ユーザーの UID（#1906 の承認）。
pub const GUEST_UID: u32 = 1000;
/// 同じユーザーの GID。補助グループは持たせない（0 件）。
pub const GUEST_GID: u32 = 1000;
/// cgroup v2 の mount 先。
pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// 有効にする controller。
pub const CONTROLLERS: [&str; 4] = ["cpu", "memory", "pids", "io"];

const _: () = assert!(GUEST_UID != 0 && GUEST_GID != 0);

/// `subtree_control` へ書く値。
const ENABLE: &str = "+cpu +memory +pids +io";
/// 作るディレクトリ（[`CGROUP_ROOT`] からの相対）と、controller を有効にするか。親から順に並べる。
const LAYOUT: [(&str, bool); 3] = [
    ("fandhe", true),
    ("fandhe/containers", true),
    ("fandhe/cli", false),
];
/// ディレクトリと合わせて所有を移すファイル。core の `check_owned_by` が `cgroup.procs`・
/// `cgroup.subtree_control` を、スレッドの移動が `cgroup.threads` を要る。`fandhe` の `cgroup.procs` は、
/// supervisor が `cli` から `containers/fc-<id>` へ移る際の共通の祖先として書き込み権が要る。
const DELEGATED_FILES: [&str; 3] = ["cgroup.procs", "cgroup.threads", "cgroup.subtree_control"];
/// `cgroup.subtree_control` のファイル名。
const SUBTREE_CONTROL: &str = "cgroup.subtree_control";

/// [`delegate`] が使う操作。パスは [`CGROUP_ROOT`] からの相対。
pub trait CgroupOps {
    /// cgroup v2 を [`CGROUP_ROOT`] へ mount する。
    fn mount_cgroup2(&mut self) -> io::Result<()>;
    /// ディレクトリを作る（既存なら失敗）。
    fn mkdir(&mut self, rel: &Path) -> io::Result<()>;
    /// 所有を [`GUEST_UID`]:[`GUEST_GID`] へ移す（symlink を辿らない）。
    fn chown_to_guest(&mut self, rel: &Path) -> io::Result<()>;
    /// 既存のファイルへ書く。
    fn write(&mut self, rel: &Path, data: &str) -> io::Result<()>;
    /// 小さなファイルを読む。
    fn read(&mut self, rel: &Path) -> io::Result<String>;
}

/// cgroup v2 を mount し、`fandhe`・`fandhe/containers`・`fandhe/cli` を作って非特権ユーザーへ委譲する。
/// - エラー: 最初に失敗した段の `io::Error`。`subtree_control` の読み戻しに controller が欠けたら `EINVAL`
pub fn delegate<O: CgroupOps>(ops: &mut O) -> io::Result<()> {
    ops.mount_cgroup2()?;
    ops.write(Path::new(SUBTREE_CONTROL), ENABLE)?;
    for (dir, enable) in LAYOUT {
        let dir = Path::new(dir);
        ops.mkdir(dir)?;
        ops.chown_to_guest(dir)?;
        for f in DELEGATED_FILES {
            ops.chown_to_guest(&dir.join(f))?;
        }
        if enable {
            let sc = dir.join(SUBTREE_CONTROL);
            ops.write(&sc, ENABLE)?;
            if !has_all_controllers(&ops.read(&sc)?) {
                return Err(io::Error::from_raw_os_error(EINVAL));
            }
        }
    }
    Ok(())
}

/// `EINVAL`（Linux 共通）。
const EINVAL: i32 = 22;

/// `subtree_control` の内容（空白区切りの controller 名）が [`CONTROLLERS`] をすべて含むか。
fn has_all_controllers(content: &str) -> bool {
    CONTROLLERS
        .iter()
        .all(|c| content.split_ascii_whitespace().any(|w| w == *c))
}

/// CLI 用のリーフ cgroup の `cgroup.procs`。
#[cfg(any(test, target_os = "linux"))]
fn cli_procs() -> std::path::PathBuf {
    Path::new(CGROUP_ROOT).join("fandhe/cli/cgroup.procs")
}

/// ゲスト内 CLI を `fandhe/cli` へ入れ、[`GUEST_UID`]:[`GUEST_GID`]（補助グループ 0 件）へ降格してから exec する。
/// 降格のどこかが失敗すると exec せず失敗を返す（root で起動する経路は無い）。
/// - 前提: [`delegate`] が成功した後の guest-init（root）から、回収ループと排他に呼ぶ（`sys::spawn_dropped` の前提）
/// - 未実装（REPAIR-3）: 環境変数の消去と標準入出力の指定は呼び出し元（#2273）が `cmd` で行う
#[cfg(target_os = "linux")]
pub fn spawn_cli(cmd: std::process::Command) -> io::Result<std::process::Child> {
    let procs = std::fs::OpenOptions::new().write(true).open(cli_procs())?;
    crate::sys::spawn_dropped(cmd, &procs, GUEST_UID, GUEST_GID)
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(e.raw_os_error(), Some(EINVAL));
        assert_eq!(
            f.calls.last().unwrap(),
            "read fandhe/cgroup.subtree_control"
        );
        assert!(!f.calls.iter().any(|c| c.contains("containers")));
    }

    #[test]
    fn mac4_core3_4658_controllers_parse() {
        assert!(has_all_controllers("cpu io memory pids"));
        assert!(has_all_controllers(
            "cpuset cpu io memory hugetlb pids rdma\n"
        ));
        assert!(!has_all_controllers("cpuset io memory pids"));
        assert!(!has_all_controllers(""));
    }

    #[test]
    fn mac4_core3_4658_fixed_values() {
        assert_eq!((GUEST_UID, GUEST_GID), (1000, 1000));
        assert_eq!(
            cli_procs(),
            Path::new("/sys/fs/cgroup/fandhe/cli/cgroup.procs")
        );
    }
}

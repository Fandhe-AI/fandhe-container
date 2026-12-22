//! 計測ログ（op ログ）の出力先を安全に開く macOS 実装（SEC-1・REPAIR-4・CLI-1）。
//!
//! 親の `create_start` の `export_ops` から [`open_op_log`] だけが呼ばれる。契約は Linux 版（`create_start` の `op_log_file`）と同じ:
//! - 実 / 実効の UID・GID が一致し、setuid / setgid で起動されていない実行に限る（`sys::op_log_macos::unelevated_euid`。
//!   前提と限界は Linux 版の module doc）
//! - 親ディレクトリはルートから 1 要素ずつディレクトリ fd で固定しながら開き、各 fd で所有者（root か自分）
//!   と権限（group / other 書き込み可なら sticky bit を要する）を検査する。symlink は root 所有のものだけ辿る（macOS
//!   標準の `/tmp`・`/var` -> `private/...` のため）
//! - 最終要素は symlink を辿らず、通常ファイル・ハードリンク数 1・所有者が実効 UID のときだけ追記用に開く。
//!   未存在なら `O_EXCL`・mode 0600 で排他作成する
//!
//! Linux 版との差: `O_PATH` が無いため、最終要素は開く前に `fstatat`（`AT_SYMLINK_NOFOLLOW`）で種別を確かめ（デバイス・
//! FIFO を開く副作用を避ける）、開いた後に fd の dev / ino が検査時と同じことを照合する（検査と open の間の
//! 差し替えを検出する）。
//!
//! 拡張 ACL: macOS の ACL（`chmod +a`）は mode に現れず、XNU は ACL の `delete_child` を sticky bit より先に評価する。
//! そこで各ディレクトリの fd から拡張 ACL を読み、差し替え系の権限（`add_file`・`add_subdirectory`・`delete`・
//! `delete_child`・`write_security`・`chown`）を許す allow の ACE があるか、ACL を読めなければ拒否する
//! （`sys::op_log_macos::extended_acl_grants_modify`）。
//! sticky では ACL を防げないため、allow の ACE は sticky の有無によらず拒否し、ACE の対象は見ない（自分宛ての allow
//! も拒否する。保守側）。Linux 版は mode だけを見る（POSIX ACL の書き込み許可は mask として group ビットに現れるため、
//! 同じ契約になる）。

use crate::sys::op_log_macos::{self as sys, EntryKind};
use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

/// 新規作成する計測ログの mode（所有者のみ読み書き）。
const OP_LOG_CREATE_MODE: u16 = 0o600;

/// symlink を辿る回数の上限（ループ・過大な展開の防止）。
const MAX_SYMLINK_HOPS: u32 = 8;

/// 「検査 → 開く」を試す回数の上限。2 回目以降は、未存在からの排他作成が並行プロセスに負けたときだけ使う
/// （REPAIR-5: 無期限に回らない）。
const OP_LOG_OPEN_ATTEMPTS: u32 = 4;

/// 開いた fd のディレクトリが、他ユーザーに差し替えられない状態かを fd から検査する（SEC-1）。
/// ディレクトリであり、所有者が root か自分で、group / other 書き込み可なら sticky bit を要し、拡張 ACL が
/// 差し替え系の権限を許さない（読めない場合も拒否）。
pub(super) fn dir_trusted(dir: &File, euid: u32) -> bool {
    let Ok(m) = dir.metadata() else {
        return false;
    };
    let mode = m.mode();
    let writable_by_others = mode & 0o022 != 0;
    let sticky = mode & 0o1000 != 0;
    let owner_ok = m.uid() == 0 || m.uid() == euid;
    m.is_dir()
        && owner_ok
        && (!writable_by_others || sticky)
        && matches!(sys::extended_acl_grants_modify(dir), Ok(false))
}

/// 解決待ちの経路要素。`..` は物理的な親（開いた fd のスタックの 1 つ手前）へ戻る。
enum Step {
    Name(OsString),
    Parent,
}

/// `path` の各要素を `queue` の先頭へ順序を保って積み、絶対パスだったかを返す。
fn push_components(queue: &mut VecDeque<Step>, path: &Path) -> Option<bool> {
    let mut absolute = false;
    let mut steps = Vec::new();
    for c in path.components() {
        match c {
            Component::RootDir => absolute = true,
            Component::Normal(n) => steps.push(Step::Name(n.to_os_string())),
            Component::ParentDir => steps.push(Step::Parent),
            Component::CurDir => {}
            Component::Prefix(_) => return None,
        }
    }
    for st in steps.into_iter().rev() {
        queue.push_front(st);
    }
    Some(absolute)
}

/// 親ディレクトリを、ルートから 1 要素ずつディレクトリ fd で固定しながら開く（SEC-1）。
///
/// 各要素は直前に開いた fd 相対で `O_NOFOLLOW | O_DIRECTORY` で開き、開いた fd ごとに [`dir_trusted`] で
/// 検査する。パス全体を再解決しないため、検査と open の間に親を symlink へ差し替えられない。root 所有の
/// symlink だけ、その場で内容を読んで同じ手順で辿る。`..` は検査済み fd のスタックを 1 つ戻して解決し、
/// ルートより上へ出る経路は拒否する。
pub(super) fn open_trusted_parent(parent: &Path, euid: u32) -> Option<File> {
    let abs = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(parent)
    };
    let root = sys::open_root_dir().ok()?;
    if !dir_trusted(&root, euid) {
        return None;
    }
    let mut queue = VecDeque::new();
    push_components(&mut queue, &abs)?;
    // 検査済みディレクトリ fd のスタック（先頭がルート、末尾が現在位置）。
    let mut stack = vec![root];
    let mut hops = 0;
    while let Some(step) = queue.pop_front() {
        let name = match step {
            Step::Parent => {
                if stack.len() <= 1 {
                    return None;
                }
                stack.pop();
                continue;
            }
            Step::Name(n) => n,
        };
        let cur = stack.last()?;
        match sys::open_dir_at(cur, &name) {
            Ok(next) => {
                if !dir_trusted(&next, euid) {
                    return None;
                }
                stack.push(next);
            }
            Err(_) => {
                // symlink だった場合のみ、root 所有に限って辿る。それ以外は拒否する。
                let st = sys::lstat_at(cur, &name).ok()?;
                if st.kind != EntryKind::Symlink || st.uid != 0 {
                    return None;
                }
                hops += 1;
                if hops > MAX_SYMLINK_HOPS {
                    return None;
                }
                let target = sys::read_link_at(cur, &name).ok()?;
                if push_components(&mut queue, &target)? {
                    stack.truncate(1);
                }
            }
        }
    }
    stack.pop()
}

/// 計測の出力先を検査してから追記用に開く。検査を通らなければ `None`（計測を出力しない。fail-closed）。
pub(in crate::commands) fn open_op_log(path: &OsStr) -> Option<File> {
    let euid = sys::unelevated_euid()?;
    open_op_log_as(path, euid)
}

/// [`open_op_log`] の本体。所有者の照合に使う実効 UID を `euid` で受ける（単体試験が「他人の所有」を
/// root 権限なしに作るため。製品の経路は [`open_op_log`] だけ）。
pub(super) fn open_op_log_as(path: &OsStr, euid: u32) -> Option<File> {
    let path = Path::new(path);
    let name = path.file_name()?;
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dir = open_trusted_parent(parent, euid)?;
    let owned_regular = |m: &std::fs::Metadata| m.is_file() && m.nlink() == 1 && m.uid() == euid;
    for _ in 0..OP_LOG_OPEN_ATTEMPTS {
        match sys::lstat_at(&dir, name) {
            Ok(st) => {
                if st.kind != EntryKind::Regular || st.nlink != 1 || st.uid != euid {
                    return None;
                }
                let f = sys::open_append_at(&dir, name).ok()?;
                let m = f.metadata().ok()?;
                let same = m.dev() == st.dev && m.ino() == st.ino;
                return (same && owned_regular(&m)).then_some(f);
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match sys::create_append_at(&dir, name, OP_LOG_CREATE_MODE) {
                    Ok(f) => {
                        let ok = f.metadata().map(|m| owned_regular(&m)).unwrap_or(false);
                        return ok.then_some(f);
                    }
                    // 排他作成が並行プロセスに負けた: 既存対象として検査からやり直す（REPAIR-4）。
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(_) => return None,
                }
            }
            Err(_) => return None,
        }
    }
    None
}

// 試験の外部コマンドを期限つきで実行する共有補助（REPAIR-5。`Command::status()` は無期限に待つため使わない）。
// inline の `mod tests` の中では `#[path]` が実在しないディレクトリ基準になるため、ファイルの階層で取り込む。
#[cfg(test)]
#[path = "../../../../core/tests/support/reap.rs"]
mod reap;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    use super::reap;
    use crate::test_root::{TestRoot, test_root};

    /// 外部コマンド（mkfifo・chmod）を期限つきで実行し、成功を確かめる（期限切れは子を止めて回収し失敗）。
    fn run(cmd: &str, args: &[&OsStr]) {
        let st = reap::run_within(
            std::process::Command::new(cmd)
                .args(args)
                .stdin(std::process::Stdio::null()),
            reap::reap_within(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(st.success(), "{cmd} failed: {st}");
    }

    /// 試験ごとの作業ディレクトリ（mode 0700・自分の所有・一意な名前）。drop で消す。
    struct Scratch(TestRoot);

    impl Scratch {
        fn new(tag: &str) -> Self {
            Self(test_root("fc-cli-oplog-mac", tag))
        }
    }

    impl Drop for Scratch {
        /// `deny delete` の ACL があると削除が拒否されるため、先に外す。削除は続く [`TestRoot`] の drop が行う。
        fn drop(&mut self) {
            let _ = reap::run_within(
                std::process::Command::new("/bin/chmod")
                    .arg("-RN")
                    .arg(self.0.as_os_str())
                    .stdin(std::process::Stdio::null()),
                reap::reap_within(),
            );
        }
    }

    /// REPAIR-12: 削除を拒む ACL を付けた子があっても、作業ディレクトリは drop で消える。
    #[test]
    fn repair12_5769_scratch_with_deny_delete_acl_is_removed_on_drop() {
        let s = Scratch::new("cleanup");
        let root = s.0.to_path_buf();
        let d = root.join("d");
        std::fs::create_dir(&d).expect("mkdir");
        run(
            "/bin/chmod",
            &[
                OsStr::new("+a"),
                OsStr::new("everyone deny delete"),
                d.as_os_str(),
            ],
        );
        let e = std::fs::remove_dir(&d).expect_err("the ACL denies deletion");
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        drop(s);
        assert!(!root.exists());
    }

    fn euid() -> u32 {
        sys::unelevated_euid().expect("test must run unelevated")
    }

    fn open(p: &Path) -> Option<File> {
        open_op_log(p.as_os_str())
    }

    /// SEC-1・REPAIR-4: 未存在なら mode 0600 で作り、既存の自分のファイルには追記する。
    #[test]
    fn sec1_creates_0600_and_appends_to_own_file() {
        let s = Scratch::new("ok");
        let p = s.0.join("ops.jsonl");
        open(&p).expect("create").write_all(b"a\n").expect("write");
        assert_eq!(std::fs::metadata(&p).expect("stat").mode() & 0o7777, 0o600);
        open(&p).expect("append").write_all(b"b\n").expect("write");
        assert_eq!(std::fs::read_to_string(&p).expect("read"), "a\nb\n");
    }

    /// SEC-1: 最終要素の symlink・ハードリンク数 2 のファイルは開かず、リンク先を書き換えない。
    #[test]
    fn sec1_rejects_symlink_and_hardlink() {
        let s = Scratch::new("link");
        let victim = s.0.join("victim");
        std::fs::write(&victim, b"keep").expect("write");
        let sl = s.0.join("sl");
        std::os::unix::fs::symlink(&victim, &sl).expect("symlink");
        assert!(open(&sl).is_none());
        let hl = s.0.join("hl");
        std::fs::hard_link(&victim, &hl).expect("hardlink");
        assert!(open(&hl).is_none());
        assert_eq!(std::fs::read(&victim).expect("read"), b"keep");
    }

    /// SEC-1: 自分の所有でも root 所有でない親の symlink は辿らず、リンク先にファイルを作らない。
    #[test]
    fn sec1_rejects_parent_symlink_not_owned_by_root() {
        let s = Scratch::new("psl");
        let real = s.0.join("real");
        std::fs::create_dir(&real).expect("mkdir");
        let link = s.0.join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(open(&link.join("ops.jsonl")).is_none());
        assert!(!real.join("ops.jsonl").exists());
    }

    /// SEC-1: 親が他人から書ける（0777・sticky なし）なら拒否し、sticky があれば受ける。
    #[test]
    fn sec1_rejects_world_writable_parent_without_sticky() {
        let s = Scratch::new("perm");
        let d = s.0.join("d");
        std::fs::create_dir(&d).expect("mkdir");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        assert!(open(&d.join("ops.jsonl")).is_none());
        assert!(!d.join("ops.jsonl").exists());
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
        assert!(open(&d.join("ops.jsonl")).is_some());
    }

    /// SEC-1: 他人の所有のファイル・ディレクトリは拒否する。root 権限なしに「他人」を作るため、照合する
    /// 実効 UID に自分以外の値を渡す（自分の所有のものが「他人の所有」に見える）。
    #[test]
    fn sec1_rejects_file_and_parent_owned_by_others() {
        let s = Scratch::new("owner");
        let p = s.0.join("ops.jsonl");
        std::fs::write(&p, b"").expect("write");
        let other = euid().wrapping_add(1).max(1);
        assert!(open_op_log_as(p.as_os_str(), other).is_none());
        // 未存在のファイルも、親（自分の所有 = 他人の所有に見える）で拒否し作らない。
        let q = s.0.join("new.jsonl");
        assert!(open_op_log_as(q.as_os_str(), other).is_none());
        assert!(!q.exists());
        assert!(open_op_log_as(p.as_os_str(), euid()).is_some());
    }

    /// SEC-1・REPAIR-5: FIFO・デバイスは開かない（開く副作用・ブロックを起こさない）。
    #[test]
    fn repair5_rejects_fifo_and_device() {
        let s = Scratch::new("fifo");
        let f = s.0.join("fifo");
        run("mkfifo", &[f.as_os_str()]);
        assert!(open(&f).is_none());
        assert!(open(Path::new("/dev/null")).is_none());
    }

    /// SEC-1: `..` で検査済みの親へ戻る経路は解決でき、ルートより上へは出ない。
    #[test]
    fn sec1_open_trusted_parent_resolves_dotdot() {
        let s = Scratch::new("dotdot");
        std::fs::create_dir(s.0.join("a")).expect("mkdir");
        let p = s.0.join("a").join("..").join("ops.jsonl");
        assert!(open(&p).is_some());
        assert!(s.0.join("ops.jsonl").exists());
        assert!(open_trusted_parent(Path::new("/.."), euid()).is_none());
    }

    /// SEC-1: 拡張 ACL で他人に `add_file`・`delete_child` を許す親は、mode が 0700 でも拒否して作らない。
    /// deny だけの ACL（macOS のホームの `everyone deny delete` と同じ形）は受ける。
    #[test]
    fn sec1_rejects_parent_with_acl_granting_modify() {
        let s = Scratch::new("acl");
        let d = s.0.join("d");
        std::fs::create_dir(&d).expect("mkdir");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        let dir = File::open(&d).expect("open dir");
        assert_eq!(sys::extended_acl_grants_modify(&dir).ok(), Some(false));
        run(
            "/bin/chmod",
            &[
                OsStr::new("+a"),
                OsStr::new("everyone deny delete"),
                d.as_os_str(),
            ],
        );
        assert_eq!(sys::extended_acl_grants_modify(&dir).ok(), Some(false));
        assert!(open(&d.join("deny.jsonl")).is_some());
        run(
            "/bin/chmod",
            &[
                OsStr::new("+a"),
                OsStr::new("everyone allow add_file,delete_child"),
                d.as_os_str(),
            ],
        );
        assert_eq!(sys::extended_acl_grants_modify(&dir).ok(), Some(true));
        let p = d.join("ops.jsonl");
        assert!(open(&p).is_none());
        assert!(!p.exists());
        // 経路の途中のディレクトリでも拒否する。
        let sub = d.join("sub");
        std::fs::create_dir(&sub).expect("mkdir");
        assert!(open(&sub.join("ops.jsonl")).is_none());
        assert!(!sub.join("ops.jsonl").exists());
    }

    /// SEC-1: 差し替え系の 6 権限はどれか 1 つの allow でも拒否し、読み取り系だけの allow は受ける
    /// （拡張 ACL の定数は `libc` と照合できないため、ビットの値をこの試験で固定する）。
    #[test]
    fn sec1_acl_modify_mask_covers_each_permission() {
        let s = Scratch::new("aclmask");
        for (i, perm) in [
            "add_file",
            "delete",
            "add_subdirectory",
            "delete_child",
            "writesecurity",
            "chown",
            "list,search,readattr,readextattr,readsecurity",
        ]
        .into_iter()
        .enumerate()
        {
            let d = s.0.join(format!("d{i}"));
            std::fs::create_dir(&d).expect("mkdir");
            let ace = format!("everyone allow {perm}");
            run(
                "/bin/chmod",
                &[OsStr::new("+a"), OsStr::new(&ace), d.as_os_str()],
            );
            let dir = File::open(&d).expect("open dir");
            let want = !perm.starts_with("list");
            assert_eq!(
                sys::extended_acl_grants_modify(&dir).ok(),
                Some(want),
                "{perm}"
            );
            assert_eq!(open(&d.join("ops.jsonl")).is_none(), want, "{perm}");
        }
    }
}

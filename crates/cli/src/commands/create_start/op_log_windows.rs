//! 計測ログ（op ログ）の出力先を安全に開く Windows 実装（SEC-1・REPAIR-4・CLI-1）。
//!
//! 親の `create_start` の `export_ops` から [`open_op_log`] だけが呼ばれる。契約は Linux 版（`create_start` の `op_log_file`）
//! に合わせ、所有者の照合を UID ではなくトークンの SID で行う。検査の内容と Linux 版との差は `open_op_log` の doc。

use crate::sys::{self, TokenSids};
use std::ffi::{OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf, Prefix};

// CreateFileW のフラグ・アクセス権（winbase.h・winnt.h）。
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
/// ディレクトリの通過（`FILE_EXECUTE` と同値）。共有の検査を効かせるためのデータ系の権利。
const FILE_TRAVERSE: u32 = 0x0020;
const FILE_APPEND_DATA: u32 = 0x0004;
const READ_CONTROL: u32 = 0x0002_0000;
const SYNCHRONIZE: u32 = 0x0010_0000;
/// 読み書きの共有だけを許す（`FILE_SHARE_DELETE` を含めない: 開いている間の改名・削除を止める）。
const SHARE_READ_WRITE: u32 = 0x1 | 0x2;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

/// 信頼できない SID に許すと、既存の要素を消す・差し替える・ファイルを置く・reparse point に変える・
/// 権限を書き換えられる権利。
const REPLACE_RIGHTS: u32 = 0x0001_0000 // DELETE
    | 0x0000_0040 // FILE_DELETE_CHILD
    | 0x0000_0002 // FILE_ADD_FILE（= FILE_WRITE_DATA。FSCTL_SET_REPARSE_POINT に足りる）
    | 0x0000_0100 // FILE_WRITE_ATTRIBUTES（同上）
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

// ACE の型（winnt.h）。
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x0;
const ACCESS_DENIED_ACE_TYPE: u8 = 0x1;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 0x6;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 0xA;
const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 0xC;
/// `INHERIT_ONLY_ACE`（このオブジェクト自身には効かない）。
const INHERIT_ONLY_ACE: u8 = 0x08;

/// 「検査 → 開く」を試す回数の上限（未存在からの排他作成が並行プロセスに負けたときだけ使う。REPAIR-5）。
const OP_LOG_OPEN_ATTEMPTS: u32 = 4;

/// SID を組み立てる（`S-1-<authority>-<subs...>`）。
fn sid(authority: u8, subs: &[u32]) -> Vec<u8> {
    let mut v = vec![
        1,
        u8::try_from(subs.len()).unwrap_or(u8::MAX),
        0,
        0,
        0,
        0,
        0,
        authority,
    ];
    for s in subs {
        v.extend_from_slice(&s.to_le_bytes());
    }
    v
}

/// 所有者・許可先として信頼する既定の SID（SYSTEM・Administrators・TrustedInstaller）。Linux の root に相当する。
fn well_known_trusted() -> [Vec<u8>; 3] {
    [
        sid(5, &[18]),
        sid(5, &[32, 544]),
        sid(
            5,
            &[
                80,
                956_008_885,
                3_418_522_649,
                1_831_038_044,
                1_853_292_631,
                2_271_478_464,
            ],
        ),
    ]
}

fn trusted_sid(s: &[u8], id: &TokenSids) -> bool {
    s == id.user.as_slice()
        || s == id.owner.as_slice()
        || well_known_trusted().iter().any(|w| w == s)
}

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    Some(u16::from_le_bytes(b.get(off..end)?.try_into().ok()?))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    Some(u32::from_le_bytes(b.get(off..end)?.try_into().ok()?))
}

/// DACL が、信頼できない SID に [`REPLACE_RIGHTS`] を許していないかを検査する（SEC-1）。
/// 拒否の ACE は許可を狭めるだけなので無視し、許可の型のうち `ACCESS_ALLOWED_ACE` 以外（コールバック・
/// オブジェクト型等）や未知の型は判定できないため拒否する。
pub(super) fn dacl_safe(acl: &[u8], id: &TokenSids) -> bool {
    let (Some(size), Some(count)) = (u16_at(acl, 2), u16_at(acl, 4)) else {
        return false;
    };
    if usize::from(size) != acl.len() {
        return false;
    }
    let mut off = 8usize;
    for _ in 0..count {
        let (Some(&kind), Some(&flags), Some(ace_size)) =
            (acl.get(off), acl.get(off + 1), u16_at(acl, off + 2))
        else {
            return false;
        };
        let Some(end) = off.checked_add(usize::from(ace_size)) else {
            return false;
        };
        if ace_size < 4 || end > acl.len() {
            return false;
        }
        match kind {
            ACCESS_DENIED_ACE_TYPE
            | ACCESS_DENIED_OBJECT_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_ACE_TYPE
            | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => {}
            ACCESS_ALLOWED_ACE_TYPE => {
                if flags & INHERIT_ONLY_ACE == 0 {
                    let Some(mask) = u32_at(acl, off + 4) else {
                        return false;
                    };
                    let Some(ace) = acl.get(off..end) else {
                        return false;
                    };
                    let Some(len) = sys::sid_len_at(ace, 8) else {
                        return false;
                    };
                    let Some(s) = ace.get(8..8 + len) else {
                        return false;
                    };
                    if mask & REPLACE_RIGHTS != 0 && !trusted_sid(s, id) {
                        return false;
                    }
                }
            }
            _ => return false,
        }
        off = end;
    }
    true
}

/// 開いたディレクトリのハンドルが、信頼できない SID に差し替えられない状態かを検査する（SEC-1）。
pub(super) fn dir_trusted(dir: &File, id: &TokenSids) -> bool {
    let Ok(m) = dir.metadata() else {
        return false;
    };
    let attrs = m.file_attributes();
    if attrs & FILE_ATTRIBUTE_DIRECTORY == 0 || attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return false;
    }
    let Ok(sec) = sys::security_of(dir) else {
        return false;
    };
    let owner_ok = sec.owner.as_deref().is_some_and(|o| trusted_sid(o, id));
    let dacl_ok = sec.dacl.as_deref().is_some_and(|d| dacl_safe(d, id));
    owner_ok && dacl_ok
}

/// `path` をドライブ文字の verbatim 形式（`\\?\C:\`）のルートと、字句で解決した要素の列に分ける。
/// 対応しない形（UNC・デバイス名前空間・ドライブ相対・`:` を含む要素）は `None`。
fn split_drive_path(path: &Path) -> Option<(PathBuf, Vec<OsString>)> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut comps = abs.components();
    let drive = match comps.next()? {
        Component::Prefix(p) => match p.kind() {
            Prefix::Disk(d) | Prefix::VerbatimDisk(d) if d.is_ascii_alphabetic() => d,
            _ => return None,
        },
        _ => return None,
    };
    if comps.next()? != Component::RootDir {
        return None;
    }
    let mut names: Vec<OsString> = Vec::new();
    for c in comps {
        match c {
            Component::Normal(n) => {
                let s = n.to_str()?;
                if s.is_empty() || s == "." || s == ".." || s.contains([':', '\\', '/', '\0']) {
                    return None;
                }
                names.push(n.to_os_string());
            }
            Component::ParentDir => {
                names.pop()?;
            }
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir => return None,
        }
    }
    let root = PathBuf::from(format!(r"\\?\{}:\", char::from(drive)));
    Some((root, names))
}

/// ディレクトリを、reparse point を辿らず、削除の共有を許さずに、属性と記述子を読める権利で開く。
fn open_dir(p: &Path) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)
}

/// 最終要素を、reparse point を辿らず追記だけの権利で開く（`create` なら `CREATE_NEW` で排他作成）。
/// ディレクトリは `FILE_FLAG_BACKUP_SEMANTICS` を付けないため開けない。
fn open_leaf(p: &Path, create: bool) -> io::Result<File> {
    OpenOptions::new()
        .append(true)
        .create_new(create)
        .access_mode(FILE_APPEND_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE)
        .share_mode(SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(p)
}

/// 開いた最終要素が、追記してよい自分の通常ファイルかを検査する（SEC-1）。
fn leaf_ok(f: &File, id: &TokenSids) -> bool {
    let Ok(m) = f.metadata() else {
        return false;
    };
    let attrs = m.file_attributes();
    if attrs & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return false;
    }
    if !matches!(sys::link_count(f), Ok(1)) {
        return false;
    }
    let Ok(sec) = sys::security_of(f) else {
        return false;
    };
    sec.owner
        .as_deref()
        .is_some_and(|o| o == id.user.as_slice() || o == id.owner.as_slice())
}

/// 計測の出力先を検査してから追記用に開く。検査を通らなければ `None`（計測を出力しない。fail-closed）。
///
/// 所有者の照合は UID ではなくトークンの SID で行う:
/// - 経路はドライブ文字の絶対パス（相対パスは作業ディレクトリと結合）に限り、UNC・デバイス名前空間・代替
///   データストリーム（要素に `:`）は拒否する。`..` は字句で解決する（下の reparse point の拒否により、
///   字句の解決と実際の解決が一致する）
/// - ルートから 1 要素ずつ、reparse point を辿らずに（`FILE_FLAG_OPEN_REPARSE_POINT`）、削除の共有を許さずに（`FILE_SHARE_DELETE`
///   なし）ディレクトリのハンドルを開いて保持する。共有の検査はデータ系の権利を含むハンドルにだけ効くため
///   `FILE_TRAVERSE` も要求する。保持の間、その要素は改名・削除できず、後続の要素をパスで開いても検査済みの
///   同じディレクトリを通る（差し替え防止の本体は下の DACL の検査で、保持は補助）
/// - 各ハンドルで、reparse point でないディレクトリであること、所有者が信頼できる SID（自分のトークンの `TokenUser` /
///   `TokenOwner`・SYSTEM・Administrators・TrustedInstaller）であること、DACL が信頼できない SID に既存の要素を消す・
///   差し替える・ファイルを置く・reparse point に変える権限（`DELETE`・`FILE_DELETE_CHILD`・`FILE_ADD_FILE`・
///   `FILE_WRITE_ATTRIBUTES`・`WRITE_DAC`・`WRITE_OWNER`・`GENERIC_ALL`・`GENERIC_WRITE`）を許していないことを検査する。
///   `FILE_ADD_FILE`・`FILE_WRITE_ATTRIBUTES` は空のディレクトリを junction に変える `FSCTL_SET_REPARSE_POINT` に
///   足りるため拒否する。サブディレクトリの追加だけ（`FILE_ADD_SUBDIRECTORY`。`C:\` の Authenticated Users の既定）は
///   Linux の sticky bit に相当するものとして受ける（他人が先に作った同名の要素は、所有者の照合かディレクトリの
///   拒否で弾く）。NULL DACL・未知の許可型の ACE は拒否する（fail-closed）
/// - 最終要素は reparse point を辿らずに開き、ディレクトリでも reparse point でもなく、ハードリンク数 1 で、所有者が
///   `TokenUser` か `TokenOwner` のときだけ追記に使う。未存在なら排他作成（`CREATE_NEW`）する
///
/// Linux 版との差:
/// - ディレクトリの reparse point（symlink・junction）は所有者によらず辿らない（Linux は root 所有の symlink だけ辿る）。
///   Windows の標準の一時ディレクトリの経路には reparse point が無いため、辿る例外を置かない
/// - 新しく作るファイルの DACL は明示せず、親から継承する（std の `OpenOptions` は記述子を渡せず、
///   FFI で `CreateFileW` を持つほどの差ではないため。中身は計測値で秘密を含まない）
/// - 実効 UID の食い違い（setuid）の検出に相当するものは無い（Windows に setuid が無いため）
/// - ドライブ文字が SMB の割り当てドライブのとき、所有者・DACL の SID はリモート機のものとして照合する（SYSTEM・
///   Administrators は同じ SID のため、リモートの管理者の所有も信頼する）。固定ドライブに限る判定は FFI が
///   増えるため置かない
pub(in crate::commands) fn open_op_log(path: &OsStr) -> Option<File> {
    let id = sys::token_sids().ok()?;
    open_op_log_as(path, &id)
}

/// [`open_op_log`] の本体。照合に使うトークンの SID を `id` で受ける（単体試験が「他人の所有」を管理者権限なしに
/// 作るため。製品の経路は [`open_op_log`] だけ）。
pub(super) fn open_op_log_as(path: &OsStr, id: &TokenSids) -> Option<File> {
    let (root, mut names) = split_drive_path(Path::new(path))?;
    let leaf = names.pop()?;
    let mut cur = root;
    // 検査済みの祖先のハンドルを、最終要素を開き終えるまで保持する（改名・削除を止める）。
    let mut held = Vec::with_capacity(names.len() + 1);
    let root_dir = open_dir(&cur).ok()?;
    if !dir_trusted(&root_dir, id) {
        return None;
    }
    held.push(root_dir);
    for n in &names {
        cur.push(n);
        let d = open_dir(&cur).ok()?;
        if !dir_trusted(&d, id) {
            return None;
        }
        held.push(d);
    }
    cur.push(&leaf);
    for _ in 0..OP_LOG_OPEN_ATTEMPTS {
        match open_leaf(&cur, false) {
            Ok(f) => return leaf_ok(&f, id).then_some(f),
            Err(e) if e.kind() == io::ErrorKind::NotFound => match open_leaf(&cur, true) {
                Ok(f) => return leaf_ok(&f, id).then_some(f),
                // 排他作成が並行プロセスに負けた: 既存対象として開き直す（REPAIR-4）。
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(_) => return None,
            },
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

    /// 試験ごとの作業ディレクトリ。drop で消す。
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let p =
                std::env::temp_dir().join(format!("fc-cli-oplog-win-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("mkdir");
            Self(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn id() -> TokenSids {
        sys::token_sids().expect("token sids")
    }

    fn open(p: &Path) -> Option<File> {
        open_op_log_as(p.as_os_str(), &id())
    }

    /// 外部コマンド（icacls・mklink）を期限つきで実行し、成功を確かめる（REPAIR-5。期限切れは子を止めて
    /// 回収し失敗にする。`Command::status()` は無期限に待つため使わない）。
    fn run(cmd: &str, args: &[&OsStr]) {
        let st = super::reap::run_within(
            std::process::Command::new(cmd)
                .args(args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null()),
            super::reap::reap_within(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        assert!(st.success(), "{cmd} failed: {st}");
    }

    /// ACL を組み立てる（ヘッダ 8 バイト + ACE 列）。
    fn acl(aces: &[(u8, u8, u32, Vec<u8>)]) -> Vec<u8> {
        let mut body = Vec::new();
        for (kind, flags, mask, s) in aces {
            let size = u16::try_from(8 + s.len()).expect("ace size");
            body.push(*kind);
            body.push(*flags);
            body.extend_from_slice(&size.to_le_bytes());
            body.extend_from_slice(&mask.to_le_bytes());
            body.extend_from_slice(s);
        }
        let size = u16::try_from(8 + body.len()).expect("acl size");
        let count = u16::try_from(aces.len()).expect("ace count");
        let mut v = vec![2, 0];
        v.extend_from_slice(&size.to_le_bytes());
        v.extend_from_slice(&count.to_le_bytes());
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(&body);
        v
    }

    /// SEC-1・REPAIR-4・CLI-1: 未存在なら作り、既存の自分のファイルには追記する。
    #[test]
    fn sec1_creates_and_appends_to_own_file() {
        let s = Scratch::new("ok");
        let p = s.0.join("ops.jsonl");
        open(&p)
            .unwrap_or_else(|| panic!("create refused:\n{}", ancestors_report(&s.0)))
            .write_all(b"a\n")
            .expect("write");
        open(&p).expect("append").write_all(b"b\n").expect("write");
        assert_eq!(std::fs::read_to_string(&p).expect("read"), "a\nb\n");
        // 相対の `..` を含む経路も字句で解決して同じファイルへ届く。
        std::fs::create_dir(s.0.join("a")).expect("mkdir");
        let q = s.0.join("a").join("..").join("ops.jsonl");
        open(&q).expect("dotdot").write_all(b"c\n").expect("write");
        assert_eq!(std::fs::read_to_string(&p).expect("read"), "a\nb\nc\n");
    }

    /// 試験の失敗時の切り分け用に、祖先ごとの判定（属性・所有者・DACL）を並べる。
    fn ancestors_report(p: &Path) -> String {
        let me = id();
        let mut out = String::new();
        let Some((mut cur, names)) = split_drive_path(p) else {
            return "unsupported path form".into();
        };
        for i in 0..=names.len() {
            if let Some(n) = i.checked_sub(1).and_then(|j| names.get(j)) {
                cur.push(n);
            }
            let line = match open_dir(&cur) {
                Err(e) => format!("{}: open failed: {e}", cur.display()),
                Ok(d) => {
                    let attrs = d.metadata().map(|m| m.file_attributes()).ok();
                    let sec = sys::security_of(&d).ok();
                    let owner = sec
                        .as_ref()
                        .and_then(|s| s.owner.as_deref())
                        .map(|o| trusted_sid(o, &me));
                    let dacl = sec
                        .as_ref()
                        .and_then(|s| s.dacl.as_deref())
                        .map(|a| dacl_safe(a, &me));
                    format!(
                        "{}: attrs={attrs:?} owner_trusted={owner:?} dacl_safe={dacl:?}",
                        cur.display()
                    )
                }
            };
            out.push_str(&line);
            out.push('\n');
        }
        out
    }

    /// SEC-1: 親が他人（Everyone）に変更権限を許していれば拒否し、サブディレクトリの追加だけの権限なら受ける。
    #[test]
    fn sec1_rejects_parent_writable_by_everyone() {
        let s = Scratch::new("perm");
        let d = s.0.join("d");
        std::fs::create_dir(&d).expect("mkdir");
        run(
            "icacls",
            &[
                d.as_os_str(),
                OsStr::new("/grant"),
                OsStr::new("*S-1-1-0:(M)"),
            ],
        );
        assert!(open(&d.join("ops.jsonl")).is_none());
        assert!(!d.join("ops.jsonl").exists());
        run(
            "icacls",
            &[
                d.as_os_str(),
                OsStr::new("/remove:g"),
                OsStr::new("*S-1-1-0"),
            ],
        );
        run(
            "icacls",
            &[
                d.as_os_str(),
                OsStr::new("/grant"),
                OsStr::new("*S-1-1-0:(AD)"),
            ],
        );
        assert!(open(&d.join("ops.jsonl")).is_some());
    }

    /// SEC-1: 親・最終要素の reparse point（junction）は辿らず、リンク先にファイルを作らない。ハードリンク数 2 の
    /// ファイルは開かない。
    #[test]
    fn sec1_rejects_junction_and_hardlink() {
        let s = Scratch::new("link");
        let real = s.0.join("real");
        std::fs::create_dir(&real).expect("mkdir");
        let j = s.0.join("j");
        run(
            "cmd",
            &[
                OsStr::new("/c"),
                OsStr::new("mklink"),
                OsStr::new("/J"),
                j.as_os_str(),
                real.as_os_str(),
            ],
        );
        assert!(open(&j.join("ops.jsonl")).is_none());
        assert!(!real.join("ops.jsonl").exists());
        assert!(open(&j).is_none());
        let victim = s.0.join("victim");
        std::fs::write(&victim, b"keep").expect("write");
        let hl = s.0.join("hl");
        std::fs::hard_link(&victim, &hl).expect("hardlink");
        assert!(open(&hl).is_none());
        assert_eq!(std::fs::read(&victim).expect("read"), b"keep");
    }

    /// SEC-1: 他人の所有のファイル・他人が全権を持つ親は拒否する。管理者権限なしに「他人」を作るため、照合する
    /// トークンの SID に自分以外の値を渡す（自分の所有・自分の全権が「他人」に見える）。
    #[test]
    fn sec1_rejects_file_and_parent_owned_by_others() {
        let s = Scratch::new("owner");
        let p = s.0.join("ops.jsonl");
        std::fs::write(&p, b"").expect("write");
        let other = TokenSids {
            user: sid(5, &[21, 1, 2, 3, 4321]),
            owner: sid(5, &[21, 1, 2, 3, 4321]),
        };
        assert!(open_op_log_as(p.as_os_str(), &other).is_none());
        let q = s.0.join("new.jsonl");
        assert!(open_op_log_as(q.as_os_str(), &other).is_none());
        assert!(!q.exists());
        assert!(open(&p).is_some());
    }

    /// SEC-1: UNC・デバイス名前空間・代替データストリーム・ドライブ相対の経路は拒否する。
    #[test]
    fn sec1_rejects_unsupported_path_forms() {
        for p in [
            r"\\server\share\ops.jsonl",
            r"\\.\NUL",
            r"C:\x\ops.jsonl:ads",
            r"C:ops.jsonl",
        ] {
            assert!(split_drive_path(Path::new(p)).is_none(), "{p}");
        }
        let (root, names) = split_drive_path(Path::new(r"C:\a\b\..\c")).expect("split");
        assert_eq!(root, PathBuf::from(r"\\?\C:\"));
        assert_eq!(names, vec![OsString::from("a"), OsString::from("c")]);
    }

    /// SEC-1: DACL の判定（信頼できない SID への変更権限・NULL 相当の不正形・未知の型は拒否、継承専用・拒否型・
    /// サブディレクトリの追加だけの許可は受ける。ファイルの追加・属性の書き込みは junction 化に足りるため拒否）。
    #[test]
    fn sec1_dacl_safe_cases() {
        let me = TokenSids {
            user: sid(5, &[21, 9, 9, 9, 1000]),
            owner: sid(5, &[21, 9, 9, 9, 1000]),
        };
        let everyone = sid(1, &[0]);
        let full = 0x001F_01FF;
        assert!(dacl_safe(&acl(&[(0, 0, full, me.user.clone())]), &me));
        assert!(dacl_safe(&acl(&[(0, 0, full, sid(5, &[18]))]), &me));
        assert!(!dacl_safe(
            &acl(&[(0, 0, 0x0001_0000, everyone.clone())]),
            &me
        ));
        assert!(!dacl_safe(&acl(&[(0, 0, 0x40, everyone.clone())]), &me));
        assert!(!dacl_safe(
            &acl(&[(0, 0, 0x1000_0000, everyone.clone())]),
            &me
        ));
        assert!(dacl_safe(
            &acl(&[(0, 0, 0x0012_00A9 | 0x4, everyone.clone())]),
            &me
        ));
        assert!(!dacl_safe(&acl(&[(0, 0, 0x2, everyone.clone())]), &me));
        assert!(!dacl_safe(&acl(&[(0, 0, 0x100, everyone.clone())]), &me));
        assert!(dacl_safe(
            &acl(&[(0, INHERIT_ONLY_ACE, full, everyone.clone())]),
            &me
        ));
        assert!(dacl_safe(&acl(&[(1, 0, full, everyone.clone())]), &me));
        assert!(!dacl_safe(&acl(&[(9, 0, 0x1, everyone.clone())]), &me));
        let mut broken = acl(&[(0, 0, full, me.user.clone())]);
        broken.truncate(broken.len() - 1);
        assert!(!dacl_safe(&broken, &me));
    }
}

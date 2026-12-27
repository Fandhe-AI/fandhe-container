//! rootfs の `/etc/passwd`・`/etc/group` から、`user[:group]` の指定を uid・gid へ解決する部品（SEC-1・SEC-5・OCI-1・CRI-2・#5864）。
//!
//! - 呼び出し元: `fandhe-container-cri` の `ImageRootfsSource`（イメージの User・`run_as_username`・補助グループ）と、
//!   `fandhe-container-cli` の `exec --user`
//! - 信頼境界: rootfs の中身は信用しない。読み取りは [`read_rootfs_file_in`] の fd 起点で、symlink を辿らず、バイト数と行数に
//!   上限を付ける。上限を超えた本文は切り捨てずエラーにする
//! - 名前は行の第 1 フィールドとの完全一致の比較にだけ使い、パス要素にしない
//! - ID 写像に含まれるかは見ない（起動の経路が検査する）

use super::extract::ExtractRoot;
use super::rootfs_read::read_rootfs_file_in;
use crate::error::OciErrorCode;

/// User の数値 1 項目の最大桁数（`u32` の 10 桁）。
const MAX_ID_DIGITS: usize = 10;
/// `/etc/passwd`・`/etc/group` 1 ファイルの読み取り上限（REPAIR-5・SEC-1）。
const MAX_ETC_FILE_BYTES: u64 = 1 << 20;
/// 上記ファイルの行数の上限（超過は [`EtcReadError::Untrusted`]。切り捨てない）。
pub const MAX_ETC_LINES: usize = 65_536;
/// 名前 1 件の最大バイト数。
pub const MAX_NAME_BYTES: usize = 256;

/// User の 1 項目（uid / gid のどちらでも使う）。名前は passwd / group で引く。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdPart {
    /// 数値の ID。
    Id(u32),
    /// 名前（検証済み）。
    Name(String),
}

/// 解決が要る User の指定（`user[:group]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserLookup {
    /// ユーザー。
    pub user: IdPart,
    /// グループ（省略は `None`）。
    pub group: Option<IdPart>,
}

/// 1 項目を解く。空・`u32` を超える数値・長すぎる名前・名前に使えない文字は `None`。
pub fn parse_id_part(s: &str) -> Option<IdPart> {
    if s.is_empty() {
        return None;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        if s.len() > MAX_ID_DIGITS {
            return None;
        }
        return s.parse::<u32>().ok().map(IdPart::Id);
    }
    if s.len() > MAX_NAME_BYTES || s.bytes().any(|b| matches!(b, 0 | b':' | b'\n' | b'/')) {
        return None;
    }
    Some(IdPart::Name(s.to_owned()))
}

/// `user[:group]` を解く。形式が不正なら `None`（呼び出し側が拒否する）。
pub fn parse_user_lookup(user: &str) -> Option<UserLookup> {
    match user.split_once(':') {
        None => Some(UserLookup {
            user: parse_id_part(user)?,
            group: None,
        }),
        Some((u, g)) => Some(UserLookup {
            user: parse_id_part(u)?,
            group: Some(parse_id_part(g)?),
        }),
    }
}

/// passwd / group の行を走査する。空行・コメント・NIS（`+` `-`）行・UTF-8 でない行は読み飛ばす。
fn etc_fields(body: &[u8]) -> impl Iterator<Item = Vec<&str>> {
    body.split(|b| *b == b'\n')
        .filter_map(|l| std::str::from_utf8(l).ok())
        .map(|l| l.trim_end_matches('\r'))
        .filter(|l| !l.is_empty() && !l.starts_with(['#', '+', '-']))
        .map(|l| l.split(':').collect::<Vec<_>>())
}

/// passwd から `(uid, gid)` を引く（`by_name` か uid）。形式が崩れた行は読み飛ばし、最初の一致を採る。
pub fn passwd_entry(body: &[u8], key: &IdPart) -> Option<(u32, u32)> {
    etc_fields(body).find_map(|f| {
        let (name, uid, gid) = (
            f.first()?,
            f.get(2)?.parse::<u32>().ok()?,
            f.get(3)?.parse::<u32>().ok()?,
        );
        match key {
            // 空の名前は、崩れた行（`:x:0:0::/:`）に一致させない（SEC-5）。
            IdPart::Name(n) if !n.is_empty() && n == name => Some((uid, gid)),
            IdPart::Id(u) if *u == uid => Some((uid, gid)),
            _ => None,
        }
    })
}

/// group から gid を名前で引く（空の名前はどの行にも一致しない）。
fn group_gid(body: &[u8], name: &str) -> Option<u32> {
    etc_fields(body).find_map(|f| {
        if !name.is_empty() && *f.first()? == name {
            f.get(2)?.parse::<u32>().ok()
        } else {
            None
        }
    })
}

/// passwd から uid の最初の一致の名前を引く（形式が崩れた行は読み飛ばす）。
pub fn passwd_name_of(body: &[u8], uid: u32) -> Option<String> {
    etc_fields(body).find_map(|f| {
        let (name, id) = (f.first()?, f.get(2)?.parse::<u32>().ok()?);
        // 空の名前は不正エントリとして除く（空名が group の空メンバーに一致するのを防ぐ。#2667・SEC-5）。
        (id == uid && !name.is_empty()).then(|| (*name).to_owned())
    })
}

/// group から、第 4 フィールド（メンバー一覧）に `user` を含む行の gid を行順に集める（重複は除く）。
///
/// グループ名が `user` と同じ行は除く（containerd の `WithAdditionalGIDs` と同じ。#2667）。形式が崩れた行は読み飛ばす。
pub fn group_memberships(body: &[u8], user: &str) -> Vec<u32> {
    // 空の検索名は空メンバー（`root:x:0:`）に一致して無関係な gid を混入させるため、何も返さない。
    if user.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<u32> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for f in etc_fields(body) {
        let (Some(name), Some(gid), Some(members)) = (
            f.first(),
            f.get(2).and_then(|g| g.parse::<u32>().ok()),
            f.get(3),
        ) else {
            continue;
        };
        if *name != user && members.split(',').any(|m| m == user) && seen.insert(gid) {
            out.push(gid);
        }
    }
    out
}

/// rootfs の `etc/<file>` を、根の fd 起点（`read_rootfs_file_in`）で読む。`Ok(None)` は不在、`Err` は読めない（呼び出し側が拒否か未解決にする）。
pub fn read_etc(rootfs: &ExtractRoot, file: &str) -> Result<Option<Vec<u8>>, EtcReadError> {
    let body = read_rootfs_file_in(rootfs, &["etc", file], MAX_ETC_FILE_BYTES).map_err(|e| {
        if e.code() == OciErrorCode::Unimplemented {
            EtcReadError::Unsupported
        } else {
            EtcReadError::Untrusted
        }
    })?;
    // 行数上限を超える本文は切り捨てず未解決にする（後続行の取りこぼしで gid が 0 に落ちるのを防ぐ）。
    if let Some(b) = &body
        && b.split(|c| *c == b'\n').count() > MAX_ETC_LINES
    {
        return Err(EtcReadError::Untrusted);
    }
    Ok(body)
}

/// [`read_etc`] の失敗の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtcReadError {
    /// `openat2` 不可・非対応 OS など、安全に読む手段が無い。
    Unsupported,
    /// symlink・FIFO・上限超過など、安全に読めない。
    Untrusted,
}

/// [`resolve_user`] の失敗の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserLookupError {
    /// ユーザー名が passwd に無い（passwd が無い場合を含む）。
    UserNotFound,
    /// グループ名が group に無い（group が無い場合を含む）。
    GroupNotFound,
    /// passwd か group を読めない。
    Unreadable(EtcReadError),
}

/// 名前・uid のみの User を `(uid, gid)` へ解決する。失敗しても root へ落とさない。
///
/// uid のみで passwd に行が無い（または passwd が無い）ときは gid 0（runc / containerd と同じ。uid は root にしない）。
/// passwd / group が読めない（symlink・FIFO・上限超過等）ときは gid 0 へ落とさずエラーにする。
pub fn resolve_user(
    rootfs: &ExtractRoot,
    lookup: &UserLookup,
) -> Result<(u32, u32), UserLookupError> {
    let passwd = match &lookup.user {
        IdPart::Id(_) if matches!(lookup.group, Some(IdPart::Id(_))) => None,
        _ => read_etc(rootfs, "passwd").map_err(UserLookupError::Unreadable)?,
    };
    let found = passwd
        .as_deref()
        .and_then(|b| passwd_entry(b, &lookup.user));
    let uid = match (&lookup.user, found) {
        (_, Some((uid, _))) => uid,
        (IdPart::Id(u), None) => *u,
        (IdPart::Name(_), None) => return Err(UserLookupError::UserNotFound),
    };
    let gid = match &lookup.group {
        Some(IdPart::Id(g)) => *g,
        Some(IdPart::Name(n)) => {
            let body = read_etc(rootfs, "group").map_err(UserLookupError::Unreadable)?;
            body.and_then(|b| group_gid(&b, n))
                .ok_or(UserLookupError::GroupNotFound)?
        }
        None => found.map_or(0, |(_, g)| g),
    };
    Ok((uid, gid))
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod tests {
    use super::*;

    /// SEC-1・SEC-5・REPAIR-5: 見つからない名前と、安全に読めないファイルを別の失敗として返す。
    /// 解決の表と上限の境界は cri の `bundle::image_rootfs` の試験が照合する。
    #[test]
    fn sec5_5864_not_found_and_unreadable_are_distinct() {
        use UserLookupError::{GroupNotFound, Unreadable, UserNotFound};
        let path = std::env::temp_dir().join(format!("fc-rootfs-user-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let root = ExtractRoot::create_private_dir(&path).unwrap();
        let get = |u: &str| resolve_user(&root, &parse_user_lookup(u).unwrap());
        let (passwd, group) = (path.join("etc/passwd"), path.join("etc/group"));
        std::fs::create_dir(path.join("etc")).unwrap();
        assert_eq!(get("app"), Err(UserNotFound));
        assert_eq!(get("1000"), Ok((1000, 0)));

        std::fs::write(&passwd, "app:x:1000:1001::/h:/bin/sh\n").unwrap();
        assert_eq!(get("app"), Ok((1000, 1001)));
        assert_eq!(get("ghost"), Err(UserNotFound));
        assert_eq!(get("app:staff"), Err(GroupNotFound));
        std::fs::write(&group, "staff:x:50:\n").unwrap();
        assert_eq!(get("app:staff"), Ok((1000, 50)));
        assert_eq!(get("app:ghost"), Err(GroupNotFound));

        for file in [&group, &passwd] {
            std::fs::rename(file, path.join("moved")).unwrap();
            std::os::unix::fs::symlink(path.join("moved"), file).unwrap();
            let want = Err(Unreadable(EtcReadError::Untrusted));
            assert_eq!(get("app:staff"), want, "{file:?}");
        }
        let _ = std::fs::remove_dir_all(&path);
    }

    /// SEC-5・OCI-1・#5990: 空の名前は、第 1 フィールドが空の崩れた行に一致しない。uid で引く結果は変わらない。
    #[test]
    fn sec5_5990_empty_name_matches_no_entry() {
        let passwd = b":x:0:7::/:\napp:x:1000:1001::/h:/bin/sh\n";
        let name = |n: &str| IdPart::Name(n.to_owned());
        assert_eq!(passwd_entry(passwd, &name("")), None);
        assert_eq!(passwd_entry(passwd, &name("app")), Some((1000, 1001)));
        assert_eq!(passwd_entry(passwd, &IdPart::Id(0)), Some((0, 7)));

        let path = std::env::temp_dir().join(format!("fc-rootfs-empty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        let root = ExtractRoot::create_private_dir(&path).unwrap();
        std::fs::create_dir(path.join("etc")).unwrap();
        std::fs::write(path.join("etc/passwd"), passwd).unwrap();
        std::fs::write(path.join("etc/group"), ":x:0:\n").unwrap();
        let get = |user, group| resolve_user(&root, &UserLookup { user, group });
        assert_eq!(get(name(""), None), Err(UserLookupError::UserNotFound));
        assert_eq!(
            get(name("app"), Some(name(""))),
            Err(UserLookupError::GroupNotFound)
        );
        assert_eq!(get(IdPart::Id(0), None), Ok((0, 7)));
        let _ = std::fs::remove_dir_all(&path);
    }
}

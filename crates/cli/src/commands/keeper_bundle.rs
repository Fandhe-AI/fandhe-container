//! macOS の create で、bundle を VM 保持役の共有ルート（`<RuntimeDir>/vm-default-share`）の下へ複製する（MAC-4・SEC-1）。
//!
//! - 信頼境界: 複製元は CLI の利用者自身の入力で、CLI は利用者の権限で読む（読めない物は読まない）。複製先は保持役の
//!   0700 の RuntimeDir の下で、`<共有ルート>/<ID>` を排他で作り、その下では新規作成だけを行う（既存を上書きしない）
//! - パス境界: `root.path` は相対で `..` を持たないものだけ。bundle から rootfs までの途中の要素は symlink を辿らない。
//!   rootfs の中の symlink は辿らずに symlink として写す（ゲストの中で解決される）
//! - 上限（REPAIR-5）: 件数・合計バイト・深さを、確保・複製の前に確かめる（値は仮。実 VM で未計測）
//! - 写さないもの: 所有者（複製先は利用者の所有）、setuid・setgid・sticky。特殊ファイルは拒否する
//! - 設計: docs/design/macos-shared-vm.md「3 本目の記録（create と所属の登録）」

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

use fandhe_container_core::oci_runtime::{CONFIG_MAX_BYTES, parse_config_bytes};
use fandhe_container_core::traits::{ContainerId, ErrorCode, TraitError};

/// 読む側の `O_NONBLOCK`（`lstat` と `open` の間に FIFO へ差し替えられても止まらない。REPAIR-5）。
/// 出典: macOS SDK `sys/fcntl.h`・Linux `include/uapi/asm-generic/fcntl.h`（x86_64・aarch64 で同じ値）。
#[cfg(target_os = "macos")]
pub(super) const O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
pub(super) const O_NONBLOCK: i32 = 0o4000;
/// 最終要素の symlink を辿らない `O_NOFOLLOW`（辿れば `ELOOP`）。
/// 出典: macOS SDK `sys/fcntl.h`・Linux `include/uapi/asm-generic/fcntl.h`（x86_64）・
/// `arch/arm64/include/uapi/asm/fcntl.h`（aarch64）。
#[cfg(target_os = "macos")]
pub(super) const O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(super) const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
pub(super) const O_NOFOLLOW: i32 = 0o100000;

/// 複製する rootfs の項目数の上限（仮の値。実 VM で未計測）。
const MAX_ENTRIES: u64 = 1 << 20;
/// 複製する通常ファイルの合計バイトの上限（仮の値。実 VM で未計測）。
const MAX_BYTES: u64 = 32 << 30;
/// rootfs の中のディレクトリの深さの上限（再帰の深さ。仮の値）。
const MAX_DEPTH: u32 = 128;

/// 複製元の bundle（読んだ config.json のバイト列と、検証済みの rootfs の位置）。
#[derive(Debug)]
pub(super) struct Source {
    config: Vec<u8>,
    rootfs: PathBuf,
    root_rel: PathBuf,
}

/// bundle の config.json を読み、`root` を確かめる（共有ルートにも保持役にも触らない）。
///
/// - エラー: 読めない・壊れている・`..` を含む `root.path` は `INVALID_ARGUMENT`、上限超えは `RESOURCE_EXHAUSTED`。
///   絶対パスの `root.path`・`readonly` でない root は `UNIMPLEMENTED`（plugin-macos の受ける形に合わせる）
pub(super) fn read_source(bundle: &Path) -> Result<Source, TraitError> {
    let config = read_config(&bundle.join("config.json"))?;
    let parsed = parse_config_bytes(&config)
        .map_err(|_| invalid("config.json is not a valid OCI runtime config"))?;
    let root = parsed.root();
    let root_rel = root.path().to_path_buf();
    if root_rel.is_absolute() {
        return Err(unimplemented(
            "an absolute root.path is not supported through the vm keeper yet",
        ));
    }
    let mut rootfs = bundle.to_path_buf();
    let mut depth = 0usize;
    for c in root_rel.components() {
        match c {
            Component::CurDir => continue,
            Component::Normal(name) => rootfs.push(name),
            _ => return Err(invalid("root.path must stay inside the bundle")),
        }
        depth += 1;
        // 途中・末尾の要素とも symlink を辿らず、ディレクトリであることを確かめる。
        match fs::symlink_metadata(&rootfs) {
            Ok(m) if m.file_type().is_dir() => {}
            _ => return Err(invalid("root.path is not a directory inside the bundle")),
        }
    }
    if depth == 0 {
        return Err(invalid("root.path must name a directory inside the bundle"));
    }
    if !root.readonly() {
        return Err(unimplemented(
            "a writable root is not supported through the vm keeper yet",
        ));
    }
    Ok(Source {
        config,
        rootfs,
        root_rel,
    })
}

/// `<share>/<id>` を 0700 で排他に作る（共有ルートは symlink でないディレクトリに限る）。
///
/// - エラー: 既にあれば `ALREADY_EXISTS`（消さない。前の create の残りでありうる）。共有ルートの形の違反は
///   `FAILED_PRECONDITION`
pub(super) fn create_dir(share: &Path, id: &ContainerId) -> Result<PathBuf, TraitError> {
    plain_share(share)?;
    // ID は `ContainerId` の検査で 1 要素（`.`・`..`・区切りを含まない）。
    let dir = share.join(id.as_str());
    match DirBuilder::new().mode(0o700).create(&dir) {
        Ok(()) => Ok(dir),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(TraitError::new(
            ErrorCode::AlreadyExists,
            "a bundle for this container id is already in the vm share",
        )),
        Err(e) => Err(placing(&e)),
    }
}

/// 共有ルートに、ID と大文字小文字だけが違う名前の項目が無いことを確かめる（IO-5。登録の前に呼ぶ）。
///
/// macOS の既定の APFS は大文字小文字を区別せず、`web` があると `<share>/Web` はそれに当たる。ID は ASCII だけ
/// （`ContainerId`）なので `eq_ignore_ascii_case` で FS の同一視と揃う。綴りまで同じ項目は [`create_dir`] に任せる。
/// - エラー: 当たれば `ALREADY_EXISTS`、共有ルートの形の違反は `FAILED_PRECONDITION`、読めなければ `INTERNAL`
pub(super) fn check_case_free(share: &Path, id: &ContainerId) -> Result<(), TraitError> {
    plain_share(share)?;
    for entry in fs::read_dir(share).map_err(|e| placing(&e))? {
        let name = entry.map_err(|e| placing(&e))?.file_name();
        if differs_only_in_case(name.as_encoded_bytes(), id.as_str()) {
            return Err(case_variant_exists());
        }
    }
    Ok(())
}

/// `name` が `id` と ASCII の大文字小文字だけ違うか（IO-5。経路をまたぐ照合でも同じ判定を使う）。
pub(super) fn differs_only_in_case(name: &[u8], id: &str) -> bool {
    name != id.as_bytes() && name.eq_ignore_ascii_case(id.as_bytes())
}

/// 大文字小文字だけ違う ID が在るときの create の `ALREADY_EXISTS`（既定・`--isolation vm` の両経路で同じ）。
///
/// 共有ルートの項目・vm 用ディレクトリの `container-id`・既定の保持役の所属記録のどれで当たっても返すので、
/// 文言は場所を言わない（#5648）。
pub(super) fn case_variant_exists() -> TraitError {
    TraitError::new(
        ErrorCode::AlreadyExists,
        "a container id differing only in case is already in use",
    )
}

/// [`create_dir`] で作った `dir` へ config.json と rootfs を写し、最後に `dir` を 0755 にする。
/// 失敗しても `dir` は消さない（片付けは呼び出し側。置いた物と登録を同じ順で外すため）。
/// 戻り値は rootfs の通常ファイルの合計バイト（計測用。config.json は含まない）。
pub(super) fn fill(dir: &Path, src: &Source) -> Result<u64, TraitError> {
    let mut config = new_file(&dir.join("config.json"))?;
    config
        .write_all(&src.config)
        .and_then(|()| config.set_permissions(Permissions::from_mode(0o644)))
        .map_err(|e| placing(&e))?;
    let mut to = dir.to_path_buf();
    let mut parts = src.root_rel.components().peekable();
    while let Some(c) = parts.next() {
        let Component::Normal(name) = c else { continue };
        to.push(name);
        mkdir(&to)?;
        if parts.peek().is_some() {
            set_mode(&to, 0o755)?;
        }
    }
    let top = fs::symlink_metadata(&src.rootfs).map_err(|e| reading(&e))?;
    let mut budget = Budget::default();
    copy_dir(&src.rootfs, &to, 0, &mut budget)?;
    set_mode(&to, dir_mode(&top))?;
    set_mode(dir, 0o755)?;
    Ok(budget.bytes)
}

/// 置いた bundle を消す（片付け）。
pub(super) fn remove(dir: &Path) -> io::Result<()> {
    fs::remove_dir_all(dir)
}

/// delete の回収で `<share>/<id>` を消す。消したら `true`、無ければ `false`。
///
/// - 名前の照合（IO-5）: 共有ルートの項目名が ID とバイトで完全一致するときだけ消す。macOS の既定の APFS は
///   大文字小文字を区別しないため、`<share>/Web` を開くと `web` の bundle に当たる。項目名は作ったときの綴りで残る
/// - パス境界: ID は 1 要素で、`<share>/<id>` 自体も辿らない（symlink ならリンクだけを消す）。
///   ディレクトリの中は `remove_dir_all` が symlink を辿らずに消す
/// - エラー: 共有ルートの形の違反は `FAILED_PRECONDITION`、読めない・消せなければ `INTERNAL`
pub(super) fn remove_placed(share: &Path, id: &ContainerId) -> Result<bool, TraitError> {
    plain_share(share)?;
    if !has_entry(share, id).map_err(|e| removing(&e))? {
        return Ok(false);
    }
    let dir = share.join(id.as_str());
    let removed = match fs::symlink_metadata(&dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => Err(e),
        Ok(m) if m.file_type().is_dir() => fs::remove_dir_all(&dir),
        Ok(_) => fs::remove_file(&dir),
    };
    removed.map(|()| true).map_err(|e| removing(&e))
}

/// 共有ルート `share` に `id` の bundle が置かれているか（名前のバイト一致。共有ルートが無ければ `false`）。
///
/// - 前提: 呼ぶのは create だけ（大文字小文字だけ違う項目を断るので、在る物を扱う delete などには使わない）
/// - エラー: 大文字小文字だけ違う項目が在れば `ALREADY_EXISTS`（[`check_case_free`]）、共有ルートの形の違反は
///   `FAILED_PRECONDITION`、読めなければ `INTERNAL`
pub(super) fn placed(share: &Path, id: &ContainerId) -> Result<bool, TraitError> {
    match fs::symlink_metadata(share) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        _ => plain_share(share)?,
    }
    let exact = has_entry(share, id).map_err(|e| placing(&e))?;
    if !exact {
        check_case_free(share, id)?;
    }
    Ok(exact)
}

/// 共有ルートに、名前が ID とバイトで完全一致する項目があるか（大文字小文字を区別しない FS でも綴りで比べる）。
// ponytail: 共有ルートを全件読む（O(コンテナ数)）。数が問題になったら F_GETPATH 等で実名を引く。
fn has_entry(share: &Path, id: &ContainerId) -> io::Result<bool> {
    for entry in fs::read_dir(share)? {
        if entry?.file_name().as_encoded_bytes() == id.as_str().as_bytes() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn removing(e: &io::Error) -> TraitError {
    TraitError::new(
        ErrorCode::Internal,
        format!(
            "the bundle could not be removed from the vm share: {}",
            e.kind()
        ),
    )
}

/// 共有ルートが symlink でないディレクトリか（違えば `FAILED_PRECONDITION`）。
fn plain_share(share: &Path) -> Result<(), TraitError> {
    match fs::symlink_metadata(share) {
        Ok(m) if m.file_type().is_dir() => Ok(()),
        _ => Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the vm share root is not a plain directory",
        )),
    }
}

#[derive(Default)]
struct Budget {
    entries: u64,
    bytes: u64,
}

/// `src` の中身を `dst`（作成済み・空）へ写す。項目ごとに `lstat` で種類を見て、symlink は辿らない。
fn copy_dir(src: &Path, dst: &Path, depth: u32, budget: &mut Budget) -> Result<(), TraitError> {
    if depth >= MAX_DEPTH {
        return Err(too_large());
    }
    for entry in fs::read_dir(src).map_err(|e| reading(&e))? {
        let entry = entry.map_err(|e| reading(&e))?;
        budget.entries += 1;
        if budget.entries > MAX_ENTRIES {
            return Err(too_large());
        }
        let name = entry.file_name();
        let (from, to) = (src.join(&name), dst.join(&name));
        let meta = fs::symlink_metadata(&from).map_err(|e| reading(&e))?;
        let kind = meta.file_type();
        if kind.is_dir() {
            mkdir(&to)?;
            copy_dir(&from, &to, depth + 1, budget)?;
            set_mode(&to, dir_mode(&meta))?;
        } else if kind.is_file() {
            copy_file(&from, &to, &meta, budget)?;
        } else if kind.is_symlink() {
            let target = fs::read_link(&from).map_err(|e| reading(&e))?;
            std::os::unix::fs::symlink(target, &to).map_err(|e| placing(&e))?;
        } else {
            return Err(invalid(
                "the rootfs contains a special file that cannot be shared with the vm",
            ));
        }
    }
    Ok(())
}

/// 通常ファイル 1 つを写す。開いた物が `lstat` で見た物と同じ通常ファイルであることを確かめ、`lstat` の長さだけ写す。
fn copy_file(
    from: &Path,
    to: &Path,
    seen: &fs::Metadata,
    budget: &mut Budget,
) -> Result<(), TraitError> {
    let len = seen.len();
    budget.bytes = budget
        .bytes
        .checked_add(len)
        .filter(|n| *n <= MAX_BYTES)
        .ok_or_else(too_large)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(from)
        .map_err(|e| reading(&e))?;
    let opened = file.metadata().map_err(|e| reading(&e))?;
    if !opened.is_file() || opened.dev() != seen.dev() || opened.ino() != seen.ino() {
        return Err(changed());
    }
    let mut out = new_file(to)?;
    let copied = io::copy(&mut file.take(len), &mut out).map_err(|e| placing(&e))?;
    if copied != len {
        return Err(changed());
    }
    // setuid・setgid・sticky は写さない（複製先は利用者の所有で、ゲストへ特権のビットを持ち込まない）。
    out.set_permissions(Permissions::from_mode(opened.mode() & 0o777))
        .map_err(|e| placing(&e))
}

/// 新しいファイルを 0600 で作る（既存・symlink があれば失敗。`O_CREAT|O_EXCL`）。
fn new_file(path: &Path) -> Result<File, TraitError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| placing(&e))
}

fn mkdir(path: &Path) -> Result<(), TraitError> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|e| placing(&e))
}

fn set_mode(path: &Path, mode: u32) -> Result<(), TraitError> {
    fs::set_permissions(path, Permissions::from_mode(mode)).map_err(|e| placing(&e))
}

/// 写したディレクトリの mode。特殊ビットを落とし、所有者の rwx を足す（片付けの `remove_dir_all` が中へ入れるように）。
fn dir_mode(meta: &fs::Metadata) -> u32 {
    meta.mode() & 0o777 | 0o700
}

fn invalid(msg: &'static str) -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, msg)
}

fn unimplemented(msg: &'static str) -> TraitError {
    TraitError::new(ErrorCode::Unimplemented, msg)
}

fn too_large() -> TraitError {
    TraitError::new(
        ErrorCode::ResourceExhausted,
        "the bundle rootfs exceeds the copy limit for the vm share",
    )
}

fn changed() -> TraitError {
    invalid("a rootfs file changed while it was copied into the vm share")
}

/// 複製元の読み取りの失敗（パスは文言に入れず、`io::ErrorKind` の固定の表記だけ添える）。
fn reading(e: &io::Error) -> TraitError {
    TraitError::new(
        ErrorCode::InvalidArgument,
        format!("the bundle could not be read: {}", e.kind()),
    )
}

/// 複製先への書き込みの失敗（パスは文言に入れない）。容量・quota の不足は呼び出し側が区別できるよう
/// `RESOURCE_EXHAUSTED`、ほかは `INTERNAL`。
fn placing(e: &io::Error) -> TraitError {
    let code = match e.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => ErrorCode::ResourceExhausted,
        _ => ErrorCode::Internal,
    };
    TraitError::new(
        code,
        format!(
            "the bundle could not be placed in the vm share: {}",
            e.kind()
        ),
    )
}

/// config.json を読む。`lstat` で通常ファイルと長さを見てから非ブロッキングで開き、同じファイルかを確かめ、
/// [`CONFIG_MAX_BYTES`] + 1 までしか読まない（上限を確保の前に確かめる）。
fn read_config(path: &Path) -> Result<Vec<u8>, TraitError> {
    let unreadable = || invalid("config.json could not be read as a regular file");
    // 無い bundle は Linux の create（core の `load_config`）と同じ `NOT_FOUND`。
    let seen = fs::symlink_metadata(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
            TraitError::new(ErrorCode::NotFound, "failed to read config.json")
        }
        _ => unreadable(),
    })?;
    if !seen.file_type().is_file() {
        return Err(unreadable());
    }
    let limit = u64::try_from(CONFIG_MAX_BYTES).unwrap_or(u64::MAX);
    let over = || {
        TraitError::new(
            ErrorCode::ResourceExhausted,
            "config.json exceeds the size limit",
        )
    };
    if seen.len() > limit {
        return Err(over());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(path)
        .map_err(|_| unreadable())?;
    let opened = file.metadata().map_err(|_| unreadable())?;
    if !opened.is_file() || opened.dev() != seen.dev() || opened.ino() != seen.ino() {
        return Err(unreadable());
    }
    let mut buf = Vec::new();
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|_| unreadable())?;
    if buf.len() > CONFIG_MAX_BYTES {
        return Err(over());
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_root::{TestRoot, test_root_at};

    fn scratch(tag: &str) -> TestRoot {
        test_root_at(PathBuf::from(format!(
            "/tmp/fkb-{}-{tag}",
            std::process::id()
        )))
    }

    /// `<dir>/b` に `root` を指す config.json を置く（rootfs は作らない）。
    fn bundle(dir: &Path, root: &str, readonly: bool) -> PathBuf {
        let b = dir.join("b");
        fs::create_dir_all(&b).expect("bundle");
        let config = format!(
            r#"{{"ociVersion":"1.2.0","root":{{"path":"{root}","readonly":{readonly}}},"process":{{"user":{{"uid":0,"gid":0}},"args":["/bin/true"],"cwd":"/"}},"linux":{{"namespaces":[{{"type":"pid"}},{{"type":"mount"}},{{"type":"user"}}]}}}}"#
        );
        fs::write(b.join("config.json"), config).expect("config");
        b
    }

    fn code(r: Result<impl std::fmt::Debug, TraitError>) -> ErrorCode {
        r.expect_err("must fail").code()
    }

    /// `root` の形の違反は保持役へ運ぶ前に止める: `..`・途中の symlink・ファイルは `INVALID_ARGUMENT`、
    /// 絶対パス・書き込める root は `UNIMPLEMENTED`（MAC-4・SEC-1）。
    #[test]
    fn mac4_sec1_2281_root_shape_is_checked() {
        let dir = scratch("root");
        let elsewhere = dir.join("elsewhere");
        fs::create_dir(&elsewhere).expect("elsewhere");
        let cases = [
            ("../elsewhere", true, ErrorCode::InvalidArgument),
            ("link/rootfs", true, ErrorCode::InvalidArgument),
            ("file", true, ErrorCode::InvalidArgument),
            (".", true, ErrorCode::InvalidArgument),
            ("/abs", true, ErrorCode::Unimplemented),
            ("rootfs", false, ErrorCode::Unimplemented),
        ];
        for (root, readonly, want) in cases {
            let b = bundle(&dir, root, readonly);
            fs::create_dir_all(b.join("rootfs")).expect("rootfs");
            fs::write(b.join("file"), "").expect("file");
            let _ = std::os::unix::fs::symlink(&elsewhere, b.join("link"));
            fs::create_dir_all(elsewhere.join("rootfs")).expect("target");
            assert_eq!(code(read_source(&b)), want, "{root}");
        }
    }

    /// config.json は無ければ `NOT_FOUND`、symlink は辿らず、上限を超える長さは読む前に `RESOURCE_EXHAUSTED`。
    #[test]
    fn mac4_2281_config_is_a_bounded_regular_file() {
        let dir = scratch("config");
        assert_eq!(code(read_source(&dir.join("missing"))), ErrorCode::NotFound);
        let b = bundle(&dir, "rootfs", true);
        let real = dir.join("real.json");
        fs::rename(b.join("config.json"), &real).expect("move");
        std::os::unix::fs::symlink(&real, b.join("config.json")).expect("symlink");
        assert_eq!(code(read_source(&b)), ErrorCode::InvalidArgument);
        fs::remove_file(b.join("config.json")).expect("unlink");
        let big = File::create(b.join("config.json")).expect("big");
        big.set_len(u64::try_from(CONFIG_MAX_BYTES).expect("limit") + 1)
            .expect("set_len");
        assert_eq!(code(read_source(&b)), ErrorCode::ResourceExhausted);
    }

    /// 入れ子の `root.path` は途中を 0755、置き場所を 0755 で作り、ソケットのような特殊ファイルは拒否する。
    #[test]
    fn mac4_sec1_2281_fill_places_nested_root_and_rejects_special_files() {
        let dir = scratch("fill");
        let b = bundle(&dir, "./a/rootfs", true);
        fs::create_dir_all(b.join("a/rootfs/etc")).expect("rootfs");
        fs::write(b.join("a/rootfs/etc/hostname"), "h").expect("file");
        let share = dir.join("share");
        DirBuilder::new().mode(0o700).create(&share).expect("share");
        let id = ContainerId::new("c1").expect("id");
        let placed = create_dir(&share, &id).expect("dir");
        let bytes = fill(&placed, &read_source(&b).expect("source")).expect("fill");
        assert_eq!(bytes, 1, "the rootfs bytes copied");
        let mode = |p: &Path| fs::symlink_metadata(p).expect("lstat").mode() & 0o7777;
        assert_eq!([mode(&placed), mode(&placed.join("a"))], [0o755, 0o755]);
        let hostname = fs::read_to_string(placed.join("a/rootfs/etc/hostname")).expect("copy");
        assert_eq!(hostname, "h");
        assert_eq!(code(create_dir(&share, &id)), ErrorCode::AlreadyExists);
        let _sock = std::os::unix::net::UnixListener::bind(b.join("a/rootfs/s")).expect("sock");
        let again = create_dir(&share, &ContainerId::new("c2").expect("id")).expect("dir");
        assert_eq!(
            code(fill(&again, &read_source(&b).expect("source"))),
            ErrorCode::InvalidArgument
        );
    }

    /// 深さ [`MAX_DEPTH`] 段の入れ子は写せず、1 段浅ければ写せる。共有ルートが symlink なら置かない。
    #[test]
    fn mac4_2281_depth_limit_and_share_shape() {
        let dir = scratch("depth");
        let share = dir.join("share");
        DirBuilder::new().mode(0o700).create(&share).expect("share");
        for (levels, ok) in [(MAX_DEPTH - 1, true), (MAX_DEPTH, false)] {
            let b = bundle(&dir.join(levels.to_string()), "rootfs", true);
            let mut deep = b.join("rootfs");
            for _ in 0..levels {
                deep.push("d");
            }
            fs::create_dir_all(&deep).expect("deep");
            let id = ContainerId::new(format!("c{levels}")).expect("id");
            let placed = create_dir(&share, &id).expect("dir");
            let r = fill(&placed, &read_source(&b).expect("source"));
            match ok {
                true => assert_eq!(r.expect("within the depth limit"), 0),
                false => assert_eq!(code(r), ErrorCode::ResourceExhausted),
            }
        }
        let link = dir.join("link");
        std::os::unix::fs::symlink(&share, &link).expect("symlink");
        let id = ContainerId::new("c1").expect("id");
        assert_eq!(code(create_dir(&link, &id)), ErrorCode::FailedPrecondition);
    }

    /// delete の回収: 無ければ `false`、置いた木は中の symlink を辿らずに消し、`<share>/<id>` が symlink なら
    /// リンクだけを消す。共有ルートが symlink なら何も消さずに `FAILED_PRECONDITION`（MAC-4・SEC-1）。
    #[test]
    fn mac4_sec1_2281_remove_placed_stays_inside_the_share() {
        let dir = scratch("rmplaced");
        let share = dir.join("share");
        let outside = dir.join("outside");
        fs::create_dir_all(outside.join("keep")).expect("outside");
        fs::create_dir(&share).expect("share");
        let id = |s| ContainerId::new(s).expect("id");
        assert!(!remove_placed(&share, &id("c1")).expect("missing"));
        fs::create_dir_all(share.join("c1/rootfs")).expect("placed");
        std::os::unix::fs::symlink(&outside, share.join("c1/rootfs/out")).expect("inner link");
        assert!(remove_placed(&share, &id("c1")).expect("dir"));
        std::os::unix::fs::symlink(&outside, share.join("c2")).expect("top link");
        assert!(remove_placed(&share, &id("c2")).expect("link"));
        assert!(!share.join("c1").exists() && fs::symlink_metadata(share.join("c2")).is_err());
        assert!(
            outside.join("keep").is_dir(),
            "nothing outside the share is touched"
        );
        let linked = dir.join("linked");
        std::os::unix::fs::symlink(&outside, &linked).expect("share link");
        assert_eq!(
            code(remove_placed(&linked, &id("keep"))),
            ErrorCode::FailedPrecondition
        );
        assert!(outside.join("keep").is_dir());
    }

    /// 大文字小文字だけが違う ID（IO-5）: `Web` の delete は `web` の bundle を消さない。大文字小文字を区別しない
    /// FS（macOS の既定の APFS）では、`Web` の create も `web` の置き場に当たって `ALREADY_EXISTS` で止まる。
    #[test]
    fn io5_mac4_2281_case_variant_id_does_not_touch_the_other_bundle() {
        let dir = scratch("case");
        let share = dir.join("share");
        fs::create_dir(&share).expect("share");
        let id = |s| ContainerId::new(s).expect("id");
        let placed = create_dir(&share, &id("web")).expect("web");
        fs::write(placed.join("config.json"), "{}").expect("config");
        assert!(!remove_placed(&share, &id("Web")).expect("case variant"));
        assert!(placed.join("config.json").is_file(), "web is kept");
        if fs::symlink_metadata(share.join("Web")).is_ok() {
            assert_eq!(
                code(create_dir(&share, &id("Web"))),
                ErrorCode::AlreadyExists
            );
        }
        assert!(remove_placed(&share, &id("web")).expect("exact"));
        assert!(fs::symlink_metadata(&placed).is_err());
    }

    /// 大文字小文字だけが違う項目があれば、FS が区別するかに関わらず `ALREADY_EXISTS`。綴りまで同じ項目と
    /// 別の名前は通す（IO-5・MAC-4）。
    #[test]
    fn io5_mac4_5412_case_variant_is_refused_before_placing() {
        let dir = scratch("casefree");
        let share = dir.join("share");
        fs::create_dir(&share).expect("share");
        let id = |s| ContainerId::new(s).expect("id");
        create_dir(&share, &id("web")).expect("web");
        assert_eq!(
            code(check_case_free(&share, &id("Web"))),
            ErrorCode::AlreadyExists
        );
        check_case_free(&share, &id("web")).expect("exact name is left to create_dir");
        check_case_free(&share, &id("webs")).expect("another name");
    }

    /// 容量・quota の不足は `RESOURCE_EXHAUSTED`、ほかの書き込みの失敗は `INTERNAL`（MAC-4・REPAIR-4）。
    #[test]
    fn mac4_5412_out_of_space_is_resource_exhausted() {
        for (kind, want) in [
            (io::ErrorKind::StorageFull, ErrorCode::ResourceExhausted),
            (io::ErrorKind::QuotaExceeded, ErrorCode::ResourceExhausted),
            (io::ErrorKind::PermissionDenied, ErrorCode::Internal),
        ] {
            assert_eq!(placing(&io::Error::from(kind)).code(), want, "{kind:?}");
        }
    }

    /// `O_NONBLOCK`・`O_NOFOLLOW` の写しが libc と一致する（sys の外の uapi 定数の照合。coding-rust.md）。
    #[test]
    fn mac4_2281_open_flags_match_libc() {
        assert_eq!(O_NONBLOCK, libc::O_NONBLOCK);
        assert_eq!(O_NOFOLLOW, libc::O_NOFOLLOW);
    }
}

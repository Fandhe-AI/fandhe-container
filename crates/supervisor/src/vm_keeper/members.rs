//! VM 保持役の所属記録（VM の世代 ID つきのコンテナ ID の一覧）の読み書き（MAC-4・OCI-5・REPAIR-5・#2279）。
//!
//! 設計の正は `docs/design/macos-shared-vm.md` の項目 1 の「参照の数え方」「VM 喪失時」「上限」。ホストに置くのは
//! この記録だけで、行は `<世代 ID> <コンテナ ID>`。世代 ID は保持役の起動ごとに作る 128 bit の乱数で、保持役の終了は
//! VM の停止を伴う（制約 C1）ため、起動時に読んだ行はすべて「失われた VM」のコンテナとして扱う。
//!
//! 読み込みは fail-closed: 種別・所有者・権限・見出し・世代 ID の形・ID・重複・行数（[`MAX_CONTAINERS`]）・大きさの
//! どれかが合わなければ `FAILED_PRECONDITION` で返し、ファイルを書き換えも削除もしない（別の VM のコンテナを触らない）。
//! 書き込みは同じディレクトリの一時ファイル → `fsync` → `rename` → ディレクトリの `fsync`。呼び出し元（`server`）は
//! ロックを保持している間だけ書く。

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use fandhe_container_core::traits::{ContainerId, ErrorCode, TraitError};

use super::registry::MAX_CONTAINERS;

/// 所属記録のファイル名（VM 名は固定の `default`）。
pub(crate) const MEMBERS_FILE_NAME: &str = "vm-keeper-default.members";
/// 書き込み途中の一時ファイル名。
const MEMBERS_TMP_NAME: &str = "vm-keeper-default.members.tmp";
/// 先頭行（形式の版）。
const HEADER: &str = "fandhe-container-vm-members v1";
/// 世代 ID のバイト数（16 進で 32 文字）。
const GENERATION_LEN: usize = 16;
/// ファイルの最大バイト数（見出し + 64 行 × (32 + 1 + 255 + 1) に収まる）。
const MAX_FILE_BYTES: u64 = 32 * 1024;

fn unreadable() -> TraitError {
    TraitError::new(
        ErrorCode::FailedPrecondition,
        "the vm keeper membership record is unreadable",
    )
}

fn write_failed() -> TraitError {
    TraitError::new(
        ErrorCode::Internal,
        "the vm keeper membership record cannot be written",
    )
}

/// [`store`] の失敗。置き換えの前か後かで呼び出し元の扱いが変わる。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreError {
    /// ファイルは元のまま（メモリも変えない）。
    NotReplaced,
    /// ファイルは新しい状態に置き換わったが、ディレクトリの `fsync` に失敗した（永続を確かめられない）。
    Unsynced,
}

impl StoreError {
    /// 構造化エラーへ写す（どちらも `INTERNAL`）。
    pub fn into_trait_error(self) -> TraitError {
        write_failed()
    }
}

/// VM の世代 ID（保持役の起動ごとに 1 つ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Generation([u8; GENERATION_LEN]);

impl Generation {
    /// `/dev/urandom` から新しい世代 ID を作る。
    pub fn random() -> Result<Self, TraitError> {
        let mut bytes = [0u8; GENERATION_LEN];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut bytes))
            .map_err(|_| {
                TraitError::new(
                    ErrorCode::Internal,
                    "the vm keeper generation cannot be created",
                )
            })?;
        Ok(Self(bytes))
    }

    fn to_hex(self) -> String {
        self.0.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 小文字 16 進 32 文字だけを受ける。
    fn parse(text: &str) -> Option<Self> {
        if text.len() != GENERATION_LEN * 2
            || !text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return None;
        }
        let mut bytes = [0u8; GENERATION_LEN];
        for (i, out) in bytes.iter_mut().enumerate() {
            let pair = text.get(i * 2..i * 2 + 2)?;
            *out = u8::from_str_radix(pair, 16).ok()?;
        }
        Some(Self(bytes))
    }
}

/// 起動時に記録を読み、失われた VM のコンテナ（ID → 当時の世代）を返す。記録が無ければ空。
///
/// `current` と同じ世代の行は起こりえない（起動ごとの乱数）ため、見つけたら読めない記録として扱う。
pub fn load(
    dir: &Path,
    current: Generation,
) -> Result<HashMap<ContainerId, Generation>, TraitError> {
    read(dir, Some(current))
}

/// [`recorded`] の結果: 所属記録にある ID の行。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Membership {
    /// 行の世代（いまの VM か失われた VM かは問わない）。行が無ければ `None`。
    pub generation: Option<Generation>,
}

impl Membership {
    /// 記録に行が在るか。
    pub fn is_recorded(&self) -> bool {
        self.generation.is_some()
    }
}

/// 記録にある `id` の行を読む（世代は問わない）。保持役が止まっていても読める。
///
/// - 前提: 同じ ID の登録・解除と並ばない（呼び出し元が ID ごとのロックを持つ）。書き込みは rename で置き換わる
/// - エラー: [`load`] と同じ検査で読めなければ `FAILED_PRECONDITION`
pub fn recorded(dir: &Path, id: &ContainerId) -> Result<Membership, TraitError> {
    read(dir, None).map(|m| Membership {
        generation: m.get(id).copied(),
    })
}

/// [`recorded_case_variant`] の結果: 所属記録にある、大文字小文字だけが違う ID の行。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CaseVariant {
    /// 見つかった行の ID（複数在ればどれか 1 つ）。無ければ `None`。
    pub id: Option<ContainerId>,
}

impl CaseVariant {
    /// 記録に行が在るか。
    pub fn is_recorded(&self) -> bool {
        self.id.is_some()
    }
}

/// 記録にある、`id` と ASCII の大文字小文字だけが違う ID の行を探す（世代は問わない。IO-5）。前提とエラーは [`recorded`] と同じ。
pub fn recorded_case_variant(dir: &Path, id: &ContainerId) -> Result<CaseVariant, TraitError> {
    read(dir, None).map(|m| CaseVariant {
        id: m
            .into_keys()
            .find(|k| k != id && k.as_str().eq_ignore_ascii_case(id.as_str())),
    })
}

fn read(
    dir: &Path,
    current: Option<Generation>,
) -> Result<HashMap<ContainerId, Generation>, TraitError> {
    let path = dir.join(MEMBERS_FILE_NAME);
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(crate::logs::rotating::LOG_READ_FLAGS)
        .open(&path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(_) => return Err(unreadable()),
    };
    let meta = file.metadata().map_err(|_| unreadable())?;
    let dir_uid = std::fs::metadata(dir).map_err(|_| unreadable())?.uid();
    if !meta.is_file() || meta.uid() != dir_uid || meta.mode() & 0o077 != 0 {
        return Err(unreadable());
    }
    let mut text = String::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|_| unreadable())?;
    parse(&text, current).ok_or_else(unreadable)
}

fn parse(text: &str, current: Option<Generation>) -> Option<HashMap<ContainerId, Generation>> {
    if u64::try_from(text.len()).ok()? > MAX_FILE_BYTES || !text.ends_with('\n') {
        return None;
    }
    let mut lines = text.split_terminator('\n');
    if lines.next()? != HEADER {
        return None;
    }
    let mut out = HashMap::new();
    for line in lines {
        let (generation, id) = line.split_once(' ')?;
        let generation = Generation::parse(generation)?;
        let id = ContainerId::new(id).ok()?;
        if Some(generation) == current || out.len() >= MAX_CONTAINERS {
            return None;
        }
        if out.insert(id, generation).is_some() {
            return None;
        }
    }
    Some(out)
}

/// 記録を `entries` で置き換える。空なら記録を消す。
pub fn store<'a>(
    dir: &Path,
    entries: impl Iterator<Item = (Generation, &'a ContainerId)>,
) -> Result<(), StoreError> {
    let path = dir.join(MEMBERS_FILE_NAME);
    let mut text = format!("{HEADER}\n");
    let mut rows = 0usize;
    for (generation, id) in entries {
        text.push_str(&generation.to_hex());
        text.push(' ');
        text.push_str(id.as_str());
        text.push('\n');
        rows += 1;
    }
    if rows == 0 {
        return match std::fs::remove_file(&path) {
            Ok(()) => sync_dir(dir),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(StoreError::NotReplaced),
        };
    }
    let tmp = dir.join(MEMBERS_TMP_NAME);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(StoreError::NotReplaced),
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(crate::logs::rotating::LOG_READ_FLAGS)
        .open(&tmp)
        .map_err(|_| StoreError::NotReplaced)?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|_| StoreError::NotReplaced)?;
    drop(file);
    std::fs::rename(&tmp, &path).map_err(|_| StoreError::NotReplaced)?;
    sync_dir(dir)
}

/// 置き換えの後に呼ぶ。失敗は [`StoreError::Unsynced`]。
fn sync_dir(dir: &Path) -> Result<(), StoreError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|_| StoreError::Unsynced)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn dir(tag: &str) -> (Box<dyn std::any::Any>, std::path::PathBuf) {
        let root = crate::test_root::test_root("fandhe-vm-keeper-members-2279", tag);
        let path = root.to_path_buf();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("chmod dir");
        (Box::new(root), path)
    }

    fn id(s: &str) -> ContainerId {
        ContainerId::new(s).expect("valid id")
    }

    const G1: Generation = Generation([0x11; GENERATION_LEN]);
    const G2: Generation = Generation([0xab; GENERATION_LEN]);

    #[test]
    fn mac4_5437_recorded_finds_ids_of_any_generation_without_the_keeper() {
        let (_g, d) = dir("recorded");
        let none = Membership { generation: None };
        assert_eq!(recorded(&d, &id("a")), Ok(none));
        assert!(!none.is_recorded());
        let (a, b) = (id("a"), id("b"));
        store(&d, [(G1, &a), (G2, &b)].into_iter()).expect("store");
        let found = recorded(&d, &a).expect("a");
        assert_eq!(
            found,
            Membership {
                generation: Some(G1)
            }
        );
        assert!(found.is_recorded());
        assert_eq!(
            recorded(&d, &b),
            Ok(Membership {
                generation: Some(G2)
            })
        );
        assert_eq!(recorded(&d, &id("A")), Ok(none));
        for (other, want) in [("A", Some("a")), ("a", None), ("aa", None), ("c", None)] {
            let found = recorded_case_variant(&d, &id(other)).expect(other);
            assert_eq!(found.is_recorded(), want.is_some(), "{other}");
            assert_eq!(found, CaseVariant { id: want.map(id) }, "{other}");
        }
        std::fs::set_permissions(
            d.join(MEMBERS_FILE_NAME),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod");
        let e = recorded(&d, &a).expect_err("loose mode");
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    }

    #[test]
    fn mac4_2279_store_writes_exact_lines_and_load_reads_them_back() {
        let (_g, d) = dir("roundtrip");
        let (a, b) = (id("a"), id("b"));
        store(&d, [(G1, &a), (G2, &b)].into_iter()).expect("store");
        let text = std::fs::read_to_string(d.join(MEMBERS_FILE_NAME)).expect("read");
        assert_eq!(
            text,
            format!(
                "{HEADER}\n{} a\n{} b\n",
                "11".repeat(GENERATION_LEN),
                "ab".repeat(GENERATION_LEN)
            )
        );
        let mode = std::fs::metadata(d.join(MEMBERS_FILE_NAME))
            .expect("meta")
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let loaded = load(&d, Generation([0x22; GENERATION_LEN])).expect("load");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded.get(&a), Some(&G1));
        assert_eq!(loaded.get(&b), Some(&G2));
        assert!(!d.join(MEMBERS_TMP_NAME).exists());
    }

    #[test]
    fn mac4_2279_empty_store_removes_the_record_and_missing_loads_empty() {
        let (_g, d) = dir("empty");
        let a = id("a");
        store(&d, [(G1, &a)].into_iter()).expect("store");
        store(&d, std::iter::empty()).expect("store empty");
        assert!(!d.join(MEMBERS_FILE_NAME).exists());
        assert!(load(&d, G2).expect("load").is_empty());
    }

    #[test]
    fn mac4_2279_load_is_fail_closed_and_leaves_the_record() {
        let (_g, d) = dir("failclosed");
        let gen1 = "11".repeat(GENERATION_LEN);
        let many: String = (0..=MAX_CONTAINERS)
            .map(|i| format!("{gen1} c{i}\n"))
            .collect();
        let cases = [
            ("header", "bogus\n".to_string()),
            ("no-newline", format!("{HEADER}\n{gen1} a")),
            ("short-gen", format!("{HEADER}\n11 a\n")),
            ("upper-gen", format!("{HEADER}\n{} a\n", "AB".repeat(16))),
            ("bad-id", format!("{HEADER}\n{gen1} ../x\n")),
            ("dup", format!("{HEADER}\n{gen1} a\n{gen1} a\n")),
            ("same-gen", format!("{HEADER}\n{} a\n", "ab".repeat(16))),
            ("too-many", format!("{HEADER}\n{many}")),
            ("too-big", format!("{HEADER}\n{}", "x".repeat(40 * 1024))),
        ];
        let path = d.join(MEMBERS_FILE_NAME);
        for (name, body) in cases {
            std::fs::write(&path, &body).expect("write");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
            let e = load(&d, G2).expect_err(name);
            assert_eq!(e.code(), ErrorCode::FailedPrecondition, "{name}");
            assert_eq!(e.message(), "the vm keeper membership record is unreadable");
            assert_eq!(
                std::fs::read_to_string(&path).expect("kept"),
                body,
                "{name}"
            );
        }
        // group / other の権限つきは拒否する。
        std::fs::write(&path, format!("{HEADER}\n{gen1} a\n")).expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        assert_eq!(
            load(&d, G2).expect_err("mode").code(),
            ErrorCode::FailedPrecondition
        );
        // symlink は追わない。
        std::fs::remove_file(&path).expect("rm");
        let target = d.join("target");
        std::fs::write(&target, format!("{HEADER}\n{gen1} a\n")).expect("write");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        std::os::unix::fs::symlink(&target, &path).expect("symlink");
        assert_eq!(
            load(&d, G2).expect_err("symlink").code(),
            ErrorCode::FailedPrecondition
        );
    }

    /// ディレクトリを読めない（0300）と置き換えは済むが `fsync` 用に開けず `Unsynced` になる。
    /// 置き換えの前の失敗（書けない 0500）は `NotReplaced` で、ファイルは元のまま。root では権限が効かないため飛ばす。
    #[test]
    fn mac4_2279_store_reports_whether_the_record_was_replaced() {
        let (_g, d) = dir("unsynced");
        let (a, b) = (id("a"), id("b"));
        store(&d, [(G1, &a)].into_iter()).expect("store");
        let path = d.join(MEMBERS_FILE_NAME);
        let first = std::fs::read_to_string(&path).expect("read");
        let chmod =
            |m| std::fs::set_permissions(&d, std::fs::Permissions::from_mode(m)).expect("chmod");
        chmod(0o500);
        if std::fs::write(d.join("probe"), b"").is_ok() {
            chmod(0o700);
            return;
        }
        assert_eq!(
            store(&d, [(G1, &a), (G2, &b)].into_iter()),
            Err(StoreError::NotReplaced)
        );
        assert_eq!(std::fs::read_to_string(&path).expect("kept"), first);
        chmod(0o300);
        assert_eq!(
            store(&d, [(G1, &a), (G2, &b)].into_iter()),
            Err(StoreError::Unsynced)
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("replaced"),
            format!("{first}{} b\n", "ab".repeat(GENERATION_LEN))
        );
        assert_eq!(store(&d, std::iter::empty()), Err(StoreError::Unsynced));
        assert!(!path.exists());
        chmod(0o700);
    }

    #[test]
    fn mac4_2279_random_generations_differ() {
        let a = Generation::random().expect("random");
        let b = Generation::random().expect("random");
        assert_ne!(a, b);
        assert_eq!(Generation::parse(&a.to_hex()), Some(a));
    }
}

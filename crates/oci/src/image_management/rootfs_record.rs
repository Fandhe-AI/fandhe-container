//! 公開済み rootfs の展開記録（`unpack-record`）の書式・読み書き・エントリの検査（OCI-1・SEC-5・#5395）。
//!
//! settings 部は展開結果を決める入力（書式の世代・config digest・所有者の写像・特殊ビット）を固定書式で並べたもの。
//! 書き込み（pull）と照合（create・pull の再利用判定）が同じ書式を使い、展開設定の食い違いを検出する。
//! 書式を変えたら世代（`fandhe-rootfs-v2`）を上げる（旧い記録は [`RootfsRecordError::SettingsMismatch`] で拒否される）。
//! エントリと記録は検査済み root の fd 起点で開いたハンドルで扱い、パスで辿り直さない（OCI-7・SEC-1）。

use std::fs;
use std::io::Read as _;

use super::{PublishedRootfsDir, PublishedRootfsEntry, UnpackDir};
use crate::error::{OciError, OciErrorCode};
use crate::layer::extract::{ExtractOptions, IdRange, OwnershipPolicy, SpecialBitsPolicy};
use crate::layer::{BlobFileFacts, check_blob_trust};
use crate::manifest::Descriptor;
use crate::reference::Digest;

/// 公開済みエントリ内の展開物のディレクトリ名。
pub const ROOTFS_SUBDIR: &str = "rootfs";
/// 公開済みエントリ内の展開時の設定の記録のファイル名。
pub const RECORD_FILE: &str = "unpack-record";
/// 照合用の記録の読み取り上限。書き込み側もこれを超える記録を作らない。
pub const MAX_RECORD_BYTES: u64 = 64 * 1024;

/// 展開記録の作成・読み書き・照合とエントリの検査の失敗の理由。文言は呼び出し側が決める（値を含めない固定文言にすること）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RootfsRecordError {
    /// 所有者の写像がコンテナの uid 0 を覆わない。
    RootNotMapped,
    /// 記録の所有者の写像（`ownership=` 行）が期待と違う（`/etc/subuid` の変更・旧い `ownership=keep` の展開など）。
    IdMappingMismatch,
    /// 写像以外（特殊ビット・config・書式の世代）が期待と違う。
    SettingsMismatch,
    /// キャッシュのディレクトリが通常のディレクトリでない（symlink を含む）。
    NotPlainDirectory,
    /// キャッシュのディレクトリの所有者が期待と違う。
    UnexpectedOwner,
    /// キャッシュのディレクトリが group / other から書き込める。
    WritableByOthers,
    /// 公開済みエントリが有るのに信頼できない（消さずに拒否する）。
    EntryNotTrusted,
    /// 公開済みエントリに記録が無い（開けない場合を含む）。
    RecordMissing,
    /// 記録ファイルが信頼条件（通常ファイル・所有者・リンク数 1・書き込み権限）を満たさない。
    RecordNotTrusted,
    /// 記録の読み取りに失敗した。
    RecordUnreadable,
    /// 記録が [`MAX_RECORD_BYTES`] を超える（読み書きの両方）。
    RecordTooLarge,
    /// 記録の作成・書き込み・sync に失敗した（作ったファイルは消してある）。
    RecordWriteFailed,
    /// manifest の layers と config の diff_ids の件数が違う（[`super::PullSession::ensure_rootfs`]）。
    LayerCountMismatch,
    /// 作業領域 `unpack/` 配下のディレクトリを作れなかった。
    StagingDirFailed,
    /// 公開先のパスが、開いた公開先と別の実体を指す（祖先の差し替え）。
    CacheDirChanged,
    /// 公開の `renameat` に失敗し、公開済みのエントリも無い。
    PublishFailed,
    /// layer と descriptor・diff_ids の突き合わせの失敗（`image_layers_from`）。分類は元のまま。
    Extract(OciError),
    /// ストアのハンドル操作（開く・stat）の失敗。分類は元のまま。
    Store(OciError),
}

impl RootfsRecordError {
    /// 機械可読な分類。照合の食い違いと信頼できないエントリは縮退も再展開もしない `FailedPrecondition`。
    pub fn code(&self) -> OciErrorCode {
        match self {
            Self::RootNotMapped => OciErrorCode::InvalidArgument,
            Self::IdMappingMismatch
            | Self::SettingsMismatch
            | Self::NotPlainDirectory
            | Self::UnexpectedOwner
            | Self::WritableByOthers
            | Self::EntryNotTrusted
            | Self::RecordMissing
            | Self::RecordNotTrusted
            | Self::RecordWriteFailed
            | Self::StagingDirFailed
            | Self::PublishFailed => OciErrorCode::FailedPrecondition,
            Self::RecordUnreadable | Self::LayerCountMismatch => OciErrorCode::DataLoss,
            Self::RecordTooLarge => OciErrorCode::ResourceExhausted,
            Self::CacheDirChanged => OciErrorCode::Internal,
            Self::Store(e) | Self::Extract(e) => e.code(),
        }
    }
}

/// `ExtractOptions` を固定書式で符号化する。`Debug` 出力は書式が安定しないため使わない（記録の互換性を保つ）。
/// 所有者の語は `keep` / `chown-mapped` / `chown-in-userns`。`chown-in-userns` は `chown-mapped` と語を分け、
/// 前方一致の照合で衝突させない。選択肢を足したら、ここの網羅の `match` がコンパイルで止める。
fn encode_extract_options(options: &ExtractOptions) -> String {
    fn range(r: &IdRange) -> String {
        format!("{}:{}:{}", r.container_id, r.host_id, r.count)
    }
    fn map_lines(lines: &[IdRange]) -> String {
        lines.iter().map(range).collect::<Vec<_>>().join(",")
    }
    // フィールドを足したら、ここの分解がコンパイルで止める（settings 部からの漏れを防ぐ。REPAIR-1）。
    let ExtractOptions {
        ownership,
        special_bits,
    } = options;
    let ownership = match ownership {
        OwnershipPolicy::Keep => "keep".to_owned(),
        OwnershipPolicy::ChownMapped { uid, gid } => format!(
            "chown-mapped uid={} gid={}",
            map_lines(uid.lines()),
            map_lines(gid.lines())
        ),
        OwnershipPolicy::ChownInUserNamespace { uid, gid } => format!(
            "chown-in-userns uid={} gid={}",
            map_lines(uid.lines()),
            map_lines(gid.lines())
        ),
    };
    let special = match special_bits {
        SpecialBitsPolicy::Strip => "strip".to_owned(),
        SpecialBitsPolicy::PreserveIfOwnerMapped { uid, gid } => format!(
            "preserve-if-owner-mapped uid={} gid={}",
            range(uid),
            range(gid)
        ),
        SpecialBitsPolicy::PreserveIfChowned => "preserve-if-chowned".to_owned(),
    };
    format!("ownership={ownership}\nspecial-bits={special}\n")
}

/// 展開記録の settings 部（先頭〜`special-bits=` 行）。記録への書き込みと照合はこの型を通す。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordSettings(String);

impl RecordSettings {
    /// 展開結果を決める入力（config・所有者の写像・特殊ビット）から settings 部を組み立てる。
    pub fn new(config: &Digest, options: &ExtractOptions) -> Self {
        let mut settings = format!("fandhe-rootfs-v2\nconfig={}\n", config.as_str());
        settings.push_str(&encode_extract_options(options));
        Self(settings)
    }

    /// 記録ファイルの先頭に書くバイト列。既存の記録と互換のため、書式は世代を上げずに変えない。
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// 記録本文がこの settings 部で始まることを確かめ、残り（`layer=` 行）を返す。
    ///
    /// 食い違いは `ownership=` 行が違えば [`RootfsRecordError::IdMappingMismatch`]、それ以外は
    /// [`RootfsRecordError::SettingsMismatch`]。所有者がずれた rootfs を黙って使わないため、呼び出し側は縮退も再展開もしない。
    pub fn match_record<'a>(&self, body: &'a [u8]) -> Result<&'a [u8], RootfsRecordError> {
        match_settings(body, self.as_bytes())
    }
}

/// 公開済み rootfs の root が持つべき所有 uid。`ChownMapped`・`ChownInUserNamespace` では写像先（コンテナ uid 0 の
/// ホスト側 ID。後者は名前空間の中で根を 0:0 へ `chown` するため）、`Keep` では `owner`（管理プロセスの uid）。
pub fn expected_root_owner_for(
    options: &ExtractOptions,
    owner: u32,
) -> Result<u32, RootfsRecordError> {
    match &options.ownership {
        OwnershipPolicy::ChownMapped { uid, .. }
        | OwnershipPolicy::ChownInUserNamespace { uid, .. } => {
            uid.map_to_host(0).ok_or(RootfsRecordError::RootNotMapped)
        }
        OwnershipPolicy::Keep => Ok(owner),
    }
}

/// [`RecordSettings::match_record`] の本体。
fn match_settings<'a>(body: &'a [u8], expected: &[u8]) -> Result<&'a [u8], RootfsRecordError> {
    if let Some(rest) = body.strip_prefix(expected) {
        return Ok(rest);
    }
    fn ownership_line(b: &[u8]) -> Option<&[u8]> {
        b.split(|c| *c == b'\n')
            .find(|l| l.starts_with(b"ownership="))
    }
    if ownership_line(body) != ownership_line(expected) {
        Err(RootfsRecordError::IdMappingMismatch)
    } else {
        Err(RootfsRecordError::SettingsMismatch)
    }
}

/// 展開時の設定の記録。`settings` は展開結果を決める入力（config・所有者・特殊ビット）、`layers` は今回の layer の
/// 表現（圧縮 blob の digest と mediaType）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnpackRecord {
    settings: RecordSettings,
    layers: String,
}

impl UnpackRecord {
    /// 展開の入力と今回の layer の descriptor から記録を組み立てる。mediaType の制御文字と空白は `_` に置き換える
    /// （1 行 1 layer の書式を壊さない）。
    pub fn new(config: &Digest, options: &ExtractOptions, layers: &[Descriptor]) -> Self {
        let mut lines = String::new();
        for d in layers {
            lines.push_str("layer=");
            lines.push_str(d.digest.as_str());
            lines.push(' ');
            lines.extend(d.media_type.chars().map(|c| {
                if c.is_control() || c.is_whitespace() {
                    '_'
                } else {
                    c
                }
            }));
            lines.push('\n');
        }
        Self {
            settings: RecordSettings::new(config, options),
            layers: lines,
        }
    }
}

/// 記録との照合結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordMatch {
    /// 設定も layer の表現も一致する。
    Exact,
    /// 設定は一致し、layer の表現だけ違う（同じ config = 同じ diff_ids の再圧縮など）。
    SameImageOtherLayers,
}

/// 取得済みのメタデータ（開いた fd の fstat か `symlink_metadata`）が、ディレクトリ・`owner` の所有・
/// group / other 書き込み不可であることを確かめる。非 unix では種類だけを見る。
pub fn verify_private_meta(meta: &fs::Metadata, owner: u32) -> Result<(), RootfsRecordError> {
    if !meta.file_type().is_dir() {
        return Err(RootfsRecordError::NotPlainDirectory);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        if meta.uid() != owner {
            return Err(RootfsRecordError::UnexpectedOwner);
        }
        if meta.permissions().mode() & 0o022 != 0 {
            return Err(RootfsRecordError::WritableByOthers);
        }
    }
    #[cfg(not(unix))]
    let _ = owner;
    Ok(())
}

/// 公開済みエントリの有無を確かめる。
/// - 戻り値: 有って信頼できれば `Some`、無ければ `None`
/// - エラー: 有るのに信頼できなければ [`RootfsRecordError::EntryNotTrusted`]（消さない）
///
/// エントリ（管理プロセス所有）と中の `rootfs/`（`root_owner` 所有）の両方を [`verify_private_meta`] で、
/// 検査済み root の fd 起点のハンドルのメタデータで見る（OCI-7・SEC-1・CRI-3）。pull の命中判定と create の入口が共有する。
pub fn inspect_published_entry(
    dir: &PublishedRootfsDir,
    image_id: &Digest,
    owner: u32,
    root_owner: u32,
) -> Result<Option<PublishedRootfsEntry>, RootfsRecordError> {
    let untrusted = |_| RootfsRecordError::EntryNotTrusted;
    let entry = match dir.open_entry(image_id) {
        Ok(Some(e)) => e,
        Ok(None) => return Ok(None),
        // symlink・非ディレクトリは信頼できない（消さずに拒否する）。
        Err(e) if e.code() == OciErrorCode::FailedPrecondition => {
            return Err(RootfsRecordError::EntryNotTrusted);
        }
        Err(e) => return Err(RootfsRecordError::Store(e)),
    };
    let meta = entry.metadata().map_err(RootfsRecordError::Store)?;
    verify_private_meta(&meta, owner).map_err(untrusted)?;
    let rootfs = entry
        .stat(ROOTFS_SUBDIR)
        .map_err(RootfsRecordError::Store)?
        .ok_or(RootfsRecordError::EntryNotTrusted)?;
    verify_private_meta(&rootfs, root_owner).map_err(untrusted)?;
    Ok(Some(entry))
}

/// 展開記録を、公開済みエントリの fd 起点で開いたハンドルから読む（OCI-1・SEC-5・REPAIR-5）。
///
/// - 前提: `open_file` は symlink を辿らず `O_NONBLOCK` で開くため、FIFO へ差し替えられても止まらない
/// - 検査: 同じハンドルの fstat で通常ファイル・所有者 `owner`・リンク数 1・書き込み不可（[`check_blob_trust`]）
/// - エラー: [`MAX_RECORD_BYTES`] 超は切り詰めず `RecordTooLarge`（切り詰めると `SameImageOtherLayers` に化ける）
pub fn read_entry_record_body(
    entry: &PublishedRootfsEntry,
    owner: u32,
) -> Result<Vec<u8>, RootfsRecordError> {
    let mut file = entry
        .open_file(RECORD_FILE)
        .ok()
        .flatten()
        .ok_or(RootfsRecordError::RecordMissing)?;
    let facts = BlobFileFacts::from_file(&file).ok_or(RootfsRecordError::RecordNotTrusted)?;
    check_blob_trust(&facts, owner).map_err(|_| RootfsRecordError::RecordNotTrusted)?;
    let mut body = Vec::new();
    (&mut file)
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut body)
        .map_err(|_| RootfsRecordError::RecordUnreadable)?;
    if body.len() as u64 > MAX_RECORD_BYTES {
        return Err(RootfsRecordError::RecordTooLarge);
    }
    Ok(body)
}

/// 公開済みエントリの記録を `expected` と照合する。記録が無い・信頼できない・上限超過・設定が食い違う場合は
/// 再利用せず拒否する（既存の展開物は消さない。コンテナの下位層として使われている可能性があるため）。
pub fn check_unpack_record(
    entry: &PublishedRootfsEntry,
    expected: &UnpackRecord,
    owner: u32,
) -> Result<RecordMatch, RootfsRecordError> {
    let body = read_entry_record_body(entry, owner)?;
    let rest = expected.settings.match_record(&body)?;
    if rest == expected.layers.as_bytes() {
        Ok(RecordMatch::Exact)
    } else {
        Ok(RecordMatch::SameImageOtherLayers)
    }
}

/// 記録を 0600 で `entry`（ステージングのエントリ）直下の [`RECORD_FILE`] へ書き、`sync_all` する。
///
/// - 前提: 公開は親ごとの rename で呼び出し側が行う（ここでは rename しない）
/// - エラー: 失敗したら作ったファイルを消して何も残さない（OCI-1・REPAIR-5。`unlink` は最終要素の symlink を辿らない）
pub fn write_unpack_record(
    entry: &UnpackDir,
    record: &UnpackRecord,
) -> Result<(), RootfsRecordError> {
    use std::io::Write as _;
    write_unpack_record_with(
        &|| entry.create_new_file(RECORD_FILE),
        &|| entry.unlink(RECORD_FILE),
        record,
        &|f, r| {
            f.write_all(r.settings.as_bytes())?;
            f.write_all(r.layers.as_bytes())?;
            f.sync_all()
        },
    )
}

/// [`write_unpack_record`] の本体。作成・失敗時の削除・本文の書き込みを差し替えられる（失敗の注入用）。
fn write_unpack_record_with(
    create: &dyn Fn() -> std::io::Result<fs::File>,
    remove: &dyn Fn() -> std::io::Result<()>,
    record: &UnpackRecord,
    write_body: &dyn Fn(&mut fs::File, &UnpackRecord) -> std::io::Result<()>,
) -> Result<(), RootfsRecordError> {
    // 読み取り側が拒否する大きさの記録は公開しない（読めない記録を残すと、以後その entry は再利用できない）。
    if (record.settings.as_bytes().len() + record.layers.len()) as u64 > MAX_RECORD_BYTES {
        return Err(RootfsRecordError::RecordTooLarge);
    }
    let mut f = create().map_err(|_| RootfsRecordError::RecordWriteFailed)?;
    if write_body(&mut f, record).is_err() {
        // Windows は開いたファイルを消せないため、先にハンドルを閉じる。後始末の失敗は元のエラーを隠さない。
        drop(f);
        let _ = remove();
        return Err(RootfsRecordError::RecordWriteFailed);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layer::extract::IdMap;

    /// OCI-1・SEC-5・#5395: settings 部の書式を具体値で固定する（ヘッダ・config・所有者・特殊ビット）。
    #[test]
    fn oci1_5395_record_settings_is_fixed_format() {
        let r = |container_id, host_id, count| IdRange {
            container_id,
            host_id,
            count,
        };
        let config = Digest::parse(&format!("sha256:{}", "a".repeat(64))).expect("digest");
        let head = format!("fandhe-rootfs-v2\nconfig=sha256:{}\n", "a".repeat(64));
        assert_eq!(
            RecordSettings::new(&config, &ExtractOptions::new()).as_bytes(),
            format!("{head}ownership=keep\nspecial-bits=strip\n").as_bytes()
        );
        let mapped = ExtractOptions::new()
            .with_ownership(OwnershipPolicy::ChownMapped {
                uid: IdMap::new(vec![r(0, 300_000, 1), r(1, 300_001, 9)]).expect("uid"),
                gid: IdMap::new(vec![r(0, 400_000, 10)]).expect("gid"),
            })
            .with_special_bits(SpecialBitsPolicy::PreserveIfOwnerMapped {
                uid: r(0, 1000, 1),
                gid: r(0, 1001, 2),
            });
        assert_eq!(
            RecordSettings::new(&config, &mapped).as_bytes(),
            format!(
                "{head}ownership=chown-mapped uid=0:300000:1,1:300001:9 gid=0:400000:10\n\
                 special-bits=preserve-if-owner-mapped uid=0:1000:1 gid=0:1001:2\n"
            )
            .as_bytes()
        );
    }

    /// SEC-5・#5395: `match_record` は自分の settings 部で始まる本文の残りを返し、写像の違う記録を拒否する。
    #[test]
    fn sec5_5395_match_record_uses_own_settings() {
        let config = Digest::parse(&format!("sha256:{}", "a".repeat(64))).expect("digest");
        let keep = RecordSettings::new(&config, &ExtractOptions::new());
        let body = [keep.as_bytes(), b"layer=x y\n"].concat();
        assert_eq!(keep.match_record(&body), Ok(&b"layer=x y\n"[..]));
        let one = IdRange {
            container_id: 0,
            host_id: 100_000,
            count: 1,
        };
        let mapped = RecordSettings::new(
            &config,
            &ExtractOptions::new().with_ownership(OwnershipPolicy::ChownMapped {
                uid: IdMap::new(vec![one]).expect("uid"),
                gid: IdMap::new(vec![one]).expect("gid"),
            }),
        );
        assert_eq!(
            mapped.match_record(&body),
            Err(RootfsRecordError::IdMappingMismatch)
        );
    }

    /// SEC-5・OCI-7・#4848: 公開済み根の期待所有者は、`ChownMapped` と `ChownInUserNamespace` では写像先（コンテナ uid 0 の
    /// ホスト側 ID）、`Keep` では `owner`（`IdMap` は 0 の写像を必須とするため、0 を欠く写像は作れない）。
    #[test]
    fn sec5_4848_expected_root_owner_for_userns_is_the_mapped_root() {
        let map = |lines: &[(u32, u32, u32)]| {
            IdMap::new(
                lines
                    .iter()
                    .map(|&(container_id, host_id, count)| IdRange {
                        container_id,
                        host_id,
                        count,
                    })
                    .collect(),
            )
            .expect("map")
        };
        let userns = |m: IdMap| {
            ExtractOptions::new().with_ownership(OwnershipPolicy::ChownInUserNamespace {
                uid: m.clone(),
                gid: m,
            })
        };
        let owner = 4242;
        let two = userns(map(&[(0, 1000, 1), (1, 100_000, 65_536)]));
        assert_eq!(expected_root_owner_for(&two, owner), Ok(1000));
        let one = userns(map(&[(0, 100_000, 65_536)]));
        assert_eq!(expected_root_owner_for(&one, owner), Ok(100_000));
        assert_eq!(
            expected_root_owner_for(&ExtractOptions::new(), owner),
            Ok(owner)
        );
        let mapped = ExtractOptions::new().with_ownership(OwnershipPolicy::ChownMapped {
            uid: map(&[(0, 300_000, 1)]),
            gid: map(&[(0, 300_000, 1)]),
        });
        assert_eq!(expected_root_owner_for(&mapped, owner), Ok(300_000));
    }

    /// OCI-1・SEC-5・#4796: `ChownInUserNamespace` + `PreserveIfChowned` は固定書式で符号化され、`ChownMapped` と別の語になる。
    #[test]
    fn oci1_sec5_encode_chown_in_userns_is_fixed_and_distinct_from_chown_mapped() {
        let map = |host: u32| {
            IdMap::new(vec![
                IdRange {
                    container_id: 0,
                    host_id: host,
                    count: 1,
                },
                IdRange {
                    container_id: 1,
                    host_id: host + 1,
                    count: 65_535,
                },
            ])
            .expect("map")
        };
        let (uid, gid) = (map(100_000), map(100_000));
        let userns = ExtractOptions::new()
            .with_ownership(OwnershipPolicy::ChownInUserNamespace {
                uid: uid.clone(),
                gid: gid.clone(),
            })
            .with_special_bits(SpecialBitsPolicy::PreserveIfChowned);
        let encoded = encode_extract_options(&userns);
        assert_eq!(
            encoded,
            "ownership=chown-in-userns uid=0:100000:1,1:100001:65535 gid=0:100000:1,1:100001:65535\nspecial-bits=preserve-if-chowned\n"
        );
        let mapped = ExtractOptions::new()
            .with_ownership(OwnershipPolicy::ChownMapped { uid, gid })
            .with_special_bits(SpecialBitsPolicy::PreserveIfChowned);
        assert_ne!(encoded, encode_extract_options(&mapped));
        let other = ExtractOptions::new()
            .with_ownership(OwnershipPolicy::ChownInUserNamespace {
                uid: map(200_000),
                gid: map(100_000),
            })
            .with_special_bits(SpecialBitsPolicy::PreserveIfChowned);
        assert_ne!(encoded, encode_extract_options(&other));
        let keep = ExtractOptions::new().with_special_bits(SpecialBitsPolicy::PreserveIfChowned);
        assert_eq!(
            encode_extract_options(&keep),
            "ownership=keep\nspecial-bits=preserve-if-chowned\n"
        );
    }

    /// SEC-5・OCI-1・CRI-3・#4799: 記録の写像と期待の写像の照合。一致は残りを返し、`ownership=` 行の食い違いと
    /// それ以外の食い違いを別の理由で拒否する。
    #[test]
    fn sec5_match_recorded_settings_distinguishes_id_mapping_mismatch() {
        let head = "fandhe-rootfs-v2\nconfig=sha256:aaaa\n";
        let mk = |own: &str, sp: &str| format!("{head}ownership={own}\nspecial-bits={sp}\n");
        let a = "chown-in-userns uid=0:100000:65536 gid=0:100000:65536";
        let c = "chown-in-userns uid=0:100000:1,1:100001:65535 gid=0:100000:65536";
        let sp = "preserve-if-chowned";
        let expected = mk(a, sp);
        let body = format!("{expected}layer=x y\n");
        assert_eq!(
            match_settings(body.as_bytes(), expected.as_bytes()),
            Ok(&b"layer=x y\n"[..])
        );
        let c_exp = mk(c, sp);
        let c_body = format!("{c_exp}layer=x y\n");
        assert!(match_settings(c_body.as_bytes(), c_exp.as_bytes()).is_ok());
        let id_cases = [
            mk(&a.replace("0:100000:65536 gid", "0:100001:65536 gid"), sp),
            mk(&a.replace("gid=0:100000:65536", "gid=0:100000:65535"), sp),
            mk(c, sp),
            mk(&a.replace("chown-in-userns", "chown-mapped"), sp),
            mk("keep", sp),
        ];
        for rec in id_cases {
            assert_eq!(
                match_settings(rec.as_bytes(), expected.as_bytes()),
                Err(RootfsRecordError::IdMappingMismatch),
                "{rec}"
            );
        }
        // 記録が写像あり・期待が keep
        let keep = mk("keep", sp);
        assert_eq!(
            match_settings(expected.as_bytes(), keep.as_bytes()),
            Err(RootfsRecordError::IdMappingMismatch)
        );
        // 写像以外（特殊ビット・config・旧ヘッダ）
        let others = [
            mk(a, "strip"),
            expected.replace("aaaa", "bbbb"),
            expected.replace("fandhe-rootfs-v2", "fandhe-rootfs-v1"),
        ];
        for rec in others {
            assert_eq!(
                match_settings(rec.as_bytes(), expected.as_bytes()),
                Err(RootfsRecordError::SettingsMismatch),
                "{rec}"
            );
        }
    }

    /// OCI-1・SEC-5・#5395: 理由ごとの分類を固定する（照合の食い違いと信頼できない記録は `FailedPrecondition`）。
    #[test]
    fn oci1_5395_record_error_codes() {
        use RootfsRecordError as E;
        let cases = [
            (E::RootNotMapped, OciErrorCode::InvalidArgument),
            (E::IdMappingMismatch, OciErrorCode::FailedPrecondition),
            (E::SettingsMismatch, OciErrorCode::FailedPrecondition),
            (E::NotPlainDirectory, OciErrorCode::FailedPrecondition),
            (E::UnexpectedOwner, OciErrorCode::FailedPrecondition),
            (E::WritableByOthers, OciErrorCode::FailedPrecondition),
            (E::EntryNotTrusted, OciErrorCode::FailedPrecondition),
            (E::RecordMissing, OciErrorCode::FailedPrecondition),
            (E::RecordNotTrusted, OciErrorCode::FailedPrecondition),
            (E::RecordUnreadable, OciErrorCode::DataLoss),
            (E::RecordTooLarge, OciErrorCode::ResourceExhausted),
            (E::RecordWriteFailed, OciErrorCode::FailedPrecondition),
            (E::LayerCountMismatch, OciErrorCode::DataLoss),
            (E::StagingDirFailed, OciErrorCode::FailedPrecondition),
            (E::CacheDirChanged, OciErrorCode::Internal),
            (E::PublishFailed, OciErrorCode::FailedPrecondition),
            (
                E::Store(OciError::new(OciErrorCode::Unavailable, "x")),
                OciErrorCode::Unavailable,
            ),
            (
                E::Extract(OciError::new(OciErrorCode::NotFound, "x")),
                OciErrorCode::NotFound,
            ),
        ];
        for (reason, code) in cases {
            assert_eq!(reason.code(), code, "{reason:?}");
        }
    }

    fn digest(c: char) -> Digest {
        Digest::parse(&format!("sha256:{}", c.to_string().repeat(64))).expect("digest")
    }

    /// OCI-1・#5395: layer の行は `layer=<digest> <mediaType>\n` で、mediaType の制御文字と空白は `_` になる。
    #[test]
    fn oci1_5395_unpack_record_layer_lines_are_fixed_format() {
        let layer = |c, media_type: &str| Descriptor {
            media_type: media_type.to_owned(),
            digest: digest(c),
            size: 1,
            platform: None,
        };
        let record = UnpackRecord::new(
            &digest('a'),
            &ExtractOptions::new(),
            &[
                layer('b', "application/vnd.oci.image.layer.v1.tar+gzip"),
                layer('c', "a b\tc\nd"),
            ],
        );
        let expected = format!(
            "layer=sha256:{} application/vnd.oci.image.layer.v1.tar+gzip\nlayer=sha256:{} a_b_c_d\n",
            "b".repeat(64),
            "c".repeat(64)
        );
        assert_eq!(record.layers, expected);
        assert_eq!(
            record.settings,
            RecordSettings::new(&digest('a'), &ExtractOptions::new())
        );
    }

    /// OCI-1・SEC-5・#2534: 記録の最悪値（`ChownMapped` の写像が上限行数・全桁最大に近く、特殊ビットも保持、layer が
    /// 上限数・最長の mediaType）でも `MAX_RECORD_BYTES` に収まる。書き込める最大の記録が必ず読めることを固定する。
    #[test]
    fn oci1_unpack_record_worst_case_fits_within_the_limit() {
        use crate::layer::LAYER_MEDIA_TYPES;
        use crate::layer::idmap::MAX_ID_MAP_LINES;
        use crate::manifest::MAX_LAYERS;
        // container 側は 0 から 9_000_000 刻み、host 側は 1_000_000_000 から同じ刻み（範囲は重ならず u32 に収まる）。
        // 桁数を最大に近づけるため count は 7 桁にする。
        let lines = |host_base: u32| -> Vec<IdRange> {
            (0..u32::try_from(MAX_ID_MAP_LINES).expect("lines"))
                .map(|i| IdRange {
                    container_id: i * 9_000_000,
                    host_id: host_base + i * 9_000_000,
                    count: 9_000_000 - 1,
                })
                .collect()
        };
        let uid = IdMap::new(lines(1_000_000_000)).expect("uid map");
        let gid = IdMap::new(lines(1_000_000_001)).expect("gid map");
        assert_eq!(uid.lines().len(), MAX_ID_MAP_LINES);
        let wide = IdRange {
            container_id: 4_000_000_000,
            host_id: 4_000_000_000,
            count: 294_967_295,
        };
        let options = ExtractOptions::new()
            .with_ownership(OwnershipPolicy::ChownMapped { uid, gid })
            .with_special_bits(SpecialBitsPolicy::PreserveIfOwnerMapped {
                uid: wide,
                gid: wide,
            });
        let settings = RecordSettings::new(&digest('f'), &options);
        let longest = LAYER_MEDIA_TYPES
            .iter()
            .map(|e| e.media_type.len())
            .max()
            .expect("media types");
        // `layer=` + `sha256:<64>` + ' ' + mediaType + '\n'
        let layers_len = MAX_LAYERS * (6 + 71 + 1 + longest + 1);
        let total = settings.as_bytes().len() + layers_len;
        assert!(
            (total as u64) <= MAX_RECORD_BYTES,
            "worst-case record is {total} bytes (limit {MAX_RECORD_BYTES})"
        );
        // 具体値での余裕の確認: 上限 64 KiB の 2/3 程度に収まる見積もり。
        assert!(total < 44_000, "worst-case record is {total} bytes");
    }

    /// 記録の書き込みの試験に使う記録（settings の中身は問わない）。
    fn test_record(layers: String) -> UnpackRecord {
        UnpackRecord {
            settings: RecordSettings::new(&digest('e'), &ExtractOptions::new()),
            layers,
        }
    }

    /// `write_unpack_record_with` をパス起点の作成・削除で呼ぶ試験用の口（本番は `UnpackDir` の fd 起点。#4180）。
    fn write_record_at_with(
        path: &std::path::Path,
        record: &UnpackRecord,
        write_body: &dyn Fn(&mut fs::File, &UnpackRecord) -> std::io::Result<()>,
    ) -> Result<(), RootfsRecordError> {
        write_unpack_record_with(
            &|| {
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt as _;
                    opts.mode(0o600);
                }
                opts.open(path)
            },
            &|| fs::remove_file(path),
            record,
            write_body,
        )
    }

    /// 本番の本文（settings → layers → `sync_all`）で書く試験用の口。
    fn write_record_at(
        path: &std::path::Path,
        record: &UnpackRecord,
    ) -> Result<(), RootfsRecordError> {
        use std::io::Write as _;
        write_record_at_with(path, record, &|f, r| {
            f.write_all(r.settings.as_bytes())?;
            f.write_all(r.layers.as_bytes())?;
            f.sync_all()
        })
    }

    /// OCI-1・#2534: 書き込み側は上限を超える記録を、ファイルを作る前に `RecordTooLarge` で拒否する。
    #[test]
    fn oci1_write_unpack_record_rejects_oversized_record_before_creating_it() {
        let dir = crate::test_root::test_root("fandhe-oci-record-size", "t");
        let path = dir.join(RECORD_FILE);
        let record = test_record("l".repeat(MAX_RECORD_BYTES as usize));
        assert_eq!(
            write_record_at(&path, &record),
            Err(RootfsRecordError::RecordTooLarge)
        );
        assert!(!path.exists());
    }

    /// OCI-1・REPAIR-5・#2796: 本文の書き込みが途中で失敗（ENOSPC 相当）したら作ったファイルを消す。
    #[test]
    fn oci1_repair5_write_unpack_record_removes_partial_file_on_write_failure() {
        use std::io::Write as _;
        let dir = crate::test_root::test_root("fandhe-oci-record", "partial");
        let path = dir.join(RECORD_FILE);
        let err = write_record_at_with(&path, &test_record("layers".to_owned()), &|f, r| {
            f.write_all(&r.settings.as_bytes()[..3])?;
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        });
        assert_eq!(err, Err(RootfsRecordError::RecordWriteFailed));
        assert!(!path.exists());
    }

    /// OCI-1・REPAIR-5・#2796: 全部書いた後の `sync_all` 相当の失敗でもファイルを残さない。
    #[test]
    fn oci1_repair5_write_unpack_record_removes_file_on_sync_failure() {
        use std::io::Write as _;
        let dir = crate::test_root::test_root("fandhe-oci-record", "sync");
        let path = dir.join(RECORD_FILE);
        let err = write_record_at_with(&path, &test_record("layers".to_owned()), &|f, r| {
            f.write_all(r.settings.as_bytes())?;
            f.write_all(r.layers.as_bytes())?;
            Err(std::io::Error::from(std::io::ErrorKind::Other))
        });
        assert_eq!(err, Err(RootfsRecordError::RecordWriteFailed));
        assert!(!path.exists());
    }

    /// OCI-1・#2796: 成功時は settings + layers をその順で書き、unix では 0600 になる。
    #[test]
    fn oci1_write_unpack_record_writes_settings_then_layers() {
        let dir = crate::test_root::test_root("fandhe-oci-record", "ok");
        let path = dir.join(RECORD_FILE);
        let record = test_record("layers".to_owned());
        write_record_at(&path, &record).expect("write");
        assert_eq!(
            fs::read(&path).expect("read"),
            [record.settings.as_bytes(), b"layers"].concat()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}

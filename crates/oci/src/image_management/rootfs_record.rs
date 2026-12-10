//! 公開済み rootfs の展開記録（`unpack-record`）の settings 部の書式と照合（OCI-1・SEC-5・#5395）。
//!
//! settings 部は展開結果を決める入力（書式の世代・config digest・所有者の写像・特殊ビット）を固定書式で並べたもの。
//! 書き込み（pull）と照合（create・pull の再利用判定）が同じ書式を使い、展開設定の食い違いを検出する。
//! 書式を変えたら世代（`fandhe-rootfs-v2`）を上げる（旧い記録は [`RootfsRecordError::SettingsMismatch`] で拒否される）。

use crate::error::OciErrorCode;
use crate::layer::extract::{ExtractOptions, IdRange, OwnershipPolicy, SpecialBitsPolicy};
use crate::reference::Digest;

/// 記録の settings 部の作成・照合の失敗の理由。文言は呼び出し側が決める（値を含めない固定文言にすること）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootfsRecordError {
    /// 所有者の写像がコンテナの uid 0 を覆わない。
    RootNotMapped,
    /// 記録の所有者の写像（`ownership=` 行）が期待と違う（`/etc/subuid` の変更・旧い `ownership=keep` の展開など）。
    IdMappingMismatch,
    /// 写像以外（特殊ビット・config・書式の世代）が期待と違う。
    SettingsMismatch,
}

impl RootfsRecordError {
    /// 機械可読な分類。照合の食い違いは縮退も再展開もしない `FailedPrecondition`。
    pub fn code(&self) -> OciErrorCode {
        match self {
            Self::RootNotMapped => OciErrorCode::InvalidArgument,
            Self::IdMappingMismatch | Self::SettingsMismatch => OciErrorCode::FailedPrecondition,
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
    let ownership = match &options.ownership {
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
    let special = match &options.special_bits {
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

    /// OCI-1・SEC-5・#5395: 理由ごとの分類を固定する（照合の食い違いは `FailedPrecondition`）。
    #[test]
    fn oci1_5395_record_error_codes() {
        assert_eq!(
            RootfsRecordError::RootNotMapped.code(),
            OciErrorCode::InvalidArgument
        );
        assert_eq!(
            RootfsRecordError::IdMappingMismatch.code(),
            OciErrorCode::FailedPrecondition
        );
        assert_eq!(
            RootfsRecordError::SettingsMismatch.code(),
            OciErrorCode::FailedPrecondition
        );
    }
}

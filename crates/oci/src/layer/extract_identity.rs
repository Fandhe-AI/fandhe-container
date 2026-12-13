//! 展開する側の権限モデルから rootfs の展開設定（`ExtractOptions`）を選ぶ対応表（SEC-5・OCI-1・CRI-2）。
//!
//! 分担: 権限モデルの解決（start と同じ関数）と範囲写像の解決は supervisor の `extract_credentials` が担い、
//! core の `IdMapSet` から [`IdMap`] への変換は呼び出し元（cli・plugin-cri の `to_oci_map`）が行う。
//! oci は core・supervisor に依存しないため、本モジュールは oci の型だけで書ける写像の値と対応表に限る。
//! pull と create で同じ値を使わないと、unpack-record の照合が `FAILED_PRECONDITION` で拒否する。

use super::extract::{ExtractOptions, IdMap, IdRange, OwnershipPolicy, SpecialBitsPolicy};

/// 展開設定を選ぶための、展開プロセスの権限モデル（start の解決結果の写し）。将来の variant 追加に備え `non_exhaustive`。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtractIdentity {
    /// 非 root・範囲写像なし（1 対 1）。所有者は自 ID のままで `Keep` が正しい。特殊ビットは tar の uid / gid 0 を
    /// 展開プロセスの euid / egid（`uid` / `gid`）へ写す `PreserveIfOwnerMapped` で保持する。bundle の rootfs が 0755 でも、
    /// 呼び出し元が 0700 の bundle ディレクトリを閉じ込めの祖先として渡すため成り立つ（SEC-5・SEC-1・OCI-2）。
    RootlessSingleId {
        /// 展開プロセスの実効 uid（コンテナの 0 の写像先）。
        uid: u32,
        /// 展開プロセスの実効 gid。
        gid: u32,
    },
    /// 非 root・subuid / subgid の範囲写像あり。コンテナと同じ写像の user namespace の中で `chown` する
    /// `ChownInUserNamespace` + `PreserveIfChowned`。写像は start の launcher と同じ解決（`resolve_id_maps`）から作り、
    /// 要求の入力からは受けない。特殊ビットは `PreserveIfChowned`（create は 0700 の bundle を閉じ込めの祖先として渡す）。
    RootlessSubordinateIds {
        /// uid の写像（コンテナ id → ホスト id）。
        uid: IdMap,
        /// gid の写像。
        gid: IdMap,
    },
    /// 権限モデルを解決できない OS（Linux 以外）。本番の経路には到達しないため `Keep` + `Strip`。
    Unsupported,
}

/// 権限モデルから展開設定を選ぶ対応表（網羅的な `match`。未知の variant を丸めない）。
#[must_use]
pub fn extract_options_for(identity: &ExtractIdentity) -> ExtractOptions {
    match identity {
        ExtractIdentity::RootlessSingleId { uid, gid } => {
            ExtractOptions::new().with_special_bits(SpecialBitsPolicy::PreserveIfOwnerMapped {
                uid: IdRange {
                    container_id: 0,
                    host_id: *uid,
                    count: 1,
                },
                gid: IdRange {
                    container_id: 0,
                    host_id: *gid,
                    count: 1,
                },
            })
        }
        ExtractIdentity::RootlessSubordinateIds { uid, gid } => ExtractOptions::new()
            .with_ownership(OwnershipPolicy::ChownInUserNamespace {
                uid: uid.clone(),
                gid: gid.clone(),
            })
            .with_special_bits(SpecialBitsPolicy::PreserveIfChowned),
        ExtractIdentity::Unsupported => ExtractOptions::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_map(host: u32) -> IdMap {
        IdMap::new(vec![
            IdRange {
                container_id: 0,
                host_id: host,
                count: 1,
            },
            IdRange {
                container_id: 1,
                host_id: 100_000,
                count: 65_536,
            },
        ])
        .expect("valid map")
    }

    /// SEC-5・OCI-1: 対応表は `RootlessSingleId` が `PreserveIfOwnerMapped`（0 → euid / egid の 1 行）、
    /// `RootlessSubordinateIds` が `ChownInUserNamespace` + `PreserveIfChowned`（写像そのまま）で、他は既定。
    #[test]
    fn sec5_oci1_2792_extract_options_table() {
        let sub = extract_options_for(&ExtractIdentity::RootlessSubordinateIds {
            uid: sample_map(1000),
            gid: sample_map(1001),
        });
        assert_eq!(
            sub,
            ExtractOptions::new()
                .with_ownership(OwnershipPolicy::ChownInUserNamespace {
                    uid: sample_map(1000),
                    gid: sample_map(1001),
                })
                .with_special_bits(SpecialBitsPolicy::PreserveIfChowned)
        );
        assert_eq!(
            extract_options_for(&ExtractIdentity::Unsupported),
            ExtractOptions::new()
        );
        let want =
            ExtractOptions::new().with_special_bits(SpecialBitsPolicy::PreserveIfOwnerMapped {
                uid: IdRange {
                    container_id: 0,
                    host_id: 1000,
                    count: 1,
                },
                gid: IdRange {
                    container_id: 0,
                    host_id: 1001,
                    count: 1,
                },
            });
        assert_eq!(
            extract_options_for(&ExtractIdentity::RootlessSingleId {
                uid: 1000,
                gid: 1001
            }),
            want
        );
    }
}

//! `ImageStore` からレイヤー展開に必要な情報（blob・mediaType・diff_id）を引く読み取り口（OCI-7・OCI-1）。
//!
//! # 役割と呼び出し元
//!
//! 本番の `ImageRootfsUnpacker`（cli の `image_unpack`。core の `create_with_image` が呼ぶ）が、manifest digest から
//! 「下位から順のレイヤー一覧」を得るための入口。在庫（`@image-inventory.json`）は config と layers の digest、
//! および v2 以降は layers ごとの `mediaType` を持つ。`rootfs.diff_ids` は在庫に持たず、登録済みの config blob を
//! 読み直して得る（真実源を config の 1 か所に保ち、在庫の肥大化を避ける）。
//!
//! # 手順と信頼境界
//!
//! 1. [`ImageStore::lock`] の期限つき排他の中で構成を複製し、**ガードをすぐ手放す**。展開の全体にわたって排他を
//!    保持しない（呼び出し元が参照を登録済みで、GC から blob は守られる。REPAIR-5）
//! 2. 在庫に無ければ `NotFound`、`mediaType` が未記録（v1 の在庫など）なら `FailedPrecondition`
//!    （再 pull で埋まる。黙って推測しない）
//! 3. config blob は検査済み root の fd 起点（`open_cached_blob`）で開き、同じハンドルで信頼条件を確かめ、上限つきで
//!    1 回だけ読み、**読んだバイト列そのもの**の sha256 を config digest と照合してから `rootfs.diff_ids` を解析する
//! 4. layers・`mediaType`・`diff_ids` の件数が一致しなければ `DataLoss`
//!
//! 返す [`StoredImageLayer::blob_path`] は情報用で、**開くのには使わない**。blob は [`ImageStore::open_verified_layer`]
//! が fd 起点で開き、同じハンドルで信頼条件・digest・サイズを確かめる（パスの開き直しによる差し替えを避ける）。
//!
//! エラーメッセージは固定の英語で、パスや OS のエラー文字列を含めない。

use std::io::Read as _;
use std::path::PathBuf;

use super::{IMAGE_STORE_BLOB_DIR, ImageStore};
use crate::config::{ImageRootFs, MAX_CONFIG_BYTES, parse_image_config_rootfs};
use crate::error::{OciError, OciErrorCode};
use crate::instrument::{NoopOciOpRecorder, OciOpRecorder};
use crate::layer::{BlobFileFacts, VerifiedLayerBlob, check_blob_trust, verify_bytes_digest};
use crate::manifest::Descriptor;
use crate::reference::Digest;

fn err(code: OciErrorCode, msg: &'static str) -> OciError {
    OciError::new(code, msg)
}

/// 展開に使うレイヤー 1 件（manifest の並び。非網羅）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredImageLayer {
    digest: Digest,
    media_type: String,
    diff_id: Digest,
    blob_path: PathBuf,
}

impl StoredImageLayer {
    /// 圧縮 blob の digest。
    pub fn digest(&self) -> &Digest {
        &self.digest
    }

    /// manifest の descriptor の `mediaType`（受理表の閉じた集合のどれか）。
    pub fn media_type(&self) -> &str {
        &self.media_type
    }

    /// config の `rootfs.diff_ids` の対応する要素（展開後 tar の sha256）。
    pub fn diff_id(&self) -> &Digest {
        &self.diff_id
    }

    /// blob の位置（`<root>/blobs/sha256/<hex>`）。**情報用**で、開くのには使わない
    /// （[`ImageStore::open_verified_layer`] が fd 起点で開く）。
    pub fn blob_path(&self) -> &std::path::Path {
        &self.blob_path
    }
}

/// [`ImageStore::image_layers`] の結果（非網羅）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct StoredImageLayers {
    manifest: Digest,
    config: Digest,
    layers: Vec<StoredImageLayer>,
    rootfs: ImageRootFs,
}

impl StoredImageLayers {
    /// 引いた manifest の digest。
    pub fn manifest(&self) -> &Digest {
        &self.manifest
    }

    /// config blob の digest。
    pub fn config(&self) -> &Digest {
        &self.config
    }

    /// 下位から順のレイヤー。
    pub fn layers(&self) -> &[StoredImageLayer] {
        &self.layers
    }

    /// 検証済み config の `rootfs`（[`super::PullSession::ensure_rootfs`] の入力）。
    pub fn rootfs(&self) -> &ImageRootFs {
        &self.rootfs
    }
}

impl ImageStore {
    /// `manifest` のレイヤー一覧（blob の位置・mediaType・diff_id）を返す（OCI-7・OCI-1・#2377）。
    ///
    /// 手順と契約はモジュール doc。エラー: 在庫に無ければ `NotFound`、`mediaType` 未記録は `FailedPrecondition`、
    /// 排他の期限切れは `Timeout`、config の信頼条件違反は `FailedPrecondition`、config の digest 不一致・件数の
    /// 不一致・不正な内容は `DataLoss`、config が上限超え・レイヤー数が上限超えは `ResourceExhausted`。
    pub fn image_layers(&self, manifest: &Digest) -> Result<StoredImageLayers, OciError> {
        // 排他は構成の複製に必要な間だけ取る（展開の全体にわたって保持しない。REPAIR-5）。
        let composition = {
            let guard = self.lock()?;
            guard
                .composition(manifest)
                .cloned()
                .ok_or_else(|| err(OciErrorCode::NotFound, "image not found"))?
        };
        let Some(media_types) = composition.layer_media_types() else {
            return Err(err(
                OciErrorCode::FailedPrecondition,
                "image layer media types are not recorded; pull the image again",
            ));
        };
        let layers = composition.layers();
        if layers.len() > crate::manifest::MAX_LAYERS {
            return Err(err(
                OciErrorCode::ResourceExhausted,
                "too many layers in the image",
            ));
        }
        let rootfs = self.read_config_rootfs(composition.config())?;
        let diff_ids = rootfs.diff_ids();
        if layers.len() != media_types.len() || layers.len() != diff_ids.len() {
            return Err(err(
                OciErrorCode::DataLoss,
                "image layer count does not match the config",
            ));
        }
        let out = layers
            .iter()
            .zip(media_types)
            .zip(diff_ids)
            .map(|((digest, media_type), diff_id)| {
                let hex = digest
                    .as_str()
                    .strip_prefix("sha256:")
                    .ok_or_else(|| err(OciErrorCode::Internal, "unsupported digest algorithm"))?;
                let mut blob_path = self.root().to_path_buf();
                blob_path.extend(IMAGE_STORE_BLOB_DIR);
                blob_path.push(hex);
                Ok(StoredImageLayer {
                    digest: digest.clone(),
                    media_type: media_type.clone(),
                    diff_id: diff_id.clone(),
                    blob_path,
                })
            })
            .collect::<Result<Vec<_>, OciError>>()?;
        Ok(StoredImageLayers {
            manifest: manifest.clone(),
            config: composition.config().clone(),
            layers: out,
            rootfs,
        })
    }

    /// `layers` を [`super::PullSession::ensure_rootfs`] へ渡す descriptor 列にする（#5395・OCI-7・OCI-1）。
    ///
    /// 在庫は layer の size を持たないため、各 blob を fd 起点で開いた fstat の大きさを size にする。
    /// - 前提: size は参考値で、内容は `ensure_rootfs` の `open_layer`（[`ImageStore::open_verified_layer`]）が
    ///   開き直したハンドルの digest で照合する。ここでは検証しない
    /// - エラー: blob が無ければ `NotFound`、fstat に失敗すれば `DataLoss`
    pub fn layer_descriptors(
        &self,
        layers: &StoredImageLayers,
    ) -> Result<Vec<Descriptor>, OciError> {
        layers
            .layers()
            .iter()
            .map(|l| {
                let size = self
                    .open_cached_blob(l.digest())?
                    .metadata()
                    .map_err(|_| err(OciErrorCode::DataLoss, "layer blob could not be inspected"))?
                    .len();
                Ok(Descriptor {
                    media_type: l.media_type().to_owned(),
                    digest: l.digest().clone(),
                    size,
                    platform: None,
                })
            })
            .collect()
    }

    /// レイヤーの blob を検査済み root の fd 起点で開き、同じハンドルで信頼条件・digest・サイズを確かめて返す
    /// （パスは開き直さない。OCI-1・OCI-7・SEC-1・#4283）。
    ///
    /// サイズは開いたハンドルの fstat の値（digest の照合がサイズの改ざんも検出する）。呼び出し元が合計サイズの
    /// 上限を課すときは、返った [`VerifiedLayerBlob::size`] で確かめる。
    pub fn open_verified_layer(
        &self,
        layer: &StoredImageLayer,
    ) -> Result<VerifiedLayerBlob, OciError> {
        self.open_verified_layer_bounded(&NoopOciOpRecorder, layer, u64::MAX)
    }

    /// [`ImageStore::open_verified_layer`] に読み取り前のサイズ上限 `max_bytes` を課す版（OCI-1・OCI-7・REPAIR-5・#2377）。
    ///
    /// 開いた同じハンドルの fstat のサイズが `max_bytes` を超えたら、blob を 1 バイトも読む前に `ResourceExhausted` で
    /// 拒否する（合計サイズの上限を全量の digest 計算より前に課すための口）。検査と記録は `recorder` へ
    /// `VerifyBlobDigest` として 1 回だけ残す。
    pub fn open_verified_layer_bounded(
        &self,
        recorder: &dyn OciOpRecorder,
        layer: &StoredImageLayer,
        max_bytes: u64,
    ) -> Result<VerifiedLayerBlob, OciError> {
        let owner = self.root_owner()?;
        let file = self.open_cached_blob(layer.digest())?;
        let size = file
            .metadata()
            .map_err(|_| err(OciErrorCode::DataLoss, "layer blob could not be inspected"))?
            .len();
        if size > max_bytes {
            return Err(err(
                OciErrorCode::ResourceExhausted,
                "image layers exceed the size limit",
            ));
        }
        VerifiedLayerBlob::from_file_with(recorder, file, layer.digest(), size, owner)
    }

    /// config blob を信頼条件つきで上限まで 1 回だけ読み、読んだ本文の digest を照合して本文を返す。
    fn read_verified_config_body(&self, config: &Digest) -> Result<Vec<u8>, OciError> {
        let untrusted = || {
            err(
                OciErrorCode::FailedPrecondition,
                "cached image config is not trusted",
            )
        };
        let owner = self.root_owner()?;
        let mut file = self.open_cached_blob(config)?;
        let facts = BlobFileFacts::from_file(&file).ok_or_else(untrusted)?;
        check_blob_trust(&facts, owner).map_err(|_| untrusted())?;
        let mut body = Vec::new();
        (&mut file)
            .take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut body)
            .map_err(|_| err(OciErrorCode::DataLoss, "image config could not be read"))?;
        if body.len() as u64 > MAX_CONFIG_BYTES {
            return Err(err(
                OciErrorCode::ResourceExhausted,
                "image config exceeds the size limit",
            ));
        }
        verify_bytes_digest(&body, config)
            .map_err(|_| err(OciErrorCode::DataLoss, "image config failed validation"))?;
        Ok(body)
    }

    /// 在庫のイメージ（manifest の digest）の config の `config` 節（Entrypoint・Cmd・Env・WorkingDir・User・StopSignal）を返す
    /// （`stack up` が bundle の `config.json` を組むためと、CLI の `create` が StopSignal を記録するために呼ぶ。STACK-8・OCI-1・OCI-7・SEC-1）。
    ///
    /// config blob の信頼条件・上限・digest 照合は [`ImageStore::image_layers`] と同じ。エラー: 在庫に無ければ
    /// `NotFound`、信頼条件違反は `FailedPrecondition`、digest 不一致は `DataLoss`、上限超えは `ResourceExhausted`。
    pub fn image_process_config(
        &self,
        manifest: &Digest,
    ) -> Result<crate::config::ImageProcessConfig, OciError> {
        let config = {
            let guard = self.lock()?;
            guard
                .composition(manifest)
                .map(|c| c.config().clone())
                .ok_or_else(|| err(OciErrorCode::NotFound, "image not found"))?
        };
        let body = self.read_verified_config_body(&config)?;
        crate::config::parse_image_config_process(&body)
    }

    /// config blob を読み、`rootfs` を解析する。
    fn read_config_rootfs(&self, config: &Digest) -> Result<ImageRootFs, OciError> {
        let body = self.read_verified_config_body(config)?;
        parse_image_config_rootfs(&body)
    }
}

// `ImageStore` は非 unix で開けない（#4333）ため unix に限る。
#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::io::Write as _;

    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::image_management::{ManifestComposition, PullPublishRequest};

    const TAR: &str = "application/vnd.oci.image.layer.v1.tar";
    const TAR_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";

    fn sha(body: &[u8]) -> Digest {
        let hex: String = Sha256::digest(body)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        Digest::parse(&format!("sha256:{hex}")).expect("digest")
    }

    /// 2 層（3 バイトの tar・5 バイトの tar+gzip）と diff_ids の config を pull の経路で登録し、manifest を返す。
    fn seed(store: &ImageStore, diff_ids: &[Digest]) -> Digest {
        let ids: Vec<String> = diff_ids
            .iter()
            .map(|d| format!("\"{}\"", d.as_str()))
            .collect();
        let config = format!(
            r#"{{"rootfs":{{"type":"layers","diff_ids":[{}]}}}}"#,
            ids.join(",")
        );
        let mut s = store.begin_pull_generated().expect("pull");
        for body in [config.as_bytes(), b"abc", b"defgh"] {
            let d = sha(body);
            let mut w = s.open_staged_blob(&d).expect("writer");
            w.write_all(body).expect("write");
            w.commit().expect("commit");
            s.verify_staged_blob(&d, 1 << 20).expect("verify");
        }
        let comp =
            ManifestComposition::new(sha(config.as_bytes()), vec![sha(b"abc"), sha(b"defgh")])
                .expect("comp")
                .with_layer_media_types(vec![TAR.to_owned(), TAR_GZIP.to_owned()])
                .expect("media types");
        let manifest = sha(b"manifest");
        s.publish(PullPublishRequest::new(manifest.clone(), comp))
            .expect("publish");
        manifest
    }

    /// OCI-7・OCI-1・#5395: descriptor は manifest の並びで digest・mediaType・blob の大きさを持ち、
    /// `rootfs()` の diff_ids と同じ位置で対応する。
    #[test]
    fn oci7_oci1_5395_layer_descriptors_match_inventory_order_and_sizes() {
        let root = crate::test_root::test_root("fc-oci-layers", "desc");
        let store = ImageStore::open(&root).expect("open");
        let diff_ids = vec![sha(b"diff-0"), sha(b"diff-1")];
        let layers = store
            .image_layers(&seed(&store, &diff_ids))
            .expect("layers");
        let got = store.layer_descriptors(&layers).expect("descriptors");
        let want = vec![
            Descriptor {
                media_type: TAR.to_owned(),
                digest: sha(b"abc"),
                size: 3,
                platform: None,
            },
            Descriptor {
                media_type: TAR_GZIP.to_owned(),
                digest: sha(b"defgh"),
                size: 5,
                platform: None,
            },
        ];
        assert_eq!(got, want);
        assert_eq!(layers.rootfs().diff_ids(), diff_ids.as_slice());
    }

    /// OCI-7・#5395: 在庫にある層の blob が消えていれば `NotFound` で、descriptor 列を返さない。
    #[test]
    fn oci7_5395_layer_descriptors_missing_blob_is_not_found() {
        let root = crate::test_root::test_root("fc-oci-layers", "missing");
        let store = ImageStore::open(&root).expect("open");
        let layers = store
            .image_layers(&seed(&store, &[sha(b"diff-0"), sha(b"diff-1")]))
            .expect("layers");
        fs::remove_file(layers.layers()[1].blob_path()).expect("remove blob");
        let e = store.layer_descriptors(&layers).unwrap_err();
        assert_eq!(e.code(), OciErrorCode::NotFound);
    }

    /// OCI-7・#5395: 在庫に無い manifest は `NotFound` で、descriptor の入力（層の一覧）を作らない。
    #[test]
    fn oci7_5395_image_layers_unknown_manifest_is_not_found() {
        let root = crate::test_root::test_root("fc-oci-layers", "unknown");
        let store = ImageStore::open(&root).expect("open");
        let e = store.image_layers(&sha(b"absent")).unwrap_err();
        assert_eq!(e.code(), OciErrorCode::NotFound);
    }
}

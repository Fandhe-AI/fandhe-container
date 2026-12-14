//! 非圧縮 tar 1 本を 1 層のイメージとしてイメージストアへ入れる、ベンチ・試験専用の道具（OCI-2・OCI-7・#5395）。
//!
//! CLI に image の取り込みは無いため（#5495）、`scripts/bench/npm_ci_compare.sh` の overlay の道がこれで在庫を作る。
//! 公開の契約にはしない（リリースの CLI に入れない）。手順は cli の試験の `tests/support/image_fixture.rs` と同じ
//! oci の公開 API（`begin_pull` → staged blob → `verify_staged_blob` → `publish`）。
//!
//! 使い方: `seed_rootfs_image <image-root> <layer.tar>`
//! - 前提: `<image-root>` は無いか、自分の所有で 0700（`blobs/sha256` が無ければ作る）
//! - 出力: stdout に manifest の digest を 1 行（同じ tar なら同じ値）
//! - 終了コード: 0 成功 / 1 失敗（stderr に `error: code=<区分> message=<文言>`）/ 2 使い方の誤り

use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::ExitCode;

use fandhe_container_oci::image_management::{
    ImageStore, ManifestComposition, PullId, PullPublishRequest,
};
use fandhe_container_oci::reference::Digest;

/// 非圧縮 tar のレイヤーの mediaType。
const MEDIA_TAR: &str = "application/vnd.oci.image.layer.v1.tar";
/// 読み込む tar の上限（全体をメモリへ読むため。CLI の展開の 1 層の既定上限より小さく取る）。
const MAX_TAR_BYTES: u64 = 4 * 1024 * 1024 * 1024;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [root, tar] = args.as_slice() else {
        eprintln!("usage: seed_rootfs_image <image-root> <layer.tar>");
        return ExitCode::from(2);
    };
    match seed(Path::new(root), Path::new(tar), MAX_TAR_BYTES) {
        Ok(manifest) => {
            println!("{}", manifest.as_str());
            ExitCode::SUCCESS
        }
        Err((code, message)) => {
            eprintln!("error: code={code} message={message}");
            ExitCode::from(1)
        }
    }
}

type Failure = (String, String);

fn io_failure(what: &str, e: &std::io::Error) -> Failure {
    ("io".to_owned(), format!("{what}: {e}"))
}

fn oci_failure(e: &fandhe_container_oci::error::OciError) -> Failure {
    (format!("{:?}", e.code()), e.message().to_owned())
}

/// 通常ファイルの tar を `max` バイトまで読み、ストアへ 1 層のイメージとして公開する。
/// - 戻り値: manifest の digest（同じ tar なら同じ値）
/// - エラー: `not-regular`（通常ファイルでない）・`too-large`（`max` 超）・`io`・oci のエラー区分
fn seed(root: &Path, tar: &Path, max: u64) -> Result<Digest, Failure> {
    let layer = read_layer(tar, max)?;
    create_store_dirs(root)?;
    let store = ImageStore::open(root).map_err(|e| oci_failure(&e))?;

    let layer_digest = Digest::sha256_of(&layer);
    let config = format!(
        r#"{{"rootfs":{{"type":"layers","diff_ids":["{}"]}}}}"#,
        layer_digest.as_str()
    )
    .into_bytes();
    let config_digest = Digest::sha256_of(&config);
    let id = PullId::generate().map_err(|e| oci_failure(&e))?;
    let mut session = store.begin_pull(id).map_err(|e| oci_failure(&e))?;
    for (digest, bytes) in [(&config_digest, &config), (&layer_digest, &layer)] {
        let mut w = session
            .open_staged_blob(digest)
            .map_err(|e| oci_failure(&e))?;
        w.write_all(bytes)
            .map_err(|e| io_failure("write blob", &e))?;
        w.commit().map_err(|e| oci_failure(&e))?;
        session
            .verify_staged_blob(digest, MAX_TAR_BYTES)
            .map_err(|e| oci_failure(&e))?;
    }
    let composition = ManifestComposition::new(config_digest, vec![layer_digest])
        .and_then(|c| c.with_layer_media_types(vec![MEDIA_TAR.to_owned()]))
        .map_err(|e| oci_failure(&e))?;
    // manifest の本文は在庫に置かないため、digest は config から決まる値で足りる（同じ tar なら同じ値）。
    let manifest = Digest::sha256_of(&[b"manifest-".as_slice(), &config].concat());
    session
        .publish(PullPublishRequest::new(manifest.clone(), composition))
        .map_err(|e| oci_failure(&e))?;
    Ok(manifest)
}

/// 開いたハンドルで通常ファイルであることを確かめ、`max` + 1 バイトまでだけ読んで超過を拒否する。
fn read_layer(tar: &Path, max: u64) -> Result<Vec<u8>, Failure> {
    let file = std::fs::File::open(tar).map_err(|e| io_failure("open layer", &e))?;
    let meta = file.metadata().map_err(|e| io_failure("stat layer", &e))?;
    if !meta.is_file() {
        return Err((
            "not-regular".to_owned(),
            "layer is not a regular file".to_owned(),
        ));
    }
    let mut layer = Vec::new();
    file.take(max.saturating_add(1))
        .read_to_end(&mut layer)
        .map_err(|e| io_failure("read layer", &e))?;
    if u64::try_from(layer.len()).map_or(true, |n| n > max) {
        return Err(("too-large".to_owned(), format!("layer exceeds {max} bytes")));
    }
    Ok(layer)
}

/// ストアの root（0700）と `blobs/sha256` を作る。既にあれば何もしない（検査は `ImageStore::open` に任せる）。
fn create_store_dirs(root: &Path) -> Result<(), Failure> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(root.join("blobs").join("sha256"))
        .map_err(|e| io_failure("create image root", &e))
}

// Windows ホストは設計上 `ImageStore` を開けない（#4333）ため unix に限る。
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("fc-seed-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("mkdir");
            Scratch(p)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const LAYER: &[u8] = b"layer-bytes";

    /// OCI-2・OCI-7: tar 1 本が 1 層のイメージとして読み戻せ、同じ tar なら別のストアでも同じ digest。
    #[test]
    fn oci2_oci7_5395_seed_publishes_one_layer_image() {
        let s = Scratch::new("ok");
        let tar = s.0.join("layer.tar");
        std::fs::write(&tar, LAYER).expect("write");
        let (a, b) = (s.0.join("a"), s.0.join("b"));
        let manifest = seed(&a, &tar, 64).expect("seed a");
        assert_eq!(seed(&b, &tar, 64).expect("seed b"), manifest);

        let store = ImageStore::open(&a).expect("open");
        let got = store.image_layers(&manifest).expect("layers");
        let [layer] = got.layers() else {
            panic!("want 1 layer, got {}", got.layers().len());
        };
        assert_eq!(layer.digest(), &Digest::sha256_of(LAYER));
        assert_eq!(layer.media_type(), MEDIA_TAR);
        assert_eq!(std::fs::read(layer.blob_path()).expect("blob"), LAYER);
    }

    /// OCI-7: 上限を 1 バイトでも超える tar はストアを作る前に拒否する。
    #[test]
    fn oci7_5395_seed_rejects_layer_over_limit() {
        let s = Scratch::new("big");
        let tar = s.0.join("layer.tar");
        std::fs::write(&tar, LAYER).expect("write");
        let root = s.0.join("root");
        let max = u64::try_from(LAYER.len()).expect("len") - 1;
        assert_eq!(seed(&root, &tar, max).expect_err("over").0, "too-large");
        assert!(!root.exists());
    }

    /// OCI-7: 通常ファイルでない入力（ディレクトリ）を読まずに拒否する。
    #[test]
    fn oci7_5395_seed_rejects_non_regular_layer() {
        let s = Scratch::new("dir");
        let root = s.0.join("root");
        assert_eq!(seed(&root, &s.0, 64).expect_err("dir").0, "not-regular");
        assert!(!root.exists());
    }
}

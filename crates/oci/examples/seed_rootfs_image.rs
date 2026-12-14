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

use std::io::Write as _;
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
    match seed(Path::new(root), Path::new(tar)) {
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

fn seed(root: &Path, tar: &Path) -> Result<Digest, Failure> {
    let len = std::fs::metadata(tar)
        .map_err(|e| io_failure("stat layer", &e))?
        .len();
    if len > MAX_TAR_BYTES {
        return Err((
            "too-large".to_owned(),
            format!("layer exceeds {MAX_TAR_BYTES} bytes"),
        ));
    }
    let layer = std::fs::read(tar).map_err(|e| io_failure("read layer", &e))?;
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

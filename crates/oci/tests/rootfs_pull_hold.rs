//! `PullSession::ensure_rootfs` の公開前の保持の結合試験（OCI-7・#5395）。
//!
//! 公開 API だけを通し、展開済みの木を守る config のリースが、同じ config の blob のトークンを外しても残り、
//! publish・abort で外れることを照合する。

// Windows ホストは設計上 `ImageStore` を開けない（#4333・#2428 案 C）ため unix に限る。
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::PathBuf;

use fandhe_container_oci::config::{ImageRootFs, parse_image_config_rootfs};
use fandhe_container_oci::image_management::{
    BlobReuse, ImageStore, ManifestComposition, PullId, PullPublishRequest, PullSession,
    RECORD_FILE, RootfsRecordError, RootfsUnpackRequest, RootfsUnpackSteps,
};
use fandhe_container_oci::layer::VerifiedLayerBlob;
use fandhe_container_oci::layer::extract::{ExtractOptions, ExtractRoot, ImageLayer};
use fandhe_container_oci::manifest::{Descriptor, ParsedManifest, parse_manifest};
use fandhe_container_oci::reference::Digest;
use sha2::{Digest as _, Sha256};

fn sha_of(data: &[u8]) -> Digest {
    let hex: String = Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Digest::parse(&format!("sha256:{hex}")).expect("digest")
}

fn hex(d: &Digest) -> String {
    d.as_str().trim_start_matches("sha256:").to_string()
}

/// `Descriptor` は `non_exhaustive` のため、公開の `parse_manifest` で 1 層の descriptor を得る。
fn layer_descriptor(config: &Digest, layer: &Digest) -> Descriptor {
    let body = format!(
        r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"{}","size":6}},"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"{}","size":5}}]}}"#,
        config.as_str(),
        layer.as_str()
    );
    match parse_manifest(body.as_bytes(), None).expect("manifest") {
        ParsedManifest::Image(m) => m.layers.into_iter().next().expect("layer"),
        _ => panic!("expected image manifest"),
    }
}

/// config と 1 層の blob を置いたイメージストア root。
struct Fixture {
    root: PathBuf,
    owner: u32,
    layer: Descriptor,
    config: Digest,
    rootfs: ImageRootFs,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("fc-oci-hold-it-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let blobs = root.join("blobs").join("sha256");
        fs::create_dir_all(&blobs).expect("mkdir");
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).expect("chmod");
        let owner = fs::metadata(&root).expect("meta").uid();
        let config = sha_of(b"config");
        let layer = layer_descriptor(&config, &sha_of(b"layer"));
        for (d, body) in [(&layer.digest, &b"layer"[..]), (&config, &b"config"[..])] {
            let p = blobs.join(hex(d));
            fs::write(&p, body).expect("blob");
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        let body = format!(
            r#"{{"rootfs":{{"type":"layers","diff_ids":["{}"]}}}}"#,
            layer.digest.as_str()
        );
        let rootfs = parse_image_config_rootfs(body.as_bytes()).expect("rootfs");
        Self {
            root,
            owner,
            layer,
            config,
            rootfs,
        }
    }

    /// `ensure_rootfs` を 1 回通す（展開器は何もしない）。
    fn ensure(&self, session: &PullSession<'_>) {
        let blob = self
            .root
            .join("blobs")
            .join("sha256")
            .join(hex(&self.layer.digest));
        let open_layer = |d: &Descriptor| {
            let file = fs::File::open(&blob).map_err(|_| RootfsRecordError::RecordMissing)?;
            VerifiedLayerBlob::from_file(file, &d.digest, d.size, self.owner)
                .map_err(RootfsRecordError::Extract)
        };
        let steps = RootfsUnpackSteps {
            check: &|| Ok(()),
            open_layer: &open_layer,
            before_unpack: &|| Ok(()),
            extract: &|_: &[ImageLayer<'_>], _: &ExtractRoot| Ok(()),
        };
        let options = ExtractOptions::new();
        let request = RootfsUnpackRequest {
            config: &self.config,
            layers: std::slice::from_ref(&self.layer),
            rootfs: &self.rootfs,
            options: &options,
            owner: self.owner,
        };
        session
            .ensure_rootfs::<RootfsRecordError>(request, &steps)
            .expect("ensure_rootfs");
        let record = self
            .root
            .join("rootfs")
            .join("sha256")
            .join(hex(&self.config))
            .join(RECORD_FILE);
        assert!(record.is_file(), "published record: {}", record.display());
    }

    fn leases(&self, store: &ImageStore) -> Vec<PullId> {
        store
            .lock()
            .expect("lock")
            .blob_references(&self.config)
            .leases
    }

    /// config の blob を再利用してトークンを取る。
    fn lease_config(
        &self,
        session: &mut PullSession<'_>,
    ) -> fandhe_container_oci::image_management::LeasedBlob {
        match session.lease_existing_blob(&self.config).expect("lease") {
            BlobReuse::Leased(token) => token,
            _ => panic!("expected Leased"),
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// OCI-7・#5395: config の blob のトークンを `ensure_rootfs` の後に外しても保持は残り、abort で外れる。
#[test]
fn oci7_5395_hold_survives_token_release_until_abort() {
    let f = Fixture::new("abort");
    let store = ImageStore::open(&f.root).expect("open");
    let mut session = store.begin_pull_generated().expect("pull");
    let id = session.id().clone();
    let token = f.lease_config(&mut session);
    f.ensure(&session);
    session.release_leased(token).expect("release");
    assert_eq!(f.leases(&store), vec![id]);
    session.abort().expect("abort");
    assert_eq!(f.leases(&store), Vec::<PullId>::new());
}

/// OCI-7・#5395: config の blob のトークンを外しても保持は残り、取り直して publish すると外れる（以後は manifest が守る）。
#[test]
fn oci7_5395_hold_survives_token_release_until_publish() {
    let f = Fixture::new("publish");
    let store = ImageStore::open(&f.root).expect("open");
    let mut session = store.begin_pull_generated().expect("pull");
    let id = session.id().clone();
    let token = f.lease_config(&mut session);
    assert!(matches!(
        session
            .lease_existing_blob(&f.layer.digest)
            .expect("lease layer"),
        BlobReuse::Leased(_)
    ));
    f.ensure(&session);
    session.release_leased(token).expect("release");
    assert_eq!(f.leases(&store), vec![id.clone()]);
    // publish はトークンを持つ blob だけを受けるため取り直す（リースは同じ 1 件にまとまる）。
    let _token = f.lease_config(&mut session);
    assert_eq!(f.leases(&store), vec![id]);
    let composition = ManifestComposition::new(f.config.clone(), vec![f.layer.digest.clone()])
        .expect("composition");
    session
        .publish(PullPublishRequest::new(sha_of(b"manifest"), composition))
        .expect("publish");
    assert_eq!(f.leases(&store), Vec::<PullId>::new());
}

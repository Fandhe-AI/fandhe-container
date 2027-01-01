//! crate 雛形の受け入れ基準を機械照合するテスト（TASK-157.1・#235・SUP-1・REPAIR-12）。
//!
//! 基準 1: workspace のビルド対象に含まれること。本テストは members から外れると実行されないため、登録の回帰検出は workspace 外の `make check-workspace-manifest`（`cargo metadata --no-deps` の `manifest_path` 照合。CI の rust-ci 系ジョブからも実行）が担う。
//! 基準 2: `license` が crate 直書きでなく `[workspace.package]` の継承であること。
//! マニフェストの照合は文字列一致であり、TOML の構文解析ではない（依存ゼロ方針のため）。有効な feature だけは `cargo tree` に聞く。

#[path = "../../core/tests/support/reap.rs"]
mod reap;

const CRATE_MANIFEST: &str = include_str!("../Cargo.toml");
const ROOT_MANIFEST: &str = include_str!("../../../Cargo.toml");

/// TASK-157.1: crate 名が確定名であること。
#[test]
fn task_157_1_crate_name() {
    assert_eq!(env!("CARGO_PKG_NAME"), "fandhe-container-supervisor");
}

/// TASK-157.1: 継承解決後の実効ライセンスが Apache-2.0 であること。
#[test]
fn task_157_1_effective_license_is_apache_2_0() {
    assert_eq!(env!("CARGO_PKG_LICENSE"), "Apache-2.0");
}

/// TASK-157.1: ライセンスは workspace 継承で、crate 側に直書きがないこと。
#[test]
fn task_157_1_license_is_inherited_from_workspace() {
    assert!(
        CRATE_MANIFEST.contains("license.workspace = true"),
        "crate manifest must inherit license via `license.workspace = true`"
    );
    assert!(
        !CRATE_MANIFEST.contains("license = \""),
        "crate manifest must not hardcode `license = \"...\"`"
    );
    assert!(
        ROOT_MANIFEST.contains("license = \"Apache-2.0\""),
        "root [workspace.package] must set license = \"Apache-2.0\""
    );
}

/// TASK-157.1: ルート workspace の members に含まれること。
#[test]
fn task_157_1_listed_in_workspace_members() {
    assert!(
        ROOT_MANIFEST.contains("\"crates/supervisor\""),
        "root workspace members must include \"crates/supervisor\""
    );
}

/// NET-3・SEC-1・REPAIR-3・#5838: 既定のビルドは plugin-net を呼ばない。workspace のどの crate の依存をたどっても、feature
/// `net-plugin` は有効にならず、有効にするのは試験だけで効く dev-dependency に限る（製品で有効にするのは #5839）。
#[test]
fn net3_5838_net_plugin_is_not_enabled_in_product_builds() {
    let enabled = |edges: &str| -> bool {
        let cargo = std::env::var_os("CARGO").unwrap_or_else(|| env!("CARGO").into());
        let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
        let mut tree = std::process::Command::new(cargo);
        tree.args(["tree", "--locked", "--workspace", "--prefix", "none"])
            .args(["--format", "{p} features={f}", "--edges", edges])
            .arg("--manifest-path")
            .arg(manifest);
        let out = reap::output_within(&mut tree, std::time::Duration::from_secs(60));
        let out = out.expect("cargo tree");
        assert!(out.status.success(), "{out:?}");
        let text = String::from_utf8(out.stdout).expect("utf8");
        let features: Vec<&str> = text
            .lines()
            .filter(|l| l.starts_with("fandhe-container-supervisor "))
            .map(|l| l.split_once(" features=").expect(l).1)
            .collect();
        assert!(!features.is_empty(), "{text}");
        let mut all = features.iter().flat_map(|f| f.split([',', ' ']));
        all.any(|f| f == "net-plugin")
    };
    assert!(!enabled("normal,build"));
    assert!(enabled("normal,build,dev"), "the feature was renamed");
}

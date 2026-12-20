//! cli と plugin-cri の展開の所有者の写像が、共有 fixture `crates/core/testdata/image_ownership_cases.txt` の
//! 全ケースで同じ行・同じ拒否を返すことの照合ドライバ（SEC-5・OCI-1・CORE-6・REPAIR-1・#4798）。
//!
//! 取り込み元（2 か所。grep: `image_ownership_cases`）は cli と plugin-cri の `src/lib.rs`。本番の変換が crate の中に
//! 閉じているため単体試験から呼ぶ。片方の変換だけを変えるとその crate の試験が落ちる。規則を変えるときは
//! fixture と 2 か所の変換を同じ PR で直す。
//!
//! 各ケースを 2 つの経路に通す（passwd・NSS は通さない）。
//! - `convert`: `image_ownership::extract_ownership_for`（公開 API）
//! - `identity`: 本番の展開（`ExtractInputs::into_credentials` → `resolve_id_maps` → `to_oci_map`）

use std::path::Path;

use fandhe_container_core::exec::IsolationPrivilege;
use fandhe_container_core::oci_runtime::SubordinateIdSource;
use fandhe_container_core::traits::TraitError;
use fandhe_container_oci::layer::extract::OwnershipPolicy;
use fandhe_container_oci::layer::extract_identity::ExtractIdentity;
use fandhe_container_oci::layer::idmap::IdMap;
use fandhe_container_supervisor::extract_credentials::ExtractInputs;
use fandhe_container_supervisor::id_model::RootlessIdResolution;

const CASES: &str = include_str!("../../testdata/image_ownership_cases.txt");

fn rows(m: &IdMap) -> String {
    m.lines()
        .iter()
        .map(|l| format!("{}:{}:{}", l.container_id, l.host_id, l.count))
        .collect::<Vec<_>>()
        .join(",")
}

fn lines_of(s: &str) -> String {
    if s == "-" {
        String::new()
    } else {
        s.split('|').map(|l| format!("{l}\n")).collect()
    }
}

/// 全ケースを照合する。
///
/// - `dir`: subuid / subgid を書く空の一時ディレクトリ（後始末は呼び出し元）
/// - `convert`: 各 crate の `extract_ownership_for`。引数は `(resolution, uid, gid, in_user_namespace)`
/// - `identity`: 各 crate の本番の変換。エラーは code の Debug 名で返す
pub fn run(
    dir: &Path,
    convert: impl Fn(&RootlessIdResolution, u32, u32, bool) -> Result<OwnershipPolicy, TraitError>,
    identity: impl Fn(ExtractInputs) -> Result<ExtractIdentity, String>,
) {
    let (mut singles, mut subs, mut oks, mut errs) = (0, 0, 0, 0);
    for (n, line) in CASES.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let kind = f[0];
        let want_cols = match kind {
            "single" => 4,
            "sub" => 7,
            k => panic!("line {}: unknown kind {k}", n + 1),
        };
        if f.len() != want_cols {
            panic!(
                "line {}: kind {kind} expects {want_cols} tab-separated columns, got {}: {line:?}",
                n + 1,
                f.len()
            );
        }
        let (resolution, uid, gid, want) = match kind {
            "single" => {
                singles += 1;
                (RootlessIdResolution::SingleId, f[1], f[2], f[3])
            }
            "sub" => {
                subs += 1;
                let su = dir.join(format!("subuid{n}"));
                let sg = dir.join(format!("subgid{n}"));
                std::fs::write(&su, lines_of(f[4])).unwrap();
                std::fs::write(&sg, lines_of(f[5])).unwrap();
                let owner = (f[1] != "-").then(|| f[1].to_string());
                let src = SubordinateIdSource::with_id_files(owner, &su, &sg).unwrap();
                (RootlessIdResolution::SubordinateIds(src), f[2], f[3], f[6])
            }
            k => panic!("line {}: unknown kind {k}", n + 1),
        };
        let parse = |what: &str, v: &str| -> u32 {
            v.parse()
                .unwrap_or_else(|e| panic!("line {}: invalid {what} {v:?}: {e}: {line:?}", n + 1))
        };
        let (uid, gid) = (parse("uid", uid), parse("gid", gid));
        for in_ns in [false, true] {
            let got = convert(&resolution, uid, gid, in_ns);
            let ctx = format!("line {} in_ns={in_ns}: {line}", n + 1);
            if let Some(code) = want.strip_prefix("err:") {
                let e = got.expect_err(&ctx);
                assert_eq!(format!("{:?}", e.code()), code, "{ctx}");
                continue;
            }
            let (u, g) = want
                .strip_prefix("ok:")
                .and_then(|w| w.split_once(';'))
                .unwrap_or_else(|| {
                    panic!("{ctx}: expectation must be err:<code> or ok:<uid rows>;<gid rows>")
                });
            let p = got.expect(&ctx);
            let (pu, pg) = match (&p, in_ns) {
                (OwnershipPolicy::ChownMapped { uid, gid }, false)
                | (OwnershipPolicy::ChownInUserNamespace { uid, gid }, true) => (uid, gid),
                other => panic!("{ctx}: wrong policy kind {other:?}"),
            };
            assert_eq!(
                (rows(pu), rows(pg)),
                (u.to_string(), g.to_string()),
                "{ctx}"
            );
        }
        let (privilege, source) = match resolution {
            RootlessIdResolution::SingleId => (IsolationPrivilege::RootlessSingleId, None),
            RootlessIdResolution::SubordinateIds(s) => {
                (IsolationPrivilege::RootlessSubordinateIds, Some(s))
            }
        };
        let got = identity(ExtractInputs {
            privilege,
            source,
            euid: uid,
            egid: gid,
        });
        let got = match got {
            Err(code) => format!("err:{code}"),
            // 1 対 1 は写像を作らず、コンテナの 0 の写像先だけを持つ。
            Ok(ExtractIdentity::RootlessSingleId { uid, gid }) if kind == "single" => {
                format!("ok:0:{uid}:1;0:{gid}:1")
            }
            Ok(ExtractIdentity::RootlessSubordinateIds { uid, gid }) if kind == "sub" => {
                format!("ok:{};{}", rows(&uid), rows(&gid))
            }
            Ok(other) => panic!("line {}: wrong identity {other:?}: {line}", n + 1),
        };
        assert_eq!(got, want, "line {} production path: {line}", n + 1);
        if want.starts_with("ok:") {
            oks += 1
        } else {
            errs += 1
        }
    }
    // 0 件・偏りで通ることを防ぐ。
    assert!(
        singles >= 3 && subs >= 26 && oks >= 11 && errs >= 18,
        "{singles} {subs} {oks} {errs}"
    );
}

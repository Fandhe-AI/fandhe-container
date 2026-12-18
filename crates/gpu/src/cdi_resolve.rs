//! CDI の完全修飾名（`vendor/class=name`）を spec ディレクトリから解決する（GPU-1・CRI-2・TASK-126）。
//!
//! 走査の規則は上流（cncf-tags/container-device-interface v1.1.1 の `pkg/cdi/spec-dirs.go`・`cache.go`）に合わせる:
//! ディレクトリは非再帰で `.json`・`.yaml` だけを読み、読めない・不正な spec は飛ばし、後ろのディレクトリほど優先する。
//! 上流より厳しくする点（fail-closed）:
//! - ディレクトリと全祖先は root 所有（祖先は sticky なら group / other 書き込みを許す）で、ディレクトリ自身は
//!   group / other が書けないこと。満たさなければ `PermissionDenied`。判定は `cdi_apply::hooks` の `dir_is_safe` と
//!   同じで、信頼する所有者は root だけ（spec の書き手は root と同格）
//! - spec ファイルは symlink でない root 所有の通常ファイルで、group / other が書けないものだけを読む（他は飛ばす）
//!
//! どの優先度でも同じ名前を 2 つの spec が持てば、その名前は `InvalidArgument` で拒否する（上流と同じ）。
//!
//! 呼び出し元は supervisor の `cdi_start`。unix 限定（CDI は Linux のコンテナ向け）。

use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::cdi_edits::{
    AggregatedEdits, CdiDeviceRequest, aggregate_container_edits_across_specs,
    validate_request_limits,
};
use crate::cdi_paths::{PathLayouts, normalize_cdi_spec_paths};
use crate::cdi_spec::{
    CdiSpec, CdiSpecError, CdiSpecErrorCode, CdiSpecReadRecorder, NoopRecorder,
    is_valid_device_name, is_valid_kind, read_cdi_spec_file_with_recorder,
};

/// 既定の spec ディレクトリ（上流の `DefaultSpecDirs` と同じ順。後ろほど優先）。
pub const CDI_DEFAULT_SPEC_DIRS: [&str; 2] = ["/etc/cdi", "/var/run/cdi"];

/// 1 つのディレクトリで見るエントリ数の上限。超えたら `ResourceExhausted`。
pub const CDI_RESOLVE_MAX_DIR_ENTRIES: usize = 1024;

/// 解決結果。spec は要求に使われたものだけを 1 回ずつ持つ。
#[derive(Debug)]
pub struct ResolvedCdiDevices {
    specs: Vec<CdiSpec>,
    /// (specs の添字, デバイス名)。要求順。
    picks: Vec<(usize, String)>,
}

impl ResolvedCdiDevices {
    /// 解決した spec のパスを usr-merge で正規化する（`cdi_paths::normalize_cdi_spec_paths`。GPU-1）。
    ///
    /// [`Self::aggregate`] の前に呼ぶ（重複の畳み込みと衝突の検出を正規化後のパスで働かせる）。
    pub fn normalize_paths(&mut self, layouts: &PathLayouts) {
        for spec in &mut self.specs {
            normalize_cdi_spec_paths(spec, layouts);
        }
    }

    /// 要求順に edits を集計する（`cdi_edits::aggregate_container_edits_across_specs`）。
    pub fn aggregate(&self) -> Result<AggregatedEdits, CdiSpecError> {
        let mut requests = Vec::with_capacity(self.picks.len());
        for (i, name) in &self.picks {
            let spec = self.specs.get(*i).ok_or_else(|| {
                err(
                    CdiSpecErrorCode::Internal,
                    "resolved CDI spec index is out of range",
                )
            })?;
            requests.push(CdiDeviceRequest::new(spec, name));
        }
        aggregate_container_edits_across_specs(&requests)
    }
}

/// 既定のディレクトリ（[`CDI_DEFAULT_SPEC_DIRS`]）から完全修飾名を解決する。
///
/// - エラー: 名前の形式が不正なら `InvalidArgument`、件数・長さの超過は `ResourceExhausted`（どちらも走査の前）、
///   ディレクトリが信頼できなければ `PermissionDenied`、どの spec にも無ければ `NotFound`
/// - `message` は固定文言で、名前もパスも含めない（CRI など外部の入力をそのまま返さない）
pub fn resolve_cdi_devices(qualified_names: &[&str]) -> Result<ResolvedCdiDevices, CdiSpecError> {
    resolve_cdi_devices_with_recorder(qualified_names, &NoopRecorder)
}

/// [`resolve_cdi_devices`] に計測（REPAIR-4）を付けたもの。読んだ spec ファイルごとに結果とレイテンシを記録する
/// （飛ばした spec の理由もここで見える。パスは記録しない）。
pub fn resolve_cdi_devices_with_recorder(
    qualified_names: &[&str],
    recorder: &dyn CdiSpecReadRecorder,
) -> Result<ResolvedCdiDevices, CdiSpecError> {
    let dirs = CDI_DEFAULT_SPEC_DIRS.map(Path::new);
    resolve_in(&dirs, qualified_names, 0, recorder)
}

/// `trusted_uid` は root 以外に信頼する所有者（製品は 0。試験は自 UID を渡す）。
fn resolve_in(
    dirs: &[&Path],
    names: &[&str],
    trusted_uid: u32,
    recorder: &dyn CdiSpecReadRecorder,
) -> Result<ResolvedCdiDevices, CdiSpecError> {
    validate_request_limits(names.len(), names.iter().copied())?;
    let mut wanted = Vec::with_capacity(names.len());
    for n in names {
        let (kind, dev) = n
            .split_once('=')
            .filter(|(k, d)| is_valid_kind(k) && is_valid_device_name(d))
            .ok_or_else(|| {
                err(
                    CdiSpecErrorCode::InvalidArgument,
                    "CDI device name is not a fully qualified vendor/class=name",
                )
            })?;
        wanted.push((kind, dev));
    }

    // (優先度, spec)。優先度の昇順。要求された kind の spec だけを持つ。
    let mut found: Vec<(usize, CdiSpec)> = Vec::new();
    let is_wanted = |s: &CdiSpec| wanted.iter().any(|(k, _)| *k == s.kind);
    for (prio, dir) in dirs.iter().enumerate() {
        for spec in scan_dir(dir, trusted_uid, &is_wanted, recorder)? {
            found.push((prio, spec));
        }
    }

    let mut used: Vec<usize> = Vec::new();
    let mut picks = Vec::with_capacity(wanted.len());
    for (kind, dev) in &wanted {
        let has = |s: &CdiSpec| s.kind == *kind && s.devices.iter().any(|d| d.name == *dev);
        // (優先度, found の添字)。found が優先度の昇順なので、同じ優先度は隣り合う。
        let cands: Vec<(usize, usize)> = found
            .iter()
            .enumerate()
            .filter(|(_, (_, s))| has(s))
            .map(|(i, (p, _))| (*p, i))
            .collect();
        if cands.windows(2).any(|w| matches!(w, [a, b] if a.0 == b.0)) {
            return Err(err(
                CdiSpecErrorCode::InvalidArgument,
                "CDI device is defined by more than one spec of the same priority",
            ));
        }
        let Some(&(_, idx)) = cands.last() else {
            return Err(err(
                CdiSpecErrorCode::NotFound,
                "CDI device is not found in the CDI spec directories",
            ));
        };
        let slot = match used.iter().position(|u| *u == idx) {
            Some(s) => s,
            None => {
                used.push(idx);
                used.len() - 1
            }
        };
        picks.push((slot, (*dev).to_owned()));
    }

    let mut specs: Vec<Option<CdiSpec>> = found.into_iter().map(|(_, s)| Some(s)).collect();
    let specs = used
        .iter()
        .filter_map(|i| specs.get_mut(*i).and_then(Option::take))
        .collect();
    Ok(ResolvedCdiDevices { specs, picks })
}

/// 1 つのディレクトリを検証し、`keep` を満たす spec だけを返す。無いディレクトリは空として扱う（上流と同じ）。
fn scan_dir(
    dir: &Path,
    trusted_uid: u32,
    keep: &dyn Fn(&CdiSpec) -> bool,
    recorder: &dyn CdiSpecReadRecorder,
) -> Result<Vec<CdiSpec>, CdiSpecError> {
    let real = match std::fs::canonicalize(dir) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(_) => {
            return Err(err(
                CdiSpecErrorCode::Internal,
                "failed to resolve CDI spec directory",
            ));
        }
    };
    let trusted = |uid: u32| uid == 0 || uid == trusted_uid;
    let deny = |m: &str| err(CdiSpecErrorCode::PermissionDenied, m);
    let stat = |p: &Path| {
        std::fs::symlink_metadata(p).map_err(|_| {
            err(
                CdiSpecErrorCode::Internal,
                "failed to stat CDI spec directory",
            )
        })
    };
    let meta = stat(&real)?;
    if !meta.is_dir() || !trusted(meta.uid()) || meta.mode() & 0o022 != 0 {
        return Err(deny(
            "CDI spec directory must be owned by root and not writable by others",
        ));
    }
    for anc in real.ancestors().skip(1) {
        let m = stat(anc)?;
        let sticky = m.mode() & 0o1000 != 0;
        if !m.is_dir() || !trusted(m.uid()) || (m.mode() & 0o022 != 0 && !sticky) {
            return Err(deny("CDI spec directory has an untrusted ancestor"));
        }
    }

    let read_err = || {
        err(
            CdiSpecErrorCode::Internal,
            "failed to read CDI spec directory",
        )
    };
    let mut paths = Vec::new();
    for (n, entry) in std::fs::read_dir(&real)
        .map_err(|_| read_err())?
        .enumerate()
    {
        if n >= CDI_RESOLVE_MAX_DIR_ENTRIES {
            return Err(err(
                CdiSpecErrorCode::ResourceExhausted,
                "CDI spec directory has too many entries",
            ));
        }
        paths.push(entry.map_err(|_| read_err())?.path());
    }
    paths.sort();

    let mut specs = Vec::new();
    for p in paths {
        let ext = p.extension().and_then(|e| e.to_str());
        if !matches!(ext, Some("json" | "yaml")) {
            continue;
        }
        // 親が root だけ書けるため、lstat から読むまでの間に root 以外が差し替えることはない。
        let Ok(m) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if !m.is_file() || !trusted(m.uid()) || m.mode() & 0o022 != 0 {
            continue;
        }
        if let Ok(spec) = read_cdi_spec_file_with_recorder(&p, recorder)
            && keep(&spec)
        {
            specs.push(spec);
        }
    }
    Ok(specs)
}

fn err(code: CdiSpecErrorCode, message: &str) -> CdiSpecError {
    CdiSpecError::new(code, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cdi_spec::CdiSpecReadSample;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Mutex;

    const NVIDIA: &str = "cdiVersion: '0.5.0'\nkind: nvidia.com/gpu\ndevices:\n\
        - name: '0'\n  containerEdits:\n    env: ['GPU0=on']\n\
        - name: '1'\n  containerEdits:\n    env: ['GPU1=on']\n";
    const VENDOR: &str = "cdiVersion: '0.5.0'\nkind: vendor.com/dev\ndevices:\n\
        - name: x\n  containerEdits:\n    env: ['X=on']\n";
    const BAD_NAME: &str = "CDI device name is not a fully qualified vendor/class=name";
    const NOT_FOUND: &str = "CDI device is not found in the CDI spec directories";
    const CONFLICT: &str = "CDI device is defined by more than one spec of the same priority";

    fn my_uid(root: &Path) -> u32 {
        std::fs::metadata(root).unwrap().uid()
    }

    fn chmod(p: &Path, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn spec_dir(root: &Path, name: &str, files: &[(&str, &str)]) -> PathBuf {
        let d = root.join(name);
        std::fs::create_dir(&d).unwrap();
        chmod(&d, 0o755);
        for (f, body) in files {
            std::fs::write(d.join(f), body).unwrap();
            chmod(&d.join(f), 0o644);
        }
        d
    }

    fn resolve(
        dirs: &[&Path],
        names: &[&str],
        root: &Path,
    ) -> Result<Vec<String>, (CdiSpecErrorCode, String)> {
        resolve_in(dirs, names, my_uid(root), &NoopRecorder)
            .and_then(|r| r.aggregate())
            .map(|a| a.env().iter().cloned().collect())
            .map_err(|e| (e.code(), e.message().to_owned()))
    }

    struct Rec(Mutex<Vec<Option<CdiSpecErrorCode>>>);
    impl CdiSpecReadRecorder for Rec {
        fn record(&self, s: CdiSpecReadSample) {
            self.0.lock().unwrap().push(s.error_code());
        }
    }

    /// GPU-1・CRI-2・REPAIR-4: 完全修飾名を要求順に解決し、読んだ spec ごとに計測を残す（不正な spec は飛ばす）。
    #[test]
    fn gpu1_resolves_qualified_names_in_request_order() {
        let root = crate::test_root::test_root("fandhe-cdi-resolve", "ok");
        let d = spec_dir(
            &root,
            "etc",
            &[
                ("bad.yaml", "kind: ["),
                ("nvidia.yaml", NVIDIA),
                ("note.txt", "x"),
            ],
        );
        let rec = Rec(Mutex::new(Vec::new()));
        let r = resolve_in(
            &[&d],
            &["nvidia.com/gpu=1", "nvidia.com/gpu=0"],
            my_uid(&root),
            &rec,
        )
        .unwrap();
        let env: Vec<String> = r.aggregate().unwrap().env().iter().cloned().collect();
        assert_eq!(env, ["GPU1=on", "GPU0=on"]);
        assert_eq!(
            *rec.0.lock().unwrap(),
            [Some(CdiSpecErrorCode::InvalidArgument), None]
        );
    }

    /// GPU-1・GPU-2・#5573: 集計の前の正規化は `hostPath` をホスト、`containerPath` をコンテナのレイアウトで書き換える。
    #[test]
    fn gpu2_5573_normalize_paths_uses_host_and_container_layouts() {
        use crate::cdi_paths::UsrMergeLayout;
        let root = crate::test_root::test_root("fandhe-cdi-resolve", "usr-merge");
        let spec = "cdiVersion: '0.5.0'\nkind: nvidia.com/gpu\ndevices:\n\
            - name: '0'\n  containerEdits:\n    mounts:\n\
            \x20     - {hostPath: /lib/libx.so, containerPath: /lib/libx.so, options: [ro, bind]}\n";
        let d = spec_dir(&root, "etc", &[("n.yaml", spec)]);
        let paths = |layouts: PathLayouts| {
            let mut r =
                resolve_in(&[&d], &["nvidia.com/gpu=0"], my_uid(&root), &NoopRecorder).unwrap();
            r.normalize_paths(&layouts);
            let edits = r.aggregate().unwrap();
            let m = edits.mounts().first().unwrap();
            (m.host_path.clone(), m.container_path.clone())
        };
        let (merged, split) = (UsrMergeLayout::merged(), UsrMergeLayout::split());
        assert_eq!(
            paths(PathLayouts::new(merged, split)),
            ("/usr/lib/libx.so".to_owned(), "/lib/libx.so".to_owned())
        );
        assert_eq!(
            paths(PathLayouts::new(split, merged)),
            ("/lib/libx.so".to_owned(), "/usr/lib/libx.so".to_owned())
        );
    }

    /// GPU-1: 複数の spec にまたがる要求を要求順に集計する。
    #[test]
    fn gpu1_resolves_across_specs() {
        let root = crate::test_root::test_root("fandhe-cdi-resolve", "multi");
        let d = spec_dir(&root, "etc", &[("n.yaml", NVIDIA), ("v.json", VENDOR)]);
        let env = resolve(&[&d], &["vendor.com/dev=x", "nvidia.com/gpu=0"], &root).unwrap();
        assert_eq!(env, ["X=on", "GPU0=on"]);
    }

    /// GPU-1: 後ろのディレクトリが優先し、そこに無い名前は前のディレクトリから引く。無いディレクトリは空。
    #[test]
    fn gpu1_later_directory_wins_and_falls_back() {
        let root = crate::test_root::test_root("fandhe-cdi-resolve", "prio");
        let etc = spec_dir(&root, "etc", &[("a.yaml", NVIDIA), ("v.yaml", VENDOR)]);
        let run = spec_dir(
            &root,
            "run",
            &[("a.json", &NVIDIA.replace("GPU0=on", "RUN0=on"))],
        );
        let missing = root.join("missing");
        let env = resolve(
            &[&etc, &run, &missing],
            &["nvidia.com/gpu=0", "vendor.com/dev=x"],
            &root,
        )
        .unwrap();
        assert_eq!(env, ["RUN0=on", "X=on"]);
    }

    /// GPU-1: 未知の名前は NotFound、形式の不正は InvalidArgument。message に入力を含めない。
    #[test]
    fn gpu1_rejects_unknown_and_malformed_names_with_fixed_messages() {
        let root = crate::test_root::test_root("fandhe-cdi-resolve", "unknown");
        let d = spec_dir(&root, "etc", &[("nvidia.yaml", NVIDIA)]);
        for (name, code, msg) in [
            ("nvidia.com/gpu=9", CdiSpecErrorCode::NotFound, NOT_FOUND),
            ("other.com/gpu=0", CdiSpecErrorCode::NotFound, NOT_FOUND),
            ("gpu0", CdiSpecErrorCode::InvalidArgument, BAD_NAME),
            ("nvidia.com=0", CdiSpecErrorCode::InvalidArgument, BAD_NAME),
        ] {
            assert_eq!(
                resolve(&[&d], &[name], &root),
                Err((code, msg.to_owned())),
                "{name}"
            );
        }
    }

    /// GPU-1: 同じ優先度の 2 つの spec が同じ名前を持てば、上位に 1 つしか無くても InvalidArgument（上流と同じ）。
    #[test]
    fn gpu1_rejects_same_priority_conflict_at_any_priority() {
        let root = crate::test_root::test_root("fandhe-cdi-resolve", "conflict");
        let etc = spec_dir(&root, "etc", &[("a.yaml", NVIDIA), ("b.yaml", NVIDIA)]);
        let run = spec_dir(&root, "run", &[("c.yaml", NVIDIA)]);
        let want = Err((CdiSpecErrorCode::InvalidArgument, CONFLICT.to_owned()));
        assert_eq!(resolve(&[&etc], &["nvidia.com/gpu=0"], &root), want);
        assert_eq!(resolve(&[&etc, &run], &["nvidia.com/gpu=0"], &root), want);
    }

    /// GPU-1・SEC-1: 他人が書けるディレクトリ・祖先、信頼しない所有者は PermissionDenied。sticky の祖先は許す。
    #[test]
    fn gpu1_rejects_untrusted_directory_and_ancestor() {
        let root = crate::test_root::test_root("fandhe-cdi-resolve", "perm");
        let mid = root.join("mid");
        std::fs::create_dir(&mid).unwrap();
        let d = spec_dir(&mid, "etc", &[("nvidia.yaml", NVIDIA)]);
        let dir_msg = "CDI spec directory must be owned by root and not writable by others";
        let anc_msg = "CDI spec directory has an untrusted ancestor";
        let denied = |m: &str| Err((CdiSpecErrorCode::PermissionDenied, m.to_owned()));
        chmod(&mid, 0o755);
        chmod(&d, 0o777);
        assert_eq!(
            resolve(&[&d], &["nvidia.com/gpu=0"], &root),
            denied(dir_msg)
        );
        chmod(&d, 0o755);
        chmod(&mid, 0o777);
        assert_eq!(
            resolve(&[&d], &["nvidia.com/gpu=0"], &root),
            denied(anc_msg)
        );
        chmod(&mid, 0o1777);
        assert_eq!(
            resolve(&[&d], &["nvidia.com/gpu=0"], &root),
            Ok(vec!["GPU0=on".to_owned()])
        );
        chmod(&mid, 0o755);
        if my_uid(&root) != 0 {
            // 製品の既定（root だけを信頼）では自 UID のディレクトリを拒否する。
            let e = resolve_in(&[&d], &["nvidia.com/gpu=0"], 0, &NoopRecorder).unwrap_err();
            assert_eq!(
                (e.code(), e.message()),
                (CdiSpecErrorCode::PermissionDenied, dir_msg)
            );
        }
    }

    /// GPU-1: 他人が書ける spec ファイル・symlink の spec は読まない（見つからない扱い）。
    #[test]
    fn gpu1_skips_writable_or_symlinked_spec_files() {
        let root = crate::test_root::test_root("fandhe-cdi-resolve", "files");
        let d = spec_dir(&root, "etc", &[("w.yaml", NVIDIA)]);
        chmod(&d.join("w.yaml"), 0o666);
        let outside = root.join("outside.yaml");
        std::fs::write(&outside, NVIDIA).unwrap();
        std::os::unix::fs::symlink(&outside, d.join("l.yaml")).unwrap();
        let got = resolve(&[&d], &["nvidia.com/gpu=0"], &root);
        assert_eq!(got, Err((CdiSpecErrorCode::NotFound, NOT_FOUND.to_owned())));
    }

    /// GPU-1: ディレクトリのエントリが上限を超えれば ResourceExhausted。
    #[test]
    fn gpu1_rejects_too_many_directory_entries() {
        let root = crate::test_root::test_root("fandhe-cdi-resolve", "many");
        let d = spec_dir(&root, "etc", &[]);
        for i in 0..=CDI_RESOLVE_MAX_DIR_ENTRIES {
            std::fs::write(d.join(format!("{i}.txt")), "").unwrap();
        }
        let got = resolve(&[&d], &["nvidia.com/gpu=0"], &root);
        let msg = "CDI spec directory has too many entries";
        assert_eq!(
            got,
            Err((CdiSpecErrorCode::ResourceExhausted, msg.to_owned()))
        );
    }
}

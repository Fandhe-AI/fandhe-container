//! `systemd-run` の探索と信頼判定（CORE-3・PLUG-11・NET-7・CLI-1）。
//!
//! supervisor の `start` の事前検査と CLI の `doctor` が同じ基準で判定するための Linux 専用の共通部（REPAIR-1）。
//! core に置くのは、supervisor を呼べない plugin-net からも使うため（DNS ヘルパーの起動。#5837）。
//!
//! # 探索と信頼の基準
//! - 探索先は固定候補だけで `PATH` は探さない。PLUG-11 は `PATH` 探索の opt-in に「発見ごとの警告」を求めるが、`start` の
//!   stderr は「失敗時に 1 行の JSON」という契約で成功時に警告を混ぜられない。信頼の基準は場所に依らず
//!   同じなので、`PATH` を探しても通るものは増えない。
//! - 所有者・モードの判定は PLUG-11 と同じ関数（`plugin_trust::check_owner_and_mode`）を呼ぶ。所有者は root か実効 UID、
//!   group / other 書き込み不可、sticky でも例外にしない。symlink は `canonicalize` した実体で判定し、実体の祖先ディレクトリも
//!   同じ基準で確かめる。実体は実行ビットのある通常ファイルとする。
//! - `start` と `doctor` は実効 UID 所有を許すが権限の境界は増えない: rootful は `start` が先に拒否するため euid は 0 でなく、CLI・supervisor・
//!   systemd-run は同じ uid で動き、同じ uid の書き手はもともと CLI 自身も差し替えられる。
//! - 利用者より強い権限（capability）を持つ呼び出し元には上の理由が当てはまらない。`euid` に 0 を渡し、root 所有だけを
//!   許すこと（SEC-1。`plugin_trust::TrustedOwners::RootOnly` と同じ基準）。
//! - ハッシュの許可一覧は適用しない（systemd-run は配布物の一部でハッシュを固定できない）。
//! - 検証から exec までの TOCTOU は、信頼できる所有者だけが書ける場所に限ることで抑える。fd 経由の検証は
//!   特権ランチャー（#1719）の責務とする。
//!
//! # 既知の限界（NixOS）
//! マルチユーザー構成の Nix では `/run/current-system/sw/bin/systemd-run` の実体が `/nix/store/...` にあり、`/nix/store` は
//! 通常 `root:nixbld 1775`（group 書き込み可・sticky）である。上の基準では祖先の検査で拒否される。この点は実機で確かめて
//! いない。sticky 付きの祖先を例外にするかは PLUG-11 の文言に関わるオーナー判断であり、ここでは例外を作らない（安全側）。

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::plugin_trust::{PluginTrustErrorKind, check_owner_and_mode};

/// systemd-run の固定の探索先。先頭 4 つは supervisor へ渡す固定 `PATH` と同じ順序（呼び出し元の `PATH` を
/// 信頼の根拠にしない方針と揃える）、末尾は NixOS の system profile。
pub const SYSTEMD_RUN_DIRS: [&str; 5] = [
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/run/current-system/sw/bin",
];

/// 固定候補に置く systemd-run の実行ファイル名。
pub const SYSTEMD_RUN_NAME: &str = "systemd-run";

/// 固定候補の絶対パス（本番）。
pub fn systemd_run_candidates() -> Vec<PathBuf> {
    SYSTEMD_RUN_DIRS
        .iter()
        .map(|d| Path::new(d).join(SYSTEMD_RUN_NAME))
        .collect()
}

/// systemd-run を採用できない理由（`ancestor` は実体ではなく祖先ディレクトリが原因であることを表す）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemdRunRejection {
    /// どの候補も存在しない（`canonicalize` できない）。
    NotFound,
    /// メタデータを読めない。
    Unreadable,
    /// 実体（祖先なら祖先）が通常ファイル（ディレクトリ）でない。
    NotRegularFile,
    /// 実体に実行ビットが無い。
    NoExecuteBit,
    /// 所有者が root でも実効 UID でもない。
    UntrustedOwner { ancestor: bool },
    /// group または other に書き込みビットがある。
    GroupOrOtherWritable { ancestor: bool },
}

fn map_trust(kind: PluginTrustErrorKind, ancestor: bool) -> SystemdRunRejection {
    match kind {
        PluginTrustErrorKind::UntrustedOwner => SystemdRunRejection::UntrustedOwner { ancestor },
        _ => SystemdRunRejection::GroupOrOtherWritable { ancestor },
    }
}

/// 固定候補から systemd-run の実体を決める（`PATH` 探索をしない）。
///
/// 最初に `canonicalize` できた候補（usrmerge の `/bin -> usr/bin` を解く）について、実体の種別・実行ビット・所有者・モードと、
/// `ancestor_floor` 以下の祖先ディレクトリの種別・所有者・モードを確かめる。本番は `ancestor_floor = "/"`。
/// 試験は一時ディレクトリを floor にして成功経路を確かめる。
/// `euid` は root のほかに許す所有者で、利用者より強い権限を持つ呼び出し元は 0 を渡す（module doc を参照）。
pub fn resolve_systemd_run(
    candidates: &[&Path],
    euid: u32,
    ancestor_floor: &Path,
) -> Result<PathBuf, SystemdRunRejection> {
    let real = candidates
        .iter()
        .find_map(|c| std::fs::canonicalize(c).ok())
        .ok_or(SystemdRunRejection::NotFound)?;
    let meta = std::fs::metadata(&real).map_err(|_| SystemdRunRejection::Unreadable)?;
    if !meta.is_file() {
        return Err(SystemdRunRejection::NotRegularFile);
    }
    if meta.mode() & 0o111 == 0 {
        return Err(SystemdRunRejection::NoExecuteBit);
    }
    check_owner_and_mode(meta.uid(), meta.mode(), euid).map_err(|k| map_trust(k, false))?;
    for dir in real.ancestors().skip(1) {
        if !dir.starts_with(ancestor_floor) {
            break;
        }
        let m = std::fs::metadata(dir).map_err(|_| SystemdRunRejection::Unreadable)?;
        if !m.is_dir() {
            return Err(SystemdRunRejection::NotRegularFile);
        }
        check_owner_and_mode(m.uid(), m.mode(), euid).map_err(|k| map_trust(k, true))?;
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;
    use std::os::unix::fs::PermissionsExt;

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod");
    }

    fn self_uid() -> u32 {
        std::fs::metadata("/proc/self").expect("meta").uid()
    }

    /// CORE-3: 固定候補の並び。`PATH` 由来の要素は無く、末尾が NixOS の system profile。
    #[test]
    fn core3_candidates_are_fixed() {
        let got: Vec<String> = systemd_run_candidates()
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(
            got,
            [
                "/usr/sbin/systemd-run",
                "/usr/bin/systemd-run",
                "/sbin/systemd-run",
                "/bin/systemd-run",
                "/run/current-system/sw/bin/systemd-run"
            ]
        );
    }

    /// CLI-1・PLUG-11: 解決の各分岐。実効 UID 所有は通り、他人所有・書き込み可・sticky 付き祖先・非通常ファイル・
    /// 実行ビット無しは理由つきで拒否し、symlink 経由なら実体のパスを返す。
    #[test]
    fn cli1_plug11_systemd_run_resolution() {
        let tmp = TestTempDir::new("sdrun-res").expect("tempdir");
        let me = self_uid();
        let floor = tmp.path().to_path_buf();
        let bin = floor.join("bin");
        std::fs::create_dir_all(&bin).expect("mkdir");
        set_mode(&bin, 0o755);
        let exe = bin.join("systemd-run");

        let missing = bin.join("nope");
        assert_eq!(
            resolve_systemd_run(&[missing.as_path()], me, &floor),
            Err(SystemdRunRejection::NotFound)
        );

        std::fs::write(&exe, b"#!/bin/sh\n").expect("write");
        for (mode, want) in [
            (
                0o775,
                SystemdRunRejection::GroupOrOtherWritable { ancestor: false },
            ),
            (
                0o757,
                SystemdRunRejection::GroupOrOtherWritable { ancestor: false },
            ),
            (0o644, SystemdRunRejection::NoExecuteBit),
        ] {
            set_mode(&exe, mode);
            assert_eq!(
                resolve_systemd_run(&[exe.as_path()], me, &floor),
                Err(want),
                "mode {mode:o}"
            );
        }
        set_mode(&exe, 0o755);
        // 実効 UID 所有は通る。root でも実効 UID でもない所有者（me+1 が実効 UID だと見なした場合）は拒否する。
        assert_eq!(
            resolve_systemd_run(&[exe.as_path()], me, &floor).as_deref(),
            Ok(exe.as_path())
        );
        if me != 0 {
            assert_eq!(
                resolve_systemd_run(&[exe.as_path()], me.wrapping_add(1), &floor),
                Err(SystemdRunRejection::UntrustedOwner { ancestor: false })
            );
        }
        assert_eq!(
            resolve_systemd_run(&[bin.as_path()], me, &floor),
            Err(SystemdRunRejection::NotRegularFile)
        );
        assert_eq!(
            resolve_systemd_run(&[missing.as_path(), exe.as_path()], me, &floor).as_deref(),
            Ok(exe.as_path())
        );
        // 祖先ディレクトリが group 書き込み可なら ancestor 付きで拒否する。
        set_mode(&bin, 0o775);
        assert_eq!(
            resolve_systemd_run(&[exe.as_path()], me, &floor),
            Err(SystemdRunRejection::GroupOrOtherWritable { ancestor: true })
        );
        // sticky 付きでも例外にしない（PLUG-11）。
        set_mode(&bin, 0o1777);
        assert_eq!(
            resolve_systemd_run(&[exe.as_path()], me, &floor),
            Err(SystemdRunRejection::GroupOrOtherWritable { ancestor: true })
        );
        set_mode(&bin, 0o755);
        // symlink 経由の候補は実体のパスを返す。
        let link_dir = floor.join("link");
        std::os::unix::fs::symlink(&bin, &link_dir).expect("symlink");
        let via = link_dir.join("systemd-run");
        assert_eq!(
            resolve_systemd_run(&[via.as_path()], me, &floor).as_deref(),
            Ok(exe.as_path())
        );
    }

    /// PLUG-11: 拒否が重なったときに返す理由の順序と、候補の先勝ち・祖先の検査範囲。
    #[test]
    fn plug11_systemd_run_rejection_precedence() {
        let tmp = TestTempDir::new("sdrun-prec").expect("tempdir");
        let me = self_uid();
        let floor = tmp.path().to_path_buf();
        let bin = floor.join("bin");
        std::fs::create_dir(&bin).expect("mkdir");
        set_mode(&bin, 0o755);
        let bad = bin.join("bad");
        let good = bin.join("good");
        for p in [&bad, &good] {
            std::fs::write(p, b"#!/bin/sh\n").expect("write");
            set_mode(p, 0o755);
        }

        // 実行ビット無しは、書き込み可より先に返す。
        set_mode(&bad, 0o666);
        assert_eq!(
            resolve_systemd_run(&[bad.as_path()], me, &floor),
            Err(SystemdRunRejection::NoExecuteBit)
        );
        // 実行ビット無しは、所有者の不正より先に返す。
        set_mode(&bad, 0o644);
        assert_eq!(
            resolve_systemd_run(&[bad.as_path()], me.wrapping_add(1), &floor),
            Err(SystemdRunRejection::NoExecuteBit)
        );
        // 実体の不正は、祖先の不正より先に返す。
        set_mode(&bad, 0o775);
        set_mode(&bin, 0o775);
        assert_eq!(
            resolve_systemd_run(&[bad.as_path()], me, &floor),
            Err(SystemdRunRejection::GroupOrOtherWritable { ancestor: false })
        );
        set_mode(&bin, 0o755);
        // `euid` に 0 を渡すと、利用者の所有は拒否する（root 所有だけを許す）。
        if me != 0 {
            assert_eq!(
                resolve_systemd_run(&[good.as_path()], 0, &floor),
                Err(SystemdRunRejection::UntrustedOwner { ancestor: false })
            );
        }
        // 最初に在った候補が信頼できなければ、次の候補へ進まずに拒否する。
        set_mode(&bad, 0o775);
        assert_eq!(
            resolve_systemd_run(&[bad.as_path(), good.as_path()], me, &floor),
            Err(SystemdRunRejection::GroupOrOtherWritable { ancestor: false })
        );
        // 祖先の検査は floor 自身を含み、floor より上は見ない。
        set_mode(&floor, 0o777);
        assert_eq!(
            resolve_systemd_run(&[good.as_path()], me, &floor),
            Err(SystemdRunRejection::GroupOrOtherWritable { ancestor: true })
        );
        assert_eq!(
            resolve_systemd_run(&[good.as_path()], me, &bin).as_deref(),
            Ok(good.as_path())
        );
        set_mode(&floor, 0o700);
    }

    /// PLUG-11: 祖先の所有者の不正は `ancestor` 付きで返す（他人所有の祖先は root 無しに作れないため写像で確かめる）。
    #[test]
    fn plug11_systemd_run_untrusted_ancestor_owner() {
        assert_eq!(
            map_trust(PluginTrustErrorKind::UntrustedOwner, true),
            SystemdRunRejection::UntrustedOwner { ancestor: true }
        );
    }
}

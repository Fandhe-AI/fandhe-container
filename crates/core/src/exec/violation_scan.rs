//! 違反理由の一覧とソースの突き合わせ（単体テスト専用。SEC-4・SUP-6・SEC-1・REPAIR-12）。
//!
//! # 役割
//!
//! 監査ログへ届く経路ごとの違反理由の一覧（exec の子の `process::EXEC_CHILD_VIOLATIONS`・exec の worker の
//! `ViolationReason::EXEC_WORKER_REASONS`）が、その経路のソースが実際に作る理由と一致することを固定する。
//! 一覧の足し忘れは「違反を拒否したのに記録されない」（SEC-4 違反）につながるため、ソースから
//! `ViolationReason::<名前>` を抽出して機械的に照合する。`#[cfg(test)]` の下だけでコンパイルする。
//!
//! # worker の経路（`EXEC_WORKER_REASONS`）
//!
//! supervisor の `exec::run_command` が `spawn_exec_worker` で fork する worker（対象の特定・cgroup 参加・制限の準備と
//! 再適用・コマンド環境・コマンドの fork。走査するソースは `WORKER_PATH_SOURCES`）の違反は、`err` 行で親へ運ばれ、
//! 親が層 `exec_target` / `mount` に 1 件ずつ記録する。exec の子（fork 後・`execve` 前。
//! `process.rs`・`interpreter.rs`・`sealed_copy.rs`）の違反は `ok` 行の `SetupFailed` で運ばれ、層 `entrypoint` に記録される
//! （`EXEC_CHILD_VIOLATIONS`）。照合の限界: worker が別ファイルの違反生成ヘルパを呼ぶようになったら、そのファイルを
//! 照合対象に加えること（`rootfs.rs`・`inject.rs`・`tmpfs.rs` は launch の経路の違反を多数作るため `exec/` 全体は
//! 走査しない）。bundle の rootfs の固定（`RootfsDir::pin`。`launch.rs`）は、`open_dir_beneath` の違反のうち
//! `rootfs changed after validation` に写る 2 理由（`path_symlink_or_not_directory`・`path_missing`）だけを `RootfsPinError` で運び、
//! supervisor の `load_exec_bundle` が目印つきの `TraitError` にして `err` 行へ載せる。`launch.rs` は pin 以外のコードも
//! 含むため、そこに `ViolationReason::` を足すと照合に混ざる（足すなら一覧との関係を決めること）。start の経路は
//! launch.rs ではなく `oci_runtime/start.rs` の `pin_rootfs_audited` が `RootfsPinError::violation` を launcher の拒否の記録先へ記録する。
//!
//! # overlay の組み立て（`ROOTFS_OVERLAY_REASONS`）
//!
//! `overlay_rootfs.rs` の拒否は launch の子の状態 pipe で親へ運ばれ、理由つきだけが記録される。本体に
//! 理由なしの拒否（`ExecError::new(`・`ErrorCode::`）が無いことと、名指す理由が一覧と一致することを照合する（OCI-2・#5395）。

use std::collections::BTreeSet;

use super::ViolationReason;

/// `ViolationReason::<Name>` の `Name` を集めた集合（経路のソースからの違反理由の抽出）。
///
/// `mod tests` 以降・コメント行・`EXEC_CHILD_VIOLATIONS` 自身の定義は数えない。拾いすぎは「失敗して判断を
/// 迫る」側に倒れるため許容する。
pub(super) fn violation_names(src: &str) -> BTreeSet<String> {
    let kept = code_body(src);
    const PREFIX: &str = "ViolationReason::";
    kept.match_indices(PREFIX)
        .filter_map(|(at, _)| {
            let rest = kept.get(at + PREFIX.len()..)?;
            let name: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

/// 照合に使う本体（`mod tests` 以降・コメント行・`EXEC_CHILD_VIOLATIONS` の定義を除く）。
fn code_body(src: &str) -> String {
    let body = src
        .split("\n#[cfg(test)]\nmod tests {")
        .next()
        .unwrap_or(src);
    let mut kept = String::new();
    let mut in_list = false;
    for line in body.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("pub(super) const EXEC_CHILD_VIOLATIONS") {
            in_list = true;
        }
        if in_list {
            if trimmed.starts_with("];") {
                in_list = false;
            }
            continue;
        }
        if trimmed.starts_with("//") {
            continue;
        }
        kept.push_str(line);
        kept.push('\n');
    }
    kept
}

/// 抽出した名前と一覧の差分 `(missing, stale)`。`missing` はコードにあって一覧に無い名前、`stale` は逆。
pub(super) fn violation_list_gaps(
    found: &BTreeSet<String>,
    list: &[ViolationReason],
) -> (Vec<String>, Vec<String>) {
    let listed: BTreeSet<String> = list.iter().map(|r| format!("{r:?}")).collect();
    (
        found.difference(&listed).cloned().collect(),
        listed.difference(found).cloned().collect(),
    )
}

/// worker の経路のソース（ファイル名と内容）。モジュール doc「worker の経路」の一覧と同じ。
const WORKER_PATH_SOURCES: [(&str, &str); 12] = [
    ("setns.rs", include_str!("setns.rs")),
    ("cgroup_join.rs", include_str!("cgroup_join.rs")),
    ("reapply.rs", include_str!("reapply.rs")),
    ("landlock.rs", include_str!("landlock.rs")),
    ("rlimits.rs", include_str!("rlimits.rs")),
    ("capabilities.rs", include_str!("capabilities.rs")),
    ("no_new_privs.rs", include_str!("no_new_privs.rs")),
    ("seccomp.rs", include_str!("seccomp.rs")),
    ("entrypoint_mode.rs", include_str!("entrypoint_mode.rs")),
    ("container_env.rs", include_str!("container_env.rs")),
    ("exec_command.rs", include_str!("exec_command.rs")),
    // bundle の rootfs の固定（`RootfsDir::pin`）。`rootfs changed after validation` の 2 理由を運ぶ。
    ("launch.rs", include_str!("../oci_runtime/launch.rs")),
];

/// SEC-4・SUP-6・SEC-1・REPAIR-12: worker の経路のソースが作る違反理由と `EXEC_WORKER_REASONS` が一致し、
/// その全理由が監査イベントに写る（記録される）。`execve` 前の子の経路（`EXEC_CHILD_VIOLATIONS`）とは
/// 交わらない（同じ違反が `err` 行と `ok` 行の両方で運ばれて二重に記録されることはない）。
#[test]
fn sec4_sup6_exec_worker_reasons_match_worker_path_sources() {
    let mut found = BTreeSet::new();
    for (name, src) in WORKER_PATH_SOURCES {
        let names = violation_names(src);
        if name == "setns.rs" || name == "cgroup_join.rs" || name == "reapply.rs" {
            assert!(!names.is_empty(), "{name} must produce worker violations");
        }
        found.extend(names);
    }
    let (missing, stale) = violation_list_gaps(&found, &ViolationReason::EXEC_WORKER_REASONS);
    assert!(
        missing.is_empty(),
        "worker-path violations missing from EXEC_WORKER_REASONS: {missing:?}"
    );
    assert!(
        stale.is_empty(),
        "EXEC_WORKER_REASONS entries not produced by worker-path sources: {stale:?}"
    );
    assert_eq!(found.len(), 18);
    // launch.rs が作る理由は pin の 2 理由だけ（他の理由を足すと一覧との照合に混ざる）。
    assert_eq!(
        violation_names(include_str!("../oci_runtime/launch.rs")),
        BTreeSet::from([
            "PathMissing".to_owned(),
            "PathSymlinkOrNotDirectory".to_owned()
        ])
    );
    for r in ViolationReason::EXEC_WORKER_REASONS {
        assert!(
            r.exec_worker_audit_event().is_some(),
            "{r:?} is not audited"
        );
        assert!(
            !super::process::exec_child_violation_reasons().contains(&r),
            "{r:?} is carried by both the err and ok lines"
        );
    }
}

/// worker の経路の照合が実際に失敗を報告する根拠: `rootfs_is_host_root` を一覧から外すと `missing` に出る（SEC-4）。
#[test]
fn sec4_sup6_exec_worker_scan_detects_omission() {
    let found = violation_names(include_str!("reapply.rs"));
    assert!(found.contains("RootfsIsHostRoot"), "{found:?}");
    let (missing, stale) = violation_list_gaps(&found, &ViolationReason::EXEC_TARGET_REASONS);
    assert_eq!(missing, ["RootfsIsHostRoot"]);
    assert!(!stale.is_empty());
}

/// 理由なしの拒否の書き方（コードを直に決める）。overlay の組み立ての本体に現れてはならない。
const REASONLESS_REJECTIONS: [&str; 2] = ["ExecError::new(", "ErrorCode::"];

/// overlay の本体の理由なしの拒否（`REASONLESS_REJECTIONS` の現れ）を返す。
fn reasonless_rejections(src: &str) -> Vec<&'static str> {
    let body = code_body(src);
    REASONLESS_REJECTIONS
        .into_iter()
        .filter(|pat| body.contains(pat))
        .collect()
}

/// OCI-2・SEC-4・#5395: overlay の組み立ての拒否は全部理由つき（親の監査へ届く）。本体に理由なしの拒否が無く、
/// 本体が名指す理由は `ROOTFS_OVERLAY_REASONS` と一致する（パスの検証・固定の理由は `rootfs.rs` 側が作る）。
#[test]
fn sec4_5395_overlay_rootfs_rejections_all_carry_reasons() {
    let src = include_str!("overlay_rootfs.rs");
    assert_eq!(reasonless_rejections(src), Vec::<&str>::new());
    let (missing, stale) = violation_list_gaps(
        &violation_names(src),
        &ViolationReason::ROOTFS_OVERLAY_REASONS,
    );
    assert_eq!(
        (missing, stale),
        (Vec::<String>::new(), Vec::<String>::new())
    );
}

/// 上の照合が理由なしの拒否を検出する根拠（合成ソース。コメントと試験の中は数えない）。
#[test]
fn sec4_5395_overlay_rootfs_scan_detects_reasonless_rejection() {
    let bad = "fn f() -> ExecError {\n    ExecError::new(ErrorCode::FailedPrecondition, STAGE, \"x\")\n}\n";
    assert_eq!(
        reasonless_rejections(bad),
        ["ExecError::new(", "ErrorCode::"]
    );
    let ok =
        "// ExecError::new(\nfn f() {}\n#[cfg(test)]\nmod tests {\n    ErrorCode::Internal\n}\n";
    assert_eq!(reasonless_rejections(ok), Vec::<&str>::new());
}

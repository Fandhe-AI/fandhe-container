//! 実行ユーザーの判定と、`systemd-run` の探索と信頼判定の再エクスポート（CORE-3・CORE-4・PLUG-11・CLI-1・#2133）。
//!
//! [`crate::start_client`]（`start` の事前検査。CLI の `start` と plugin-cri の `start` が共有）と、CLI の `doctor`
//! （CORE-3 の前提の診断）から使われる Linux 専用の共通部（REPAIR-1）。`systemd-run` の探索と信頼の基準・既知の限界
//! （NixOS）は `fandhe_container_core::systemd_run` の module doc にある。
//! user マネージャへの到達検査は [`crate::user_scope`]（ベンチと共有）にある。

use crate::privilege::{MAX_STATUS_BYTES, parse_proc_status};

pub use fandhe_container_core::systemd_run::{
    SYSTEMD_RUN_DIRS, SYSTEMD_RUN_NAME, SystemdRunRejection, resolve_systemd_run,
    systemd_run_candidates,
};

/// 実行ユーザーの判定結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identity {
    /// real / effective / saved / fs の uid がすべて 0 でない。値は実効 UID。
    Rootless { euid: u32 },
    /// uid のどれかが 0（SEC-5。rootful は未対応）。
    Rootful,
    /// `/proc/self/status` を解釈できない。
    Unreadable,
}

/// `/proc/self/status` の本文から実行ユーザーを判定する（純関数。supervisor の `privilege_for_status` と同じ基準）。
pub fn identity_from_status(status_text: &str) -> Identity {
    let Ok(snapshot) = parse_proc_status(status_text) else {
        return Identity::Unreadable;
    };
    let uid = snapshot.uid;
    if [uid.real, uid.effective, uid.saved, uid.fs].contains(&0) {
        Identity::Rootful
    } else {
        Identity::Rootless {
            euid: uid.effective,
        }
    }
}

/// `/proc/self/status` を上限つきで読む（読めなければ `None`）。
pub fn read_self_status() -> Option<String> {
    use std::io::Read;
    let file = std::fs::File::open("/proc/self/status").ok()?;
    let mut text = String::new();
    file.take(MAX_STATUS_BYTES as u64 + 1)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-5: uid のどれかが 0 なら Rootful、全部非 0 なら実効 UID、壊れた入力は Unreadable。
    #[test]
    fn sec5_identity_from_status() {
        let status = |uid: &str| {
            format!(
                "Name:\tx\nUid:\t{uid}\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\nNoNewPrivs:\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
            )
        };
        assert_eq!(
            identity_from_status(&status("1000\t1001\t1002\t1003")),
            Identity::Rootless { euid: 1001 }
        );
        assert_eq!(
            identity_from_status(&status("1000\t1000\t0\t1000")),
            Identity::Rootful
        );
        assert_eq!(identity_from_status("garbage"), Identity::Unreadable);
    }
}

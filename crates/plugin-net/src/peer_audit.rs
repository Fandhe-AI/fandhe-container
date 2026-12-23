//! peer 認証の拒否イベントを、socket のパスを除いて出すための受け手（PLUG-12・SEC-4）。

use std::path::Path;

use fandhe_container_plugin::{JsonLinesPeerAuthObserver, PeerAuthObserver, PeerAuthRejection};

/// 拒否イベントをパス抜きの JSON Lines としてメモリへ積む受け手。
///
/// 欄・上限・集約は [`JsonLinesPeerAuthObserver`] と同じで、`socket_path` の欄だけが無い。I/O はしないため、
/// 呼び出し側が [`drain_lines`](Self::drain_lines) で取り出して出力する。
#[derive(Debug, Default)]
pub struct PathlessPeerAuthObserver(JsonLinesPeerAuthObserver);

impl PathlessPeerAuthObserver {
    /// 積まれた行を届いた順に取り出し、バッファを空にする。
    pub fn drain_lines(&mut self) -> Vec<String> {
        // パスは積む前に空にしてあり、ほかの値は固定の語彙と整数だけなので、この並びは空の欄にしか現れない。
        self.0
            .drain_lines()
            .iter()
            .map(|line| line.replace(",\"socket_path\":\"\"", ""))
            .collect()
    }
}

impl PeerAuthObserver for PathlessPeerAuthObserver {
    fn on_rejection(&mut self, event: &PeerAuthRejection<'_>) {
        let mut event = event.clone();
        event.socket_path = Path::new("");
        self.0.on_rejection(&event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_plugin::{PeerAuthOp, PeerAuthRejectReason, PluginErrorCode};

    /// PLUG-12・SEC-4: 拒否 1 件が、理由・コード・UID・pid を持ちパスの欄を持たない 1 行になる。
    #[test]
    fn sec4_4723_rejection_line_has_peer_fields_without_path() {
        let mut observer = PathlessPeerAuthObserver::default();
        let mut event = PeerAuthRejection::new(
            PeerAuthOp::Connect,
            PeerAuthRejectReason::UidMismatch,
            PluginErrorCode::PermissionDenied,
            1000,
            Some(1001),
            Path::new("/run/secret/p.sock"),
        );
        event.peer_pid = Some(42);
        observer.on_rejection(&event);
        assert_eq!(
            observer.drain_lines(),
            [
                "{\"event\":\"plugin_peer_auth\",\"op\":\"connect\",\"outcome\":\"error\",\
                 \"reason\":\"peer_uid_mismatch\",\"code\":\"PERMISSION_DENIED\",\
                 \"expected_uid\":1000,\"peer_uid\":1001,\"peer_pid\":42}"
            ]
        );
        assert_eq!(observer.drain_lines(), [""; 0]);
    }
}

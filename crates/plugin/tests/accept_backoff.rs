//! 常駐の受付 `UdsListener::accept_with_backoff` の結合試験（PLUG-12・REPAIR-4・REPAIR-5・REPAIR-12・#4684）。
//!
//! 実 socket で自プロセスから接続し、期待 UID をずらす試験用の口（feature `test-support`）で peer 照合を
//! 拒否させる。peer 拒否が続いたときの監査の構造化ログ（`JsonLinesPeerAuthObserver` の 1 行 JSON）に
//! 連続回数と待ちが具体値で載ること、待ちが上限つきであること、合格した接続の受理で解除されることを照合する。
//! root・特権は不要。

// WIN-1: UDS 固有の実装は unix のみ。非 unix では本試験は空になる（黙って通すのではなく、この明示を残す）。
#![cfg(unix)]

// 残骸・PID 再利用と衝突しない排他作成の補助（REPAIR-12・#3435）。
#[path = "../../net/tests/support/exclusive_dir.rs"]
mod exclusive_dir;

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use fandhe_container_plugin::peer_backoff::{PEER_REJECT_BACKOFF_MAX, PeerRejectBackoff};
use fandhe_container_plugin::{JsonLinesPeerAuthObserver, PluginErrorCode, UdsListener, UdsStream};

const WAIT: Duration = Duration::from_secs(5);

/// 0700 の一時ディレクトリ（`UdsListener::bind` の配置検証を満たす）。
struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn connect(l: &UdsListener) -> UdsStream {
    UdsStream::connect(l.path(), WAIT, &mut JsonLinesPeerAuthObserver::new()).unwrap()
}

/// 期待する監査の 1 行（キー順は `PeerAuthRejection::to_json_line` の固定順）。
fn line(expected_uid: u32, peer_uid: u32, streak: u32, backoff_ms: u64, sock: &str) -> String {
    format!(
        "{{\"event\":\"plugin_peer_auth\",\"op\":\"accept\",\"outcome\":\"error\",\"reason\":\"peer_uid_mismatch\",\"code\":\"PERMISSION_DENIED\",\"expected_uid\":{expected_uid},\"peer_uid\":{peer_uid},\"consecutive_rejections\":{streak},\"backoff_ms\":{backoff_ms},\"socket_path\":{}}}",
        serde_json::to_string(sock).unwrap()
    )
}

/// PLUG-12・REPAIR-4・REPAIR-5: peer 拒否が続くと 4 件目から待ちが入り上限 500ms で頭打ちになり、
/// 連続回数と待ちが構造化ログに具体値で載る。合格した接続の受理で連続回数が戻る。
#[test]
fn plug12_repair5_accept_with_backoff_logs_streak_with_capped_wait() {
    let dir = TempDir(exclusive_dir::create("fcab").unwrap());
    let l = UdsListener::bind(&dir.0.join("s.sock")).unwrap();
    // 自分で作った 0700 のディレクトリの所有者が自プロセスの実効 UID。
    let me = std::fs::metadata(&dir.0).unwrap().uid();
    let other = me.wrapping_add(1);
    let sock = l.path().to_str().unwrap().to_owned();
    let mut b = PeerRejectBackoff::default();
    let mut obs = JsonLinesPeerAuthObserver::new();

    let want_ms = [0u64, 0, 0, 10, 20, 40, 80, 160, 320, 500, 500];
    let mut last = Duration::ZERO;
    for _ in want_ms {
        let _c = connect(&l);
        let t = Instant::now();
        let e = l
            .accept_with_backoff_expected_uid_for_test(WAIT, other, &mut b, &mut obs)
            .unwrap_err();
        last = t.elapsed();
        assert_eq!(e.code(), PluginErrorCode::PermissionDenied);
        assert!(!e.to_string().contains(&me.to_string()), "{e}");
    }
    // 上限の待ちを入れてから返る（下限だけを見る）。
    assert!(last >= PEER_REJECT_BACKOFF_MAX, "{last:?}");
    let want: Vec<String> = want_ms
        .iter()
        .zip(1u32..)
        .map(|(&ms, n)| line(other, me, n, ms, &sock))
        .collect();
    assert_eq!(obs.drain_lines(), want);

    // 合格した接続（期待 UID が自 UID）の受理で連続回数が戻り、次の拒否は 1 件目になる。
    let _c = connect(&l);
    assert!(
        l.accept_with_backoff_expected_uid_for_test(WAIT, me, &mut b, &mut obs)
            .is_ok()
    );
    let _c = connect(&l);
    l.accept_with_backoff_expected_uid_for_test(WAIT, other, &mut b, &mut obs)
        .unwrap_err();
    assert_eq!(obs.drain_lines(), vec![line(other, me, 1, 0, &sock)]);
}

/// PLUG-12: 公開の `accept_with_backoff` は自 UID の接続を受理し、監査を出さない。
#[test]
fn plug12_accept_with_backoff_accepts_same_uid_without_audit() {
    let dir = TempDir(exclusive_dir::create("fcab").unwrap());
    let l = UdsListener::bind(&dir.0.join("s.sock")).unwrap();
    let mut b = PeerRejectBackoff::default();
    let mut obs = JsonLinesPeerAuthObserver::new();
    let _c = connect(&l);
    assert!(l.accept_with_backoff(WAIT, &mut b, &mut obs).is_ok());
    assert!(obs.is_empty());
}

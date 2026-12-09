//! fandhe-container-platform-macos: macOS Virtualization.framework 経由の VM 起動・VirtioFS（MAC-1）。
//!
//! 現状は VM 設定・最小デバイス構成（`config`。TASK-64.2・64.3）・コンソールログの上限つき書き出し
//! （`console_log`。TASK-64.3）・ライフサイクル（`vm`。TASK-64.4）・構造化エラー（`error`）と
//! タイムアウト既定値・起動失敗時のクリーンアップ（`vm::Vm::launch`。TASK-64.5）まで実装済み。
//! virtiofs 共有のデバイス構成（`virtiofs`。TASK-65.1）と、汎用トランスポート上の I/O 共有プロトコル
//! クライアント（`virtiofs::VirtiofsIoClient`。TASK-65.2）も実装済み。クライアント側の UDS `connect` は
//! 未実装（REPAIR-3）。macOS ホストからゲストへの VZ vsock 接続（`vsock`・`vm::Vm::connect_vsock`。MAC-4・#2272）は
//! 実装済みで、実機での確認は #2282。ゲスト内 mount（`guest_mount`。TASK-65.3）は
//! ホスト側（指示の生成・報告の検証・`Vm::launch` での待機）とゲスト init（`crates/guest-init`）まで実装済み。
//! 試験プローブの行の契約と復号は `guest_probe`（`virtiofs_io` 用）・`guest_link_probe`（symlink・ハードリンクの観測）。
//! 実機での起動確認は #1628（人間担当）。協調停止（`vm::Vm::shutdown`。ゲストへ `requestStop` を要求し、猶予内に止まらなければ
//! 強制停止へ切り替える。MAC-4。実 VM でのゲストへの到達は未確認で #1628・#2282）は実装済み。pause / resume / save / restore と
//! plugin 境界のエラー写像（TASK-115）は未実装（REPAIR-3）。
//!
//! - プラットフォーム対応: OS 非依存の検証ロジックは全 OS でビルドし 3 OS CI でテストする。
//!   Virtualization.framework 呼び出し（`sys`・構築関数）のみ `cfg(target_os = "macos")` で局所化する（CLI-1）。
//! - 実行前提: `com.apple.security.virtualization` entitlement とコード署名（ad-hoc 可）、最低 macOS 13。
//! - 呼び出し文脈: 実行時は `fandhe-container-plugin-macos`（TASK-115）が本 crate を別プロセスとして動かす。
//!   PLUG-1 区分は plugin 境界の外側（バックエンド実装ライブラリ。crate-naming.md）。
//! - `unsafe` は `sys` モジュール（`src/sys.rs`・`src/sys/`）に限る（coding-rust.md の事前承認範囲。#4）。

pub mod config;
#[cfg(unix)]
pub mod console_log;
pub mod error;
pub mod guest_link_probe;
pub mod guest_mount;
pub mod guest_probe;
pub mod virtiofs;
pub mod vm;
pub mod vsock;

#[cfg(target_os = "macos")]
mod sys;

/// macOS 以外の unix 向けの `sys`: unix 共通の POSIX ラッパー（`src/sys/posix.rs`）だけを持つ。
///
/// コンソールログの所有者検査（MAC-1・TASK-64.3）を 3 OS CI の Linux でも実行するため、macOS の `sys` と
/// 同じパス（`crate::sys::effective_uid`）で呼べるようにする。Virtualization.framework 層は含まない。
#[cfg(all(unix, not(target_os = "macos")))]
mod sys {
    mod posix;
    pub(crate) use posix::effective_uid;
}

/// 自プロセスの実効 uid（`geteuid(2)`）。
///
/// plugin-macos がコンソールログの置き場所の所有者を `ConsoleLogPath` と同じ基準で確かめるために使う（MAC-1）。
#[cfg(unix)]
pub fn effective_uid() -> u32 {
    sys::effective_uid()
}

/// 本バックエンドの利用可否と前提 macOS 版数（拡張可能なように構造体で返す）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlatformSupport {
    /// ビルド対象 OS で本バックエンドが利用可能か（macOS のみ true）。
    pub supported: bool,
    /// 前提とする macOS のメジャー版数（vsock 11・virtio-fs 12・virtio-graphics 13 の最大）。
    pub min_macos_major: u32,
}

/// ビルド対象 OS での利用可否と前提版数を返す。実機の OS 版数判定はしない（MAC-1・TASK-64.1）。
pub const fn platform_support() -> PlatformSupport {
    PlatformSupport {
        supported: cfg!(target_os = "macos"),
        min_macos_major: 13,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// MAC-1・TASK-64.1: 利用可否はビルド対象 OS に一致し、前提版数は 13 である。
    #[test]
    fn platform_support_matches_target_os() {
        #[cfg(target_os = "macos")]
        let expected = PlatformSupport {
            supported: true,
            min_macos_major: 13,
        };
        #[cfg(not(target_os = "macos"))]
        let expected = PlatformSupport {
            supported: false,
            min_macos_major: 13,
        };
        assert_eq!(platform_support(), expected);
    }

    /// entitlements は XML コメントを持たず、キーは virtualization の 1 つだけ（MAC-1）。
    ///
    /// コメント内の `--` は `codesign` が `AMFIUnserializeXML: syntax error` で拒否し、`plutil -lint` は通すため、
    /// 内容をここで照合する。
    #[test]
    fn mac1_3989_entitlements_have_no_xml_comment() {
        let plist = include_str!("../tests/vm_boot.entitlements");
        assert!(
            !plist.contains("<!--"),
            "entitlements must not have an XML comment"
        );
        assert!(
            !plist.contains("--"),
            "entitlements must not contain a double hyphen"
        );
        assert_eq!(plist.matches("<key>").count(), 1);
        assert!(plist.contains("<key>com.apple.security.virtualization</key>"));
    }
}

// 先に消してから作る試験補助を排他作成へ揃えるための共有部品（oci の結合試験の補助を取り込む。
// REPAIR-12・#3506）。試験専用で製品・rlib に影響しない。
#[cfg(test)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

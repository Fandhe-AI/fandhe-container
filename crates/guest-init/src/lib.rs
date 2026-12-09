//! macOS ゲスト VM の initrd に入れる Rust 製 PID 1（MAC-1・MAC-2・TASK-64 追補・MS-5）。
//!
//! # 役割
//!
//! `fandhe-container-platform-macos` の `Vm::launch` が起動したゲストカーネルが最初に実行する。
//! 責務は次の 4 点に限る（5・6 は試験専用の追加）。
//!
//! 1. `/proc`・`/sys`・`/dev` を mount し、cgroup v2 を mount して非特権ユーザーへ委譲する（[`cgroup`]。
//!    MAC-4・CORE-3）。ゲスト内 CLI の降格つき起動は [`cgroup`] の `spawn_cli`、1 接続の中継と受け口は `relay`
//!    （vsock の待ち受けは `init`。#2273）。続けて `/run` に tmpfs を mount し、状態ルートを作る（[`run_dir`]。
//!    MAC-4・OCI-5）。
//! 2. カーネルコマンドラインの `fandhe.virtiofs=<tag>:<mountpoint>:<ro|rw>` を untrusted として復号し、
//!    virtiofs を mount して共有ごとに 1 行を hvc0 へ報告する（[`process::process_directives`]）。
//! 3. 起動完了マーカー [`READY_MARKER`] を出し、以後は停止要求を受けるまで終了しない。ready の後は
//!    `waitpid(-1)` のループで子と孤児を回収し続ける（[`reap`]。MAC-4・CORE-1・TASK-191）。回収ループが唯一の
//!    waiter で、`SIGCHLD`・`SIGTERM`・`SIGPWR` は `run` の冒頭でブロックして待つ。契約は `reap` の「契約」。
//! 4. 協調停止（MAC-4）: 停止要求（ホストの VZ `requestStop` → 仮想 power button → [`power_button`] の監視
//!    スレッドが自分へ `SIGPWR`、または `SIGTERM`）で回収ループが戻ると [`shutdown`] の手順を実行する。
//! 5. （試験専用）予約キー `fandhe.guest-test=virtiofs-io` で、ready の後に共有の read / readdir / write の
//!    プローブ行を出す（[`probe`]。MAC-1・IO-5）。本番の起動では走らない（`reject_reserved_keys`）。
//! 6. （試験専用）予約キー `fandhe.guest-test=virtiofs-link` で、ready の後に symlink・ハードリンクの観測行を出す
//!    （[`link_probe`]。判定はしない。MAC-1・SEC-4・#1374）。
//!
//! # ホストとの契約
//!
//! SSOT はホスト側の `fandhe_container_platform_macos::guest_mount`（指示の書式・報告の書式・定数）。
//! 本 crate は静的なゲストバイナリへバックエンドを入れないため、規則を同じ内容で持ち直し
//! （[`directive`]・[`report`]）、`tests/contract.rs` が dev-dependency 経由で定数・復号結果・報告行の
//! 一致を機械照合する。契約を変えるときはホスト側と本 crate を同時に直す。
//!
//! # 失敗時の方針（fail-closed）
//!
//! 指示に 1 件でも不正があれば 1 件も mount しない。致命的な初期化失敗では [`READY_MARKER`] を出さない。
//! PID 1 が終了するとカーネルが panic するため、どの経路でも終了せず待機する。
//!
//! - `/dev` の devtmpfs の mount が `EBUSY`（既に mount 済み）のときは成功扱いにせず、`/proc` の mount 後に
//!   `/proc` の mount 後に `/proc/self/mountinfo` を上限つきで読み、`devtmpfs` かつ `nosuid`・`noexec` でなければ
//!   `stage=dev errno=16` を出して停止する（[`mountinfo`]）。問題になるのはオプションで、カーネルの自動 mount は
//!   `nosuid`・`noexec` を付けない。診断の出力は best-effort で、[`READY_MARKER`] が出ないことで fail-closed になる。
//! - panic hook が `stage=panic errno=5` の固定の 1 行を出して待機する（payload・位置は出さない。REPAIR-2）。
//!   hook は unwind でも `panic = "abort"` でも abort より前に呼ばれ戻らない。残る経路（hook 内の二重 panic・
//!   OOM の `handle_alloc_error` による abort）ではカーネルが panic し、ホストは [`READY_MARKER`] の
//!   タイムアウトで fail-closed になるが原因は見えない。
//!
//! # unsafe の閉じ込め（REPAIR-9）
//!
//! lib のルートで `unsafe_code` を deny にし、`sys` だけを allow にする。`sys` の外に `unsafe` が入ると
//! コンパイルで落ちる（workspace の `undocumented_unsafe_blocks` が見ない `unsafe extern` ブロックも対象）。
//!
//! # mount 先の固定（MAC-1・SEC-1）
//!
//! virtiofs の mount 先は文字列パスではなく fd で固定する（方法は `sys` の冒頭。`/proc/self/fd` の解決は
//! PID 1 自身が先に mount した proc に依る）。`/run` の tmpfs と状態ルートも fd で固定する。
//! 残る範囲: `/proc`・`/sys`・`/dev`・基底ディレクトリの作成と mount は他のプロセスが生まれる前に固定パスで行う。mount 後に試験専用プローブ（`probe`・`link_probe`）が
//! 文字列パスで共有へ触れる（本番の起動では走らない）。mount 後のディレクトリの rename は対象外。
//! 実 VM・aarch64 での確認は #1628。
//!
//! # 未実装（REPAIR-3）
//!
//! - EBUSY の分岐と panic hook の待機は CI では動かせず、単体テストは解析・分類・診断行だけを覆う（実機は #1628）。
//! - 協調停止の残余: 実 VM での `requestStop` の到達（仮想 PL061 GPIO → `gpio-keys` → `KEY_POWER`。
//!   ゲストカーネルに `GPIO_PL061`・`KEYBOARD_GPIO`・`INPUT_EVDEV` が要る）と電源断は未確認で #1628・#2282。
//!   致命的な初期化失敗と panic hook の後の待機（`idle`）は停止要求に応じず、ホストの期限つきの強制停止に任せる。
//!   ゲスト内のコンテナ（将来）からの停止要求の偽装は、ゲスト内の非 root 実行（設計の項目 1）で防ぐ前提
//!   （非特権プロセスは PID 1 へシグナルを送れない）。その他の残余は `shutdown::run` の doc の「範囲と残余」。
//! - 子の回収の残余: `SIGCHLD` 駆動で、子がいない間に別スレッドが作った子も即座に回収する。main スレッド自身の
//!   panic の後は回収しない（hook の中で回収すると二重 panic の余地が生まれる）。実 VM（本物の PID 1・aarch64）での
//!   確認は #1628。
//! - 静的リンクのビルドと initrd への梱包は `scripts/build-guest-initrd.sh`（`make guest-initrd-build`）。
//!   梱包までの確認のみで、実機の VM での起動は未確認（#1628）。

#![deny(unsafe_code)]

pub mod cgroup;
#[cfg(target_os = "linux")]
pub mod child_table;
pub mod cmdline;
pub mod directive;
pub mod frame;
pub mod link_probe;
pub mod mountinfo;
pub mod power_button;
pub mod probe;
pub mod process;
pub mod reap;
#[cfg(target_os = "linux")]
pub mod relay;
pub mod report;
pub mod run_dir;
pub mod shutdown;

#[cfg(target_os = "linux")]
mod init;
// syscall の薄いラッパーの置き場。`unsafe` を許すのはここだけ（#4 の事前承認は `sys` に限る）。
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
mod sys;

#[cfg(target_os = "linux")]
pub use init::run;

/// 起動完了マーカー（初期化に成功し、指示の処理を終えた後に 1 行だけ出す）。
///
/// ホストの `vm_boot` では `FANDHE_CONTAINER_MACOS_VM_READY_MARKER` にこの文字列を指定する。
/// 既定のブートマーカー `Linux version`・報告行の接頭辞・`virtiofs_io` のプローブ接頭辞のいずれとも
/// 一致・包含の関係にない（単体テストで照合）。
pub const READY_MARKER: &str = "fandhe-guest: init ready v1";

// pid と連番だけの名前の一時ディレクトリを残骸に強くする共有部品（oci の結合試験の補助を取り込む。
// REPAIR-12）。std だけの試験専用モジュールで、静的リンクのゲストバイナリには入らない。
#[cfg(test)]
#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

// 試験が起こした子プロセスを期限つきで回収する共有補助（core の正本。REPAIR-5）。実プロセスの
// 試験（Linux のみ）で使う。
#[cfg(all(test, target_os = "linux"))]
#[path = "../../core/tests/support/reap.rs"]
mod test_reap;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac1_ready_marker_does_not_collide() {
        assert_eq!(READY_MARKER, "fandhe-guest: init ready v1");
        // vm_boot の既定ブートマーカーと一致・包含の関係にない（validate_marker_pair が panic するため）。
        assert!(!READY_MARKER.contains("Linux version"));
        assert!(!"Linux version".contains(READY_MARKER));
        assert!(!READY_MARKER.starts_with(report::REPORT_PREFIX));
        assert!(!READY_MARKER.starts_with(report::PROBE_NAMESPACE));
        assert!(!READY_MARKER.starts_with(link_probe::LINK_NAMESPACE));
        // 名前空間・報告の接頭辞は互いにどちら向きにも前方一致しない（ホストの走査が誤認しない）。
        let all = [
            report::REPORT_PREFIX,
            report::PROBE_NAMESPACE,
            link_probe::LINK_NAMESPACE,
            READY_MARKER,
        ];
        for (i, a) in all.iter().enumerate() {
            for (j, b) in all.iter().enumerate() {
                assert!(i == j || !a.starts_with(b), "{a} / {b}");
            }
        }
    }
}

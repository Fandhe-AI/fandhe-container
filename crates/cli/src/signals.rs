//! 親が受けた SIGINT・SIGTERM・SIGHUP を起動中の plugin へ転送してから、親自身をシグナルで終了させる
//! （#1513・PLUG-7・REPAIR-5・#1403 方式 A）。
//!
//! # 役割と呼び出し文脈
//! バイナリ `fandhe-container` の `main` が起動時に 1 回だけ [`install_signal_forwarding`] を呼ぶ。
//! シグナルハンドラの登録はバイナリの責務で（#1403 判断 2）、転送の実体（登録表と `kill`）は
//! `fandhe-container-plugin` の `signal_forward` が持つ。コマンドの実行中に起動した plugin
//! （都度起動・常駐）の pid は、同 crate の登録表に載っている。
//!
//! # 契約
//! - ハンドラは `sys` の固定ハンドラ（`forward_and_reraise`）で、async-signal-safe な操作だけを行う
//!   （登録表の走査と `kill`、`raise`）。割り当て・print・panic・ロックをしない。任意の関数をハンドラとして
//!   登録する公開 API は持たない（PR #1572 事後監査の P2）。
//! - 転送後、ハンドラ進入時に `SA_RESETHAND` で既定動作へ戻っている当該シグナルを自分へ再送する。ハンドラ中は
//!   当該シグナルがブロックされるため保留となり、ハンドラから戻った時点で配送されて親は
//!   シグナル終了（`ExitStatus::signal()` がそのシグナル）になる。errno は再送で終了するため退避しない。
//! - cli の `plugin` feature が無効（`--no-default-features`。PLUG-3・#3204）なら転送先が無いため、ハンドラは再送だけを行う
//!   （登録と `SIGCHLD` の `SIG_IGN` の解除は残す）。
//! - 転送は登録したプロセス自身だけが行う。fork した子が exec 前にシグナルを受けても、親の登録表のコピーで
//!   plugin へ誤転送せず、再送だけで終了する（#1605）。ハンドラの `sa_mask` には転送対象の 3 シグナルを入れ、
//!   実行中の割り込みを防ぐ。
//! - 起動時に `SIG_IGN` を継承したシグナルは上書きしない（nohup・バックグラウンドジョブの慣行を壊さない）。
//! - 例外として、継承した `SIGCHLD` の `SIG_IGN` は `SIG_DFL` へ戻す（PR #1572 事後監査の P2）。`SIG_IGN` の
//!   ままだとカーネルが plugin の子を自動回収し、登録表に残った pid が再利用されて転送が無関係なプロセス
//!   （グループ）へ届く窓ができる（`fandhe_container_plugin` の `signal_forward` の「制限」）。SIGHUP の
//!   `SIG_IGN` は利用者の意図（nohup）だが、`SIGCHLD` の `SIG_IGN` を exec 越しに引き継ぐかは POSIX で未規定で
//!   起動元が依存できる慣行ではなく、本バイナリは自分の子を wait する前提で動くため、戻しても起動元の意図を
//!   壊さない（本バイナリの中の挙動だけが変わり、起動元の設定は変えない）。
//! - シグナルハンドラの構造体レイアウトを確認済みでない unix（Linux の glibc〔x86_64・aarch64〕と
//!   musl〔aarch64〕、macOS 以外。例: x86_64 musl の Linux、riscv64 の Linux、FreeBSD）では登録が失敗し、`main` は構造化エラー（`INTERNAL`）で
//!   起動を拒否する（fail-closed。転送なしで継続する方針は採らない）。対象は 3 OS 一級対応の範囲外。
//! - `start` の結果待ち中も同じ動作で、転送して再送し、シグナル終了する。supervisor は登録表に載らず別プロセス
//!   グループのため影響を受けず続く（#2069。詳細は `supervisor_start` の module doc）。
//!   op ログ（REPAIR-4）の行はこの経路では残らない（ハンドラから書けない理由は `supervisor_start` の「待機中のシグナル」）。
//! - プロセス全体の設定のため、バイナリから 1 回だけ呼ぶこと。
//! - 転送先は plugin のプロセスグループ（plugin は独立したグループの先頭として起動される。#1311）で、
//!   plugin が起動した孫まで届く。
//! - SIGKILL・`panic = abort` では転送されない。Linux は #1514（`PR_SET_PDEATHSIG`）で plugin 本体だけが止まり
//!   孫は残留し得る。macOS は plugin 本体も孫も残留し得る（kqueue `NOTE_EXIT` による監視は将来課題。
//!   #1403 判断 3）。Windows は対象外（モジュールごと `cfg(unix)`）。

use crate::error::CliError;
use crate::sys;
use fandhe_container_core::traits::ErrorCode;

/// 転送対象のシグナル番号（SIGHUP・SIGINT・SIGTERM。Linux・macOS 共通）。
const FORWARDED: [i32; 3] = sys::FORWARDED_SIGNALS;

/// SIGINT・SIGTERM・SIGHUP のハンドラを登録する。失敗は構造化エラー（`INTERNAL`）で返す。
///
/// 起動時に無視されていたシグナルは登録しない（`SIGCHLD` の `SIG_IGN` だけは `SIG_DFL` へ戻す）。
/// 1 回だけ、`main` から呼ぶこと。ハンドラ本体は
/// `sys` の固定ハンドラ（転送して再送する）で、呼び出し側は差し替えられない。
pub fn install_signal_forwarding() -> Result<(), CliError> {
    // 試験専用の失敗注入。シグナル設定に触れる前に本番と同じエラーで戻る（#1778）。
    #[cfg(feature = "signal-test-support")]
    if std::env::var_os(TEST_INSTALL_FAILURE_ENV).is_some() {
        return Err(install_handler_error());
    }
    // 転送の前提（登録表の pid が回収前の子を指すこと）を保つため、先に SIGCHLD を既定へ戻す。
    sys::reset_child_signal_if_ignored().map_err(|_| {
        CliError::new(
            ErrorCode::Internal,
            "failed to reset the SIGCHLD disposition for plugin forwarding",
        )
    })?;
    for sig in FORWARDED {
        sys::install_forwarding_handler(sig).map_err(|_| install_handler_error())?;
    }
    Ok(())
}

/// ハンドラ登録の失敗を表す構造化エラー。本番の失敗と試験専用の失敗注入が同じ行を出すよう共通化する（#1778）。
fn install_handler_error() -> CliError {
    CliError::new(
        ErrorCode::Internal,
        "failed to install the signal handler for plugin forwarding",
    )
}

/// 試験専用: この環境変数が設定されていると [`install_signal_forwarding`] が登録前に失敗する（値は見ない。
/// 実バイナリの登録失敗時の stderr 出力が期限付きの経路を通ることを結合試験で確かめるため。#1778・REPAIR-5。
/// feature `signal-test-support` のときだけ存在し、リリースビルドには無い）。
#[cfg(feature = "signal-test-support")]
const TEST_INSTALL_FAILURE_ENV: &str = "FANDHE_CONTAINER_TEST_SIGNAL_INSTALL_FAILURE";

/// 結合試験の plugin 役が受信シグナルを記録するための固定ハンドラを登録する（#1513・PLUG-7。テスト専用。
/// feature `signal-test-support` のときだけ存在する）。
///
/// ハンドラは `sys` の固定の記録ハンドラ（受信番号を原子変数へ store するだけ）で、任意の関数は渡せない。
/// `sig` は転送対象の 3 シグナル（1・2・15）に限り、それ以外は `InvalidInput`。起動時 `SIG_IGN` は
/// [`install_signal_forwarding`] と同じく尊重する。受信番号は [`recorded_signal_for_test`] で読む。
#[cfg(feature = "signal-test-support")]
#[doc(hidden)]
pub fn install_recording_handler_for_test(sig: i32) -> std::io::Result<()> {
    if !FORWARDED.contains(&sig) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    sys::install_recording_handler(sig).map(|_| ())
}

/// 結合試験専用: 継承した `SIG_IGN` を上書きして記録用ハンドラを登録する（#1605・PLUG-7。feature
/// `signal-test-support` のときだけ存在する）。plugin 役が親から SIGHUP の `SIG_IGN` を継承しても、転送された
/// SIGHUP を記録できるようにするための入口で、`sig` は転送対象の 3 シグナルに限る。
#[cfg(feature = "signal-test-support")]
#[doc(hidden)]
pub fn install_recording_handler_overriding_ignore_for_test(sig: i32) -> std::io::Result<()> {
    if !FORWARDED.contains(&sig) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    sys::install_recording_handler_overriding_ignore(sig).map(|_| ())
}

/// 結合試験専用: fork した子（exec 前）で `sig` を自分へ送り、子がシグナル終了した番号（通常終了は `None`）を
/// 返す（#1605・PLUG-7。feature `signal-test-support` のときだけ存在する）。子は転送ハンドラの登録表の
/// コピーを持つが、所有者照合により plugin へは転送しない。待ちは 10 秒の期限付きで、超過は `TimedOut`。
/// `sig` は転送対象の 3 シグナルに限る。
#[cfg(feature = "signal-test-support")]
#[doc(hidden)]
pub fn fork_and_raise_for_test(sig: i32) -> std::io::Result<Option<i32>> {
    if !FORWARDED.contains(&sig) {
        return Err(std::io::Error::from(std::io::ErrorKind::InvalidInput));
    }
    sys::fork_and_raise_for_test(sig, std::time::Duration::from_secs(10))
}

/// 記録用の固定ハンドラが最後に受けたシグナル番号（未受信は 0。feature `signal-test-support`）。
#[cfg(feature = "signal-test-support")]
#[doc(hidden)]
pub fn recorded_signal_for_test() -> i32 {
    sys::recorded_signal()
}

/// 結合試験専用: 自プロセスの SIGCHLD を `SIG_IGN` にする（起動元から `SIG_IGN` を継承した状態の再現。
/// feature `signal-test-support` のときだけ存在する）。隔離した子プロセスの役からだけ呼ぶこと（同じ
/// プロセスの子は自動回収されるようになる）。[`install_signal_forwarding`] が `SIG_DFL` へ戻す。
#[cfg(feature = "signal-test-support")]
#[doc(hidden)]
pub fn ignore_child_signal_for_test() -> std::io::Result<()> {
    sys::ignore_child_signal_for_test()
}

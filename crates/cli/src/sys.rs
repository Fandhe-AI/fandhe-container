//! syscall・FFI の薄いラッパー（`crates/cli` の `sys` モジュール。`unsafe` 事前承認の範囲。
//! coding-rust.md「unsafe・FFI・syscall」節・オーナー決定
//! 〔[#4](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856057084)・
//! [範囲限定](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-5856167174)〕）。
//!
//! `crate::signals` が、起動時に SIGINT・SIGTERM・SIGHUP のハンドラを登録するために呼ぶ（[`install_forwarding_handler`]。
//! PLUG-7）。ハンドラ本体（plugin へ転送した後、既定動作へ戻った同じシグナルを自分へ再送する `forward_and_reraise`）も
//! 本モジュールが持つ。同じ起動時に、継承した `SIGCHLD` の `SIG_IGN` を `SIG_DFL` へ戻す（[`reset_child_signal_if_ignored`]。
//! 子の自動回収で pid が再利用され、転送が無関係なプロセスへ届く窓を閉じる）。製品の依存に `libc` は入れない
//! （dependency-policy）ため、`crates/plugin/src/sys.rs` と同じ流儀で必要最小限の `extern "C"` 宣言と構造体を自前で持ち、
//! 宣言の正しさは dev-dependencies の `libc` との機械照合で守る（`layout_libc_abi`・`imp::libc_abi`・
//! `tests::libc_abi_fixtures`。方式は `docs/design/ffi-libc-check.md`）。
//!
//! - 対応は Linux（glibc の x86_64 / aarch64・musl の aarch64）と macOS だけで、それ以外は `Unsupported` を返す（fail-closed）。
//!   構造体レイアウトと定数の一次情報は `layout` の doc。
//! - `unsafe fn` も、任意の関数ポインタをハンドラとして受け取る API も公開しない。登録できるハンドラは
//!   本モジュール内の固定の `extern "C" fn` に限り、その本体が async-signal-safe（割り当て・ロック・panic・
//!   添字アクセスをしない）:
//!   - `forward_and_reraise`: `fandhe_container_plugin::forward_to_running_plugins`（atomic の load と `kill(2)` のみ）・
//!     `raise(3)`、`exec` の raw モード中の `tcsetattr(3)`（[`RawStdin`]。Linux）だけを呼ぶ
//!   - `record_for_test`（feature `signal-test-support` のときだけ。結合試験の plugin 役用）: 受信番号を `AtomicI32` へ store するだけ
//! - 転送の条件（登録したプロセス自身だけが転送する・`sa_mask`）は `forward_and_reraise` の doc。
//!   公開は安全な `pub(crate)` の [`install_forwarding_handler`]・[`reset_child_signal_if_ignored`]・
//!   `RawStdin`（Linux。`exec -i -t` の端末）・`set_parent_death_sigkill`（Linux。`exec` の再実行の入口）・`bind_child_to_parent_lifetime`（Linux。`up` の子）と、
//!   feature `signal-test-support` の試験用 API のみ。

#![cfg(unix)]

// 計測ログ（op ログ）の出力先を fd 相対で安全に開く macOS のラッパー（SEC-1・REPAIR-4）。
#[cfg(target_os = "macos")]
pub(crate) mod op_log_macos;

/// 転送対象のシグナル番号（SIGHUP・SIGINT・SIGTERM。Linux・macOS 共通）。`signals` と `sa_mask` の共通の源。
pub(crate) const FORWARDED_SIGNALS: [i32; 3] = [1, 2, 15];

/// ハンドラの実行中に止めるシグナル。転送対象の 3 つと `SIGTTOU`（22。Linux・macOS 共通）。
/// `SIGTTOU` を止めないと、背景ジョブのハンドラが端末の設定を戻す所で停止し、シグナルで終われない。
/// 代わりに、背景にいる `exec -i -t` がシグナルで終わると、前景のプログラムの端末の設定を上書きしうる（表示の乱れだけ）。
#[allow(dead_code)] // 構造体レイアウト未確認の OS では使わない（fail-closed の `Unsupported` 経路）
const HANDLER_MASK: [i32; 4] = [1, 2, 15, 22];

/// [`reset_child_signal_if_ignored`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // 構造体レイアウト未確認の OS では構築されない（fail-closed の `Unsupported` 経路）
pub(crate) enum ChildSignal {
    /// 起動時に `SIG_IGN` だったため `SIG_DFL` へ戻した。
    ResetFromIgnored,
    /// 起動時に `SA_NOCLDWAIT` が残っていた（macOS は exec で `P_NOCLDWAIT` が消えない）ため `SIG_DFL`・
    /// フラグ 0 へ戻した。
    ResetFromNoCldWait,
    /// `SIG_IGN` でも `SA_NOCLDWAIT` でもなかったため変更しなかった。
    Kept,
}

/// 既存のシグナル設定を尊重したかどうか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // 構造体レイアウト未確認の OS では構築されない（fail-closed の `Unsupported` 経路）
pub(crate) enum Disposition {
    /// ハンドラを登録した。
    Installed,
    /// 起動時から `SIG_IGN` だったため上書きしなかった（nohup・バックグラウンドジョブの慣行を壊さない）。
    KeptIgnored,
}

// `layout`・`layout_libc_abi`・`imp`・`tests` の cfg は同じ条件に揃える。対象は `libc` と照合する gnu と aarch64 musl だけ。
#[cfg(all(
    target_os = "linux",
    any(target_env = "gnu", all(target_env = "musl", target_arch = "aarch64")),
    all(
        target_pointer_width = "64",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
))]
/// 構造体レイアウトと定数の一次情報（各定数の doc）。対応は Linux（glibc の x86_64 / aarch64・musl の aarch64）と
/// macOS だけで、それ以外の OS・アーキテクチャ・libc は構造体を持たず `Unsupported` を返す
/// （他 OS の値を流用しない。fail-closed。x86_64 musl は配布物が無く照合もしないため対象外）。
/// musl の「handler・flags・restorer・mask の順」は libc がカーネルへ渡す内部の `struct k_sigaction` で、
/// 公開の `struct sigaction` は glibc と同じ並びである。
mod layout {
    /// glibc・musl の `struct sigaction`（LP64 の x86_64 / aarch64 共通。152 バイト）。
    ///
    /// `handler` / `restorer` は `usize` のため x32 ABI・aarch64 ILP32 ではサイズが 152 にならず、
    /// この定義は選ばれない（`imp` の対応外版で `Unsupported`。REPAIR-2）。
    #[repr(C)]
    pub(super) struct SigAction {
        pub(super) handler: usize,
        pub(super) mask: [u64; 16],
        pub(super) flags: i32,
        pub(super) restorer: usize,
    }
    const _: () = assert!(std::mem::size_of::<SigAction>() == 152);

    pub(super) const SA_RESTART: i32 = 0x1000_0000;
    /// `SA_NOCLDWAIT`（`asm-generic/signal-defs.h`。x86_64 / aarch64 とも 2）。
    pub(super) const SA_NOCLDWAIT: i32 = 0x2;
    // 0x80000000 は i32 では最上位ビットのみ（ビットパターンが同じ）。
    pub(super) const SA_RESETHAND: i32 = i32::MIN;
    /// `SIGCHLD`（x86_64 / aarch64 とも 17。`asm-generic/signal.h`・`arch/x86/include/uapi/asm/signal.h`）。
    pub(super) const SIGCHLD: i32 = 17;

    pub(super) fn empty() -> SigAction {
        SigAction {
            handler: 0,
            mask: [0; 16],
            flags: 0,
            restorer: 0,
        }
    }

    /// `sigs` を `sa_mask` に立てる。`__sigmask`・`__sigword`（`bits/sigsetops.h`）と同じ規則。範囲外は None。
    pub(super) fn mask_of(sigs: &[i32]) -> Option<[u64; 16]> {
        let mut mask = [0u64; 16];
        for &sig in sigs {
            let bit = usize::try_from(sig.checked_sub(1)?).ok()?;
            *mask.get_mut(bit / 64)? |= 1u64 << (bit % 64);
        }
        Some(mask)
    }

    /// 読み戻し照合用: `sa_mask` の先頭 word だけ。Linux のカーネルは 8 バイト（`_NSIG` = 64 ビット）しか
    /// 読み書きせず、glibc の読み戻しは word 1 以降を未初期化にし得るため、初期化が保証された先頭だけを返す。
    /// 読み戻しは `do_sigaction`（`kernel/signal.c`）が SIGKILL・SIGSTOP だけを除いた値を返す。
    #[cfg(test)]
    pub(super) fn mask_first_word(a: &SigAction) -> u64 {
        a.mask[0]
    }
}

#[cfg(target_os = "macos")]
mod layout {
    /// macOS の `struct sigaction`（16 バイト）。
    #[repr(C)]
    pub(super) struct SigAction {
        pub(super) handler: usize,
        pub(super) mask: u32,
        pub(super) flags: i32,
    }
    const _: () = assert!(std::mem::size_of::<SigAction>() == 16);

    pub(super) const SA_RESTART: i32 = 0x0002;
    pub(super) const SA_RESETHAND: i32 = 0x0004;
    /// `SA_NOCLDWAIT`（xnu `bsd/sys/signal.h` で 0x0020）。
    pub(super) const SA_NOCLDWAIT: i32 = 0x0020;
    /// `SIGCHLD`（xnu の `sys/signal.h` で 20）。
    pub(super) const SIGCHLD: i32 = 20;

    pub(super) fn empty() -> SigAction {
        SigAction {
            handler: 0,
            mask: 0,
            flags: 0,
        }
    }

    /// `sigs` を `sa_mask` に立てる。xnu の `sigmask(m) = 1 << ((m) - 1)` と同じ規則。範囲外は None。
    pub(super) fn mask_of(sigs: &[i32]) -> Option<u32> {
        let mut mask = 0u32;
        for &sig in sigs {
            let bit = u32::try_from(sig.checked_sub(1)?).ok()?;
            mask |= 1u32.checked_shl(bit)?;
        }
        Some(mask)
    }

    /// 読み戻し照合用: `sa_mask`（1 word）。xnu の `sigaction`（`bsd/kern/kern_sig.c` の `ps_catchmask`）は
    /// 保存した値をそのまま返す。
    #[cfg(test)]
    pub(super) fn mask_first_word(a: &SigAction) -> u64 {
        u64::from(a.mask)
    }
}

/// `FORWARDED_SIGNALS` と `layout`（定数・`SigAction`）を `libc` と照合する試験専用モジュール（MVM-4・REPAIR-7）。
///
/// 方針は `imp::libc_abi` と同じ。
#[cfg(all(
    test,
    any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_env = "gnu", all(target_env = "musl", target_arch = "aarch64")),
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    )
))]
mod layout_libc_abi {
    use super::{FORWARDED_SIGNALS, HANDLER_MASK, layout};
    use std::mem::{align_of, offset_of, size_of};

    const _: () = assert!(FORWARDED_SIGNALS[0] == libc::SIGHUP);
    const _: () = assert!(FORWARDED_SIGNALS[1] == libc::SIGINT);
    const _: () = assert!(FORWARDED_SIGNALS[2] == libc::SIGTERM);
    const _: () = assert!(HANDLER_MASK[0] == libc::SIGHUP);
    const _: () = assert!(HANDLER_MASK[1] == libc::SIGINT);
    const _: () = assert!(HANDLER_MASK[2] == libc::SIGTERM);
    const _: () = assert!(HANDLER_MASK[3] == libc::SIGTTOU);
    const _: () = assert!(layout::SA_RESTART == libc::SA_RESTART);
    const _: () = assert!(layout::SA_NOCLDWAIT == libc::SA_NOCLDWAIT);
    const _: () = assert!(layout::SA_RESETHAND == libc::SA_RESETHAND);
    const _: () = assert!(layout::SIGCHLD == libc::SIGCHLD);

    // --- `struct sigaction`（Linux。gnu と aarch64 musl）---
    // `handler` は `sa_sigaction`（`sighandler_t`）、`restorer` は `Option<extern "C" fn()>`（同サイズ）。`sigset_t` の
    // 中身は `libc` 側で非公開のため、`mask` はサイズ・オフセットで照合する。
    #[cfg(target_os = "linux")]
    const _: () = {
        assert!(size_of::<layout::SigAction>() == size_of::<libc::sigaction>());
        assert!(align_of::<layout::SigAction>() == align_of::<libc::sigaction>());
        assert!(
            offset_of!(layout::SigAction, handler) == offset_of!(libc::sigaction, sa_sigaction)
        );
        assert!(offset_of!(layout::SigAction, mask) == offset_of!(libc::sigaction, sa_mask));
        assert!(offset_of!(layout::SigAction, flags) == offset_of!(libc::sigaction, sa_flags));
        assert!(
            offset_of!(layout::SigAction, restorer) == offset_of!(libc::sigaction, sa_restorer)
        );
        assert!(size_of::<usize>() == size_of::<libc::sighandler_t>());
        assert!(size_of::<[u64; 16]>() == size_of::<libc::sigset_t>());
        assert!(size_of::<i32>() == size_of::<libc::c_int>());
        assert!(size_of::<usize>() == size_of::<Option<extern "C" fn()>>());
    };

    // --- `struct sigaction`（macOS）---
    // `handler` は `__sigaction_u`（union。`sa_sigaction` として `sighandler_t`）、`mask` は `sigset_t`（`u32`）。
    #[cfg(target_os = "macos")]
    const _: () = {
        assert!(size_of::<layout::SigAction>() == size_of::<libc::sigaction>());
        assert!(align_of::<layout::SigAction>() == align_of::<libc::sigaction>());
        assert!(
            offset_of!(layout::SigAction, handler) == offset_of!(libc::sigaction, sa_sigaction)
        );
        assert!(offset_of!(layout::SigAction, mask) == offset_of!(libc::sigaction, sa_mask));
        assert!(offset_of!(layout::SigAction, flags) == offset_of!(libc::sigaction, sa_flags));
        assert!(size_of::<usize>() == size_of::<libc::sighandler_t>());
        assert!(size_of::<u32>() == size_of::<libc::sigset_t>());
        assert!(size_of::<i32>() == size_of::<libc::c_int>());
    };
}

#[cfg(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_env = "gnu", all(target_env = "musl", target_arch = "aarch64")),
        all(
            target_pointer_width = "64",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
))]
mod imp {
    use super::{ChildSignal, Disposition, HANDLER_MASK, layout};
    #[cfg(feature = "plugin")]
    use fandhe_container_plugin::{ForwardSignal, forward_to_running_plugins};
    use std::io;
    use std::sync::atomic::{AtomicU32, Ordering};

    const SIG_IGN: usize = 1;
    const SIG_DFL: usize = 0;

    unsafe extern "C" {
        // SAFETY（宣言そのものの妥当性）: POSIX の `int sigaction(int, const struct sigaction *, struct sigaction *)`。
        // `layout::SigAction` は上記ヘッダのレイアウトと同一（サイズは const assert で固定）。
        fn sigaction(sig: i32, act: *const layout::SigAction, old: *mut layout::SigAction) -> i32;
        // SAFETY（宣言そのものの妥当性）: POSIX の `int raise(int)`。
        fn raise(sig: i32) -> i32;
    }

    // SAFETY（宣言そのものの妥当性）: 試験専用の fork ラッパー用宣言（feature `signal-test-support` のときだけ）。POSIX の
    // `pid_t fork(void)`・`void _exit(int)`・`pid_t waitpid(pid_t, int *, int)`・`int kill(pid_t, int)`。
    // `pid_t` は Linux・macOS とも `int`（32 ビット）。
    #[cfg(feature = "signal-test-support")]
    unsafe extern "C" {
        fn fork() -> i32;
        fn _exit(code: i32) -> !;
        fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        fn kill(pid: i32, sig: i32) -> i32;
    }

    /// 転送ハンドラを登録したプロセスの pid（未登録は 0）。fork した子が親の登録表のコピーで plugin へ
    /// 誤転送しないよう、ハンドラが自分の pid と照合する（PLUG-7）。
    static OWNER_PID: AtomicU32 = AtomicU32::new(0);

    /// 登録したプロセス自身のときだけ転送してよいか。未登録（0）は転送しない側に倒す（fail-closed）。
    #[cfg_attr(not(feature = "plugin"), allow(dead_code))] // 転送は plugin feature のときだけ（#3204）
    fn is_owner(owner: u32, current: u32) -> bool {
        owner != 0 && owner == current
    }

    /// 受けたシグナルを plugin へ転送し、既定動作へ戻った同じシグナルを自分へ再送する固定ハンドラ（PLUG-7）。
    /// `SA_RESETHAND` で進入時に既定動作へ戻っており、ハンドラ中は当該シグナルがブロックされるため、
    /// 再送は保留され、戻った時点で配送されて既定動作（終了）になる。errno は再送で終了するため退避しない。
    /// async-signal-safe な操作（atomic・`kill`・`raise`・`tcsetattr`）だけを行う。
    ///
    /// 登録したプロセス自身（[`OWNER_PID`]）でだけ転送する。fork した子（exec 前）は親の登録表のコピーを
    /// 持ち、`setpgid` 前の窓で端末の Ctrl-C を受け得るため、誤配送を避けて転送せずに再送だけを行う。
    /// pid の取得は `std::process::id()`（glibc 2.25 以降は pid をキャッシュせず syscall で取得するため、
    /// fork 後の子でも正しい）。`sa_mask`（[`HANDLER_MASK`]）に転送対象の 3 シグナルを入れてあるため、実行中に別の転送対象は割り込まない。
    extern "C" fn forward_and_reraise(sig: i32) {
        #[cfg(target_os = "linux")]
        restore_terminal();
        // `std::process::id()` は `getpid(2)` の直接呼び出しで async-signal-safe（割り当て・ロックなし）。
        // plugin feature が無効なら転送先が無く、再送だけを行う（PLUG-3）。ハンドラの登録と継承した
        // SIGCHLD の SIG_IGN の解除は feature に関係なく残す（子の自動回収で wait できなくなるのを防ぐ）。
        #[cfg(feature = "plugin")]
        if is_owner(OWNER_PID.load(Ordering::SeqCst), std::process::id())
            && let Some(forward) = ForwardSignal::from_raw(sig)
        {
            let _ = forward_to_running_plugins(forward);
        }
        // SAFETY: 値渡しの整数のみでメモリ安全上の前提を持たない。`raise` は async-signal-safe。戻り値は
        // 使わない（終了に向かう経路で、失敗しても呼び出し側にできることがない）。
        let _ = unsafe { raise(sig) };
    }

    /// 固定の記録ハンドラが受信番号を残す先（feature `signal-test-support`。結合試験の plugin 役用）。
    #[cfg(feature = "signal-test-support")]
    static RECORDED: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);

    /// 受信したシグナル番号を [`RECORDED`] へ store するだけの固定ハンドラ（async-signal-safe）。
    #[cfg(feature = "signal-test-support")]
    extern "C" fn record_for_test(sig: i32) {
        RECORDED.store(sig, std::sync::atomic::Ordering::SeqCst);
    }

    // SAFETY（宣言そのものの妥当性）: `int prctl(int option, ...)`（glibc・musl とも）。可変長引数として宣言する
    // （非可変長で宣言して呼ぶと、可変長引数の渡し方が異なる ABI で未定義動作になる）。可変長部は
    // `unsigned long`（LP64 で u64）なので呼び出し側は u64 で渡す。
    #[cfg(target_os = "linux")]
    unsafe extern "C" {
        fn prctl(option: i32, ...) -> i32;
    }

    /// include/uapi/linux/prctl.h の `PR_SET_PDEATHSIG`（1）。
    #[cfg(target_os = "linux")]
    const PR_SET_PDEATHSIG: i32 = 1;
    /// 親の終了で受けるシグナル `SIGKILL`（Linux で 9。`asm-generic/signal.h`）。
    #[cfg(target_os = "linux")]
    const PDEATHSIG_SIGKILL: u64 = 9;

    /// 親が終了したら呼び出しプロセスへ `SIGKILL` が届くようにする（`PR_SET_PDEATHSIG`。SUP-6・REPAIR-5）。
    ///
    /// `exec` が委譲スコープで再実行した子が、親 CLI の終了（SIGTERM・SIGHUP・SIGKILL を含む）に追従して止まるために
    /// 子の入口で 1 回呼ぶ。子の worker とコマンドは core が同じ設定を持つため、子が落ちれば連鎖して止まる。
    /// 設定は呼び出したスレッドの親（生成したスレッド）に結びつく。呼び出し後の親の生存確認は呼び出し側の責務。
    #[cfg(target_os = "linux")]
    pub(crate) fn set_parent_death_sigkill() -> io::Result<()> {
        // SAFETY: 引数は整数のみでポインタを渡さない。呼び出したスレッドの `pdeath_signal` を設定するだけで、
        // メモリ・fd には触れない。
        let rc = unsafe { prctl(PR_SET_PDEATHSIG, PDEATHSIG_SIGKILL, 0u64, 0u64, 0u64) };
        if rc == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// `struct termios` の入れ物（Linux の glibc・musl とも 60 バイト・4 バイト境界）。中身は読まず、変更は libc に任せる。
    #[cfg(target_os = "linux")]
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Termios([u32; 15]);

    // SAFETY（宣言そのものの妥当性）: POSIX の `int tcgetattr(int, struct termios *)`・
    // `int tcsetattr(int, int, const struct termios *)` と、glibc・musl の `void cfmakeraw(struct termios *)`。
    // `Termios` の大きさと境界は libc の `struct termios` と同じ（`libc_abi` で照合）。
    #[cfg(target_os = "linux")]
    unsafe extern "C" {
        fn tcgetattr(fd: i32, termios: *mut Termios) -> i32;
        fn tcsetattr(fd: i32, actions: i32, termios: *const Termios) -> i32;
        fn cfmakeraw(termios: *mut Termios);
    }

    #[cfg(target_os = "linux")]
    const STDIN_FILENO: i32 = 0;
    /// 待たずに反映する（出力の詰まった端末で止まらない）。
    #[cfg(target_os = "linux")]
    const TCSANOW: i32 = 0;

    /// raw モードにする前の標準入力の端末の設定。ハンドラが読むので、一度入れたら変えない。
    #[cfg(target_os = "linux")]
    static SAVED_TERMINAL: std::sync::OnceLock<Termios> = std::sync::OnceLock::new();

    /// 保存した設定があれば端末へ戻す。ハンドラからも呼ぶ（`OnceLock::get` はブロックせず、`tcsetattr` は POSIX の
    /// async-signal-safe の一覧にある）。失敗は端末が消えたときで、できることが無いので捨てる。
    #[cfg(target_os = "linux")]
    fn restore_terminal() {
        if let Some(saved) = SAVED_TERMINAL.get() {
            // SAFETY: `saved` は `tcgetattr` が埋めた `'static` の領域で、入れた後は誰も書かない。`tcsetattr` は読むだけ。
            let _ = unsafe { tcsetattr(STDIN_FILENO, TCSANOW, saved) };
        }
    }

    /// 標準入力の端末を raw モードにしている間の印。drop で元の設定へ戻す（SUP-6・#5863）。
    ///
    /// - SIGINT・SIGTERM・SIGHUP で終わるときは [`forward_and_reraise`] が戻す
    /// - SIGKILL と、ハンドラの無いほかのシグナルで終わったときは戻せない（利用者が `stty sane` で直す）
    #[cfg(target_os = "linux")]
    pub(crate) struct RawStdin(());

    #[cfg(target_os = "linux")]
    impl RawStdin {
        /// 標準入力の端末を raw モードにする。
        /// - 前提: プロセスで 1 回だけ、中継のスレッドを作る前に呼ぶ（別のスレッドのハンドラが戻した後に raw にしない）
        /// - エラー: 標準入力が端末でない・2 回目の呼び出し
        pub(crate) fn enter() -> io::Result<Self> {
            let mut saved = Termios([0; 15]);
            // SAFETY: `saved` は呼び出し中有効で書き込み可能な、`struct termios` と同じ大きさ・境界の領域。
            if unsafe { tcgetattr(STDIN_FILENO, &mut saved) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = saved;
            // SAFETY: `raw` は `tcgetattr` が埋めた値の写しで、呼び出し中有効かつ書き込み可能。
            unsafe { cfmakeraw(&mut raw) };
            // 設定を変える前に保存する（変えた直後のシグナルでもハンドラが戻せる）。
            SAVED_TERMINAL
                .set(saved)
                .map_err(|_| io::Error::from(io::ErrorKind::AlreadyExists))?;
            let guard = Self(());
            // SAFETY: `raw` は初期化済みで呼び出し中有効。`tcsetattr` は読むだけ。
            if unsafe { tcsetattr(STDIN_FILENO, TCSANOW, &raw) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(guard)
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for RawStdin {
        fn drop(&mut self) {
            restore_terminal();
        }
    }

    /// `sig` に転送用の固定ハンドラ（`forward_and_reraise`）を登録する（[`install`] の規則に従う）。
    pub(crate) fn install_forwarding_handler(sig: i32) -> io::Result<Disposition> {
        // ハンドラが動き得るようになる前に所有者を記録する（照合が常に「所有者あり」で始まるように）。
        OWNER_PID.store(std::process::id(), Ordering::SeqCst);
        install(sig, forward_and_reraise, true)
    }

    /// `sig` に記録用の固定ハンドラ（`record_for_test`）を登録する（[`install`] の規則に従う）。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn install_recording_handler(sig: i32) -> io::Result<Disposition> {
        install(sig, record_for_test, true)
    }

    /// 試験専用: 継承した `SIG_IGN` を上書きして記録用ハンドラを登録する（plugin 役が `SIG_IGN` を継承しても
    /// 転送された SIGHUP を観測できるようにする）。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn install_recording_handler_overriding_ignore(sig: i32) -> io::Result<Disposition> {
        install(sig, record_for_test, false)
    }

    /// 記録用ハンドラが最後に受けたシグナル番号（未受信は 0）。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn recorded_signal() -> i32 {
        RECORDED.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// `sig` に `handler` を登録する。起動時に `SIG_IGN` なら上書きしない。登録は `SA_RESETHAND`
    /// （ハンドラ進入時に既定動作へ戻す）と `SA_RESTART`・空のマスク。`handler` は本モジュール内の固定
    /// ハンドラに限る（非公開。外から任意の関数を渡せないようにする）。
    ///
    /// `respect_ignored` が false のときは継承した `SIG_IGN` も上書きする（試験専用の登録だけが使う）。
    /// `sa_mask` には [`HANDLER_MASK`] を入れる（記録ハンドラにも同じマスクが入るが害はない）。
    fn install(
        sig: i32,
        handler: extern "C" fn(i32),
        respect_ignored: bool,
    ) -> io::Result<Disposition> {
        let mask = layout::mask_of(&HANDLER_MASK)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut old = layout::empty();
        // SAFETY: `act` は NULL（取得のみ）、`old` は呼び出し中有効なスタック上の書き込み可能な領域。
        if unsafe { sigaction(sig, std::ptr::null(), &mut old) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if respect_ignored && old.handler == SIG_IGN {
            return Ok(Disposition::KeptIgnored);
        }
        let mut act = layout::empty();
        act.handler = handler as usize;
        act.mask = mask;
        act.flags = layout::SA_RESETHAND | layout::SA_RESTART;
        // SAFETY: `act` は初期化済みで呼び出し中有効、`old` の取得は不要なため NULL。`handler` は
        // `extern "C" fn(i32)` で、シグナルハンドラの ABI と一致する。登録したハンドラは任意のスレッドに
        // 割り込んで実行されるため、async-signal-safe が不変条件になる。`handler` は本モジュール内の固定の
        // 関数（`forward_and_reraise`・`record_for_test`）に限られ、いずれも割り当て・ロック・panic・添字アクセスを
        // せず atomic・`kill`・`raise`・`tcsetattr` だけを使う（モジュール冒頭の契約）。固定ハンドラの追加・変更でも保つこと。
        if unsafe { sigaction(sig, &act, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Disposition::Installed)
    }

    /// 継承した `SIGCHLD` の `SIG_IGN`・`SA_NOCLDWAIT` を `SIG_DFL` へ戻す（どちらでもなければ変更しない）。
    ///
    /// どちらかだとカーネルが子を自動回収し、plugin の登録表に残った pid が回収後に再利用され得る
    /// （`fandhe_container_plugin` の `signal_forward` の「制限」）。Linux は execve で全シグナルの `sa_flags` を 0 にする
    /// （`kernel/signal.c` の `flush_signal_handlers`）ため継承し得るのは `SIG_IGN` だけ。macOS の xnu は exec で
    /// `P_NOCLDWAIT` を消さず（`bsd/kern/kern_sig.c` の `execsigs`・`kern_exec.c`）、`sigaction` の読み戻しはそこから
    /// `SA_NOCLDWAIT` を再構成するため、ハンドラが `SIG_DFL` でも自動回収が残り得る。照合しきれない OS 差は
    /// 戻す側に倒す（fail-closed）ため、`SA_NOCLDWAIT` も戻す（出典: xnu-11215.1.10）。
    pub(crate) fn reset_child_signal_if_ignored() -> io::Result<ChildSignal> {
        reset_if_ignored(layout::SIGCHLD)
    }

    /// 継承した設定のうち、自動回収につながるもの（`SIG_IGN`・`SA_NOCLDWAIT`）か。どちらでもなければ None。
    fn child_reset_reason(handler: usize, flags: i32) -> Option<ChildSignal> {
        if handler == SIG_IGN {
            Some(ChildSignal::ResetFromIgnored)
        } else if flags & layout::SA_NOCLDWAIT != 0 {
            Some(ChildSignal::ResetFromNoCldWait)
        } else {
            None
        }
    }

    /// `sig` が `SIG_IGN` または `SA_NOCLDWAIT` なら `SIG_DFL`（フラグ 0・空のマスク）へ戻す。
    fn reset_if_ignored(sig: i32) -> io::Result<ChildSignal> {
        let mut old = layout::empty();
        // SAFETY: `act` は NULL（取得のみ）、`old` は呼び出し中有効なスタック上の書き込み可能な領域。
        if unsafe { sigaction(sig, std::ptr::null(), &mut old) } != 0 {
            return Err(io::Error::last_os_error());
        }
        let Some(reason) = child_reset_reason(old.handler, old.flags) else {
            return Ok(ChildSignal::Kept);
        };
        let mut act = layout::empty();
        act.handler = SIG_DFL;
        // SAFETY: `act` は初期化済み（`SIG_DFL`・フラグ 0・空のマスク）で呼び出し中有効、`old` の取得は
        // 不要なため NULL。ハンドラ関数を登録しないため async-signal-safety の前提を持たない。
        if unsafe { sigaction(sig, &act, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(reason)
    }

    /// テスト専用: `sig` を `SIG_IGN` にする（[`reset_if_ignored`] の照合用と、feature `signal-test-support` の
    /// 結合試験で隔離した子プロセスの SIGCHLD を無視にするため。ユニットテストからは SIGCHLD に使わない）。
    #[cfg(any(test, feature = "signal-test-support"))]
    pub(super) fn set_ignored_for_test(sig: i32) -> io::Result<()> {
        let mut act = layout::empty();
        act.handler = SIG_IGN;
        // SAFETY: `act` は初期化済みで呼び出し中有効、`old` の取得は不要なため NULL。ハンドラ関数を
        // 登録しない。
        if unsafe { sigaction(sig, &act, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// テスト専用: [`reset_if_ignored`] を任意のシグナルで呼ぶ（プロセス全体の SIGCHLD を変えずに照合する）。
    #[cfg(test)]
    pub(super) fn reset_if_ignored_for_test(sig: i32) -> io::Result<ChildSignal> {
        reset_if_ignored(sig)
    }

    /// テスト専用: `sig` の現在の設定（ハンドラ値・フラグ）を読み出す（登録内容の読み戻し照合用）。
    #[cfg(test)]
    pub(super) fn current(sig: i32) -> io::Result<(usize, i32)> {
        let mut old = layout::empty();
        // SAFETY: `act` は NULL（取得のみ）、`old` は呼び出し中有効なスタック上の書き込み可能な領域。
        if unsafe { sigaction(sig, std::ptr::null(), &mut old) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((old.handler, old.flags))
    }

    /// テスト専用: `sig` の `sa_mask` の先頭 word（読み戻し照合用）。
    #[cfg(test)]
    pub(super) fn current_mask(sig: i32) -> io::Result<u64> {
        let mut old = layout::empty();
        // SAFETY: `act` は NULL（取得のみ）、`old` は呼び出し中有効なスタック上の書き込み可能な領域。
        if unsafe { sigaction(sig, std::ptr::null(), &mut old) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(layout::mask_first_word(&old))
    }

    /// テスト専用: 所有者 pid と照合の判定（ユニットテスト用）。
    #[cfg(test)]
    pub(super) fn owner_pid_for_test() -> u32 {
        OWNER_PID.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn is_owner_for_test(owner: u32, current: u32) -> bool {
        is_owner(owner, current)
    }

    #[cfg(test)]
    pub(super) fn child_reset_reason_for_test(handler: usize, flags: i32) -> Option<ChildSignal> {
        child_reset_reason(handler, flags)
    }

    /// テスト専用: 転送用の固定ハンドラの値（読み戻し照合の期待値）。
    #[cfg(test)]
    pub(super) fn forwarding_handler_value() -> usize {
        forward_and_reraise as extern "C" fn(i32) as usize
    }

    /// 結合試験専用（feature `signal-test-support`）: 自プロセスの SIGCHLD を `SIG_IGN` にする（継承した
    /// `SIG_IGN` の再現。隔離した子プロセスの役からだけ呼ぶ）。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn ignore_child_signal_for_test() -> io::Result<()> {
        set_ignored_for_test(layout::SIGCHLD)
    }

    /// `waitpid` の `WNOHANG`（Linux・macOS とも 1。`sys/wait.h`）。
    #[cfg(feature = "signal-test-support")]
    const WNOHANG: i32 = 1;
    /// `SIGKILL`（Linux・macOS とも 9）。
    #[cfg(feature = "signal-test-support")]
    const SIGKILL: i32 = 9;
    /// `EINTR`（Linux・macOS とも 4）。
    #[cfg(feature = "signal-test-support")]
    const EINTR: i32 = 4;
    /// SIGKILL 後の回収を待つ上限（REPAIR-5）。
    #[cfg(feature = "signal-test-support")]
    const REAP_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

    /// 結合試験専用（feature `signal-test-support`）: fork した子で `sig` を自分へ送り、子の終了を `limit` まで
    /// 待って、シグナル終了ならその番号（`Some`）、通常終了なら `None` を返す（PLUG-7）。
    ///
    /// fork した子は exec 前に親の転送ハンドラと登録表のコピーを持つ。その子がシグナルを受けても plugin へ
    /// 転送せず、再送だけで終了することを親役の試験で確かめるために使う。期限（REPAIR-5）を超えたら子を
    /// SIGKILL して回収し、`TimedOut` を返す。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn fork_and_raise_for_test(
        sig: i32,
        limit: std::time::Duration,
    ) -> io::Result<Option<i32>> {
        use std::os::unix::process::ExitStatusExt;
        // SAFETY: `fork` は引数を取らない。多スレッドのプロセスで呼ぶため、子は fork 直後に
        // async-signal-safe な関数（`raise`・`_exit`）だけを呼び、割り当て・ロック・アンワインドを伴う
        // Rust のコードへ戻らない（`_exit` は戻らない）。親は戻り値の pid だけを使う。
        let pid = unsafe { fork() };
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            // SAFETY: 値渡しの整数のみ。シグナルで終了する想定で、戻った場合も `_exit` で Rust ランタイムを
            // 経由せず終了する（終了コード 97 は「シグナルで終了しなかった」ことを示す）。
            unsafe {
                let _ = raise(sig);
                _exit(97)
            }
        }
        let start = std::time::Instant::now();
        let mut status = 0i32;
        loop {
            // SAFETY: `status` は呼び出し中有効なスタック上の書き込み可能な領域。`pid` は本関数が fork した
            // 子で、未回収の間は再利用されない。
            let r = unsafe { waitpid(pid, &mut status, WNOHANG) };
            if r == pid {
                return Ok(std::process::ExitStatus::from_raw(status).signal());
            }
            if r < 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(EINTR) {
                    return Err(e);
                }
            }
            if start.elapsed() >= limit {
                // SAFETY: 未回収の自分の子（pid は再利用されない）への SIGKILL。
                let killed = unsafe { kill(pid, SIGKILL) };
                let kill_err = (killed != 0).then(io::Error::last_os_error);
                // 強制終了後の回収も期限つき（REPAIR-5）。無期限の `waitpid` にしない。
                let reap_start = std::time::Instant::now();
                loop {
                    // SAFETY: `status` は呼び出し中有効なスタック上の書き込み可能な領域。`pid` は未回収の自分の子。
                    let r = unsafe { waitpid(pid, &mut status, WNOHANG) };
                    if r == pid {
                        break;
                    }
                    if r < 0 && io::Error::last_os_error().raw_os_error() != Some(EINTR) {
                        break;
                    }
                    if reap_start.elapsed() >= REAP_LIMIT {
                        return Err(io::Error::other(format!(
                            "child {pid} not reaped within {REAP_LIMIT:?} after SIGKILL"
                        )));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                return Err(match kill_err {
                    Some(e) => io::Error::other(format!("SIGKILL to child {pid} failed: {e}")),
                    None => io::Error::from(io::ErrorKind::TimedOut),
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    /// 自前の FFI 宣言を `libc` と照合する試験専用モジュール（MVM-4・REPAIR-7・REPAIR-12）。
    ///
    /// 宣言の誤り（構造体のずれ・定数の取り違え・引数型の違い）をコンパイル時に検出する。`imp` の非公開の
    /// 宣言を直接参照するため `imp` の子として置く。期待値は常に `libc::X` で、関数は呼ばず
    /// （関数ポインタ定数への代入で型だけを照合する）、新しい `unsafe` は無い。食い違いが出たら試験を合わせず
    /// 宣言の誤りとして直す。方式は `docs/design/ffi-libc-check.md`。対象外: `REAP_LIMIT`（FFI ではない）、
    /// `mask_of` のビット規則（照合に `sigaddset` 等の呼び出しが要り方針に反する。読み戻し試験
    /// `plug7_installed_handler_reads_back_with_forwarded_signal_mask` が 0x204003 で検証する）。ハンドラは `libc` に
    /// 型付きのハンドラ型が無いため、引数の型 `c_int` だけを照合する。
    #[cfg(test)]
    mod libc_abi {
        use super::{SIG_DFL, SIG_IGN, layout};

        // --- 定数 ---
        // `sighandler_t` は `size_t`。自前は `usize`（同じ幅）。
        const _: () = assert!(SIG_IGN == libc::SIG_IGN);
        const _: () = assert!(SIG_DFL == libc::SIG_DFL);
        // 試験関数内のローカル定数（項目として参照できない）: `plug7_installed_handler_reads_back_with_forwarded_signal_mask`
        // の `SIGPROF`（27）と `plug7_forwarding_is_limited_to_the_registering_process` のリテラル 26（SIGVTALRM）。
        const _: () = assert!(libc::SIGPROF == 27);
        const _: () = assert!(libc::SIGVTALRM == 26);

        // --- 関数の型（呼ばない）---
        // 構造体へのポインタを含む `sigaction` は、自前側を自前の構造体、`libc` 側を `libc::sigaction` で書く
        // （構造体の同一性は `layout_libc_abi` が保証する）。
        const _: unsafe extern "C" fn(
            libc::c_int,
            *const layout::SigAction,
            *mut layout::SigAction,
        ) -> libc::c_int = super::sigaction;
        const _: unsafe extern "C" fn(
            libc::c_int,
            *const libc::sigaction,
            *mut libc::sigaction,
        ) -> libc::c_int = libc::sigaction;
        // `prctl` は可変長引数（`int prctl(int, ...)`）。関数の型ごと照合する。
        #[cfg(target_os = "linux")]
        const _: () = {
            assert!(super::PR_SET_PDEATHSIG == libc::PR_SET_PDEATHSIG);
            assert!(super::PDEATHSIG_SIGKILL == libc::SIGKILL as u64);
        };
        #[cfg(target_os = "linux")]
        const _: unsafe extern "C" fn(libc::c_int, ...) -> libc::c_int = super::prctl;
        #[cfg(target_os = "linux")]
        const _: unsafe extern "C" fn(libc::c_int, ...) -> libc::c_int = libc::prctl;
        // 端末（Linux）。`Termios` は中身を読まない入れ物なので、大きさと境界だけを照合する。
        #[cfg(target_os = "linux")]
        const _: () = {
            assert!(size_of::<super::Termios>() == size_of::<libc::termios>());
            assert!(align_of::<super::Termios>() == align_of::<libc::termios>());
            assert!(super::STDIN_FILENO == libc::STDIN_FILENO);
            assert!(super::TCSANOW == libc::TCSANOW);
        };
        #[cfg(target_os = "linux")]
        const _: unsafe extern "C" fn(libc::c_int, *mut super::Termios) -> libc::c_int =
            super::tcgetattr;
        #[cfg(target_os = "linux")]
        const _: unsafe extern "C" fn(libc::c_int, *mut libc::termios) -> libc::c_int =
            libc::tcgetattr;
        #[cfg(target_os = "linux")]
        const _: unsafe extern "C" fn(
            libc::c_int,
            libc::c_int,
            *const super::Termios,
        ) -> libc::c_int = super::tcsetattr;
        #[cfg(target_os = "linux")]
        const _: unsafe extern "C" fn(
            libc::c_int,
            libc::c_int,
            *const libc::termios,
        ) -> libc::c_int = libc::tcsetattr;
        #[cfg(target_os = "linux")]
        const _: unsafe extern "C" fn(*mut super::Termios) = super::cfmakeraw;
        #[cfg(target_os = "linux")]
        const _: unsafe extern "C" fn(*mut libc::termios) = libc::cfmakeraw;
        const _: unsafe extern "C" fn(libc::c_int) -> libc::c_int = super::raise;
        const _: unsafe extern "C" fn(libc::c_int) -> libc::c_int = libc::raise;
        const _: extern "C" fn(libc::c_int) = super::forward_and_reraise;

        // feature `signal-test-support` のときだけある宣言（`fork` 系と試験用の定数・ハンドラ）。
        #[cfg(feature = "signal-test-support")]
        mod test_support {
            use super::super::{EINTR, SIGKILL, WNOHANG};

            const _: () = assert!(WNOHANG == libc::WNOHANG);
            const _: () = assert!(SIGKILL == libc::SIGKILL);
            const _: () = assert!(EINTR == libc::EINTR);

            const _: unsafe extern "C" fn() -> libc::pid_t = super::super::fork;
            const _: unsafe extern "C" fn() -> libc::pid_t = libc::fork;
            const _: unsafe extern "C" fn(libc::c_int) -> ! = super::super::_exit;
            const _: unsafe extern "C" fn(libc::c_int) -> ! = libc::_exit;
            const _: unsafe extern "C" fn(
                libc::pid_t,
                *mut libc::c_int,
                libc::c_int,
            ) -> libc::pid_t = super::super::waitpid;
            const _: unsafe extern "C" fn(
                libc::pid_t,
                *mut libc::c_int,
                libc::c_int,
            ) -> libc::pid_t = libc::waitpid;
            const _: unsafe extern "C" fn(libc::pid_t, libc::c_int) -> libc::c_int =
                super::super::kill;
            const _: unsafe extern "C" fn(libc::pid_t, libc::c_int) -> libc::c_int = libc::kill;
            const _: extern "C" fn(libc::c_int) = super::super::record_for_test;
        }
    }
}

#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_env = "gnu", all(target_env = "musl", target_arch = "aarch64")),
        all(
            target_pointer_width = "64",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )
    )
)))]
mod imp {
    use super::{ChildSignal, Disposition};
    use std::io;

    /// 構造体レイアウトを確認していない OS・アーキテクチャでは変更しない（fail-closed）。
    pub(crate) fn reset_child_signal_if_ignored() -> io::Result<ChildSignal> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// 構造体レイアウトを確認していない OS・アーキテクチャでは登録しない（fail-closed）。
    pub(crate) fn install_forwarding_handler(_sig: i32) -> io::Result<Disposition> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// 確認していない OS・libc では設定しない（fail-closed。呼び出し側は exec を拒否する）。
    #[cfg(target_os = "linux")]
    pub(crate) fn set_parent_death_sigkill() -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// 確認していない OS・libc では raw モードにしない（fail-closed。値は作れない）。
    #[cfg(target_os = "linux")]
    pub(crate) struct RawStdin(());

    #[cfg(target_os = "linux")]
    impl RawStdin {
        pub(crate) fn enter() -> io::Result<Self> {
            Err(io::Error::from(io::ErrorKind::Unsupported))
        }
    }

    /// 構造体レイアウトを確認していない OS・アーキテクチャでは登録しない（fail-closed）。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn install_recording_handler(_sig: i32) -> io::Result<Disposition> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// 登録できないため常に 0（未受信）。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn recorded_signal() -> i32 {
        0
    }

    /// 構造体レイアウトを確認していない OS・アーキテクチャでは変更しない（fail-closed）。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn ignore_child_signal_for_test() -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// 登録できないため常に失敗（fail-closed）。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn install_recording_handler_overriding_ignore(
        _sig: i32,
    ) -> io::Result<Disposition> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// fork を試さず常に失敗（fail-closed）。
    #[cfg(feature = "signal-test-support")]
    pub(crate) fn fork_and_raise_for_test(
        _sig: i32,
        _limit: std::time::Duration,
    ) -> io::Result<Option<i32>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

#[cfg(target_os = "linux")]
pub(crate) use imp::{RawStdin, set_parent_death_sigkill};
#[cfg(feature = "signal-test-support")]
pub(crate) use imp::{
    fork_and_raise_for_test, ignore_child_signal_for_test, install_recording_handler,
    install_recording_handler_overriding_ignore, recorded_signal,
};
pub(crate) use imp::{install_forwarding_handler, reset_child_signal_if_ignored};

/// `cmd` の子が、親（呼び出しプロセス）の終了で `SIGKILL` を受けるようにする（`PR_SET_PDEATHSIG`。
/// `up` の `create` / `start` の子が親の終了後に残らないため。REPAIR-5）。
///
/// 子は exec の前に `prctl` を呼び、続けて実際の親が spawn 時の親のままであることを確かめる（設定前に親が
/// 終わっていた競合では exec せず失敗させ、`spawn` が `Err` になる。fail-closed）。`PR_SET_PDEATHSIG` は
/// 「親を生成したスレッド」の終了に結びつくため、呼び出しはプロセスの存続中に居続けるスレッド（`up` では main）で行うこと。
///
/// - 前提: `cmd` の実行ファイル（`up` では CLI 自身）は setuid / setgid でもファイル capability つきでもない。
///   カーネルはそれらの exec で設定を黙って外すため、子は親の終了に追従しなくなる（`PR_SET_PDEATHSIG(2const)`）。
/// - 確認していない環境（`imp` の対象外の libc・アーキテクチャ）: 設定が `Unsupported` となり `spawn` は失敗するため、
///   `up` は起動しない（fail-closed）。plugin crate の同名の設定は、分離の境界ではない後始末の補助として、
///   未対応のアーキテクチャでは設定を省いて起動を続ける（`crates/plugin/src/sys.rs`）。
#[cfg(target_os = "linux")]
pub(crate) fn bind_child_to_parent_lifetime(cmd: &mut std::process::Command) {
    use std::os::unix::process::CommandExt as _;
    let parent = std::process::id();
    // SAFETY: `pre_exec` のクロージャは fork 後・exec 前の子で動く。ここでは `prctl`（整数引数のみ。async-signal-safe）と
    // `getppid`（`parent_id`。割り当て・ロックなし）と整数比較だけを行い、メモリ・fd には触れない。
    // `parent`（Copy の u32）以外の状態を捕捉しない。
    unsafe {
        cmd.pre_exec(move || {
            set_parent_death_sigkill()?;
            if std::os::unix::process::parent_id() == parent {
                Ok(())
            } else {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }
        });
    }
}

// 対象は構造体レイアウトを確認済みの `imp`（実装側）と同じ cfg に揃える（x86_64 musl 等の fail-closed 側を
// 実装側の試験で検証したことにしない）。
#[cfg(all(
    test,
    any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_env = "gnu", all(target_env = "musl", target_arch = "aarch64")),
            all(
                target_pointer_width = "64",
                any(target_arch = "x86_64", target_arch = "aarch64")
            )
        )
    )
))]
mod tests {
    use super::*;

    /// EINVAL は Linux（asm-generic/errno-base.h）・macOS（sys/errno.h）とも 22。
    const EINVAL: i32 = 22;
    /// SIGWINCH は Linux・macOS とも 28。既定動作は無視で、テストハーネスの動作を乱さない。
    const SIGWINCH: i32 = 28;
    /// SIGURG（Linux 23・macOS 16）。既定動作は無視。プロセス全体の SIGCHLD を変えずに戻しの照合に使う。
    #[cfg(target_os = "linux")]
    const SIGURG: i32 = 23;
    #[cfg(target_os = "macos")]
    const SIGURG: i32 = 16;

    /// 範囲外のシグナル番号は OS のエラー（EINVAL）で失敗する。
    #[test]
    fn install_handler_rejects_invalid_signal_number() {
        let e = install_forwarding_handler(100_000).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(EINVAL));
    }

    /// PLUG-7: 登録したハンドラ値とフラグ（`SA_RESETHAND | SA_RESTART`）を OS から読み戻して照合する
    /// （構造体レイアウト・定数の取り違えを検出する）。Linux はカーネルが `SA_RESTORER` を加えて返すため、
    /// 期待するビットをマスクして照合する（macOS の差は本文のコメント）。
    #[test]
    fn plug7_installed_handler_reads_back_with_expected_flags() {
        let (before, _) = imp::current(SIGWINCH).unwrap();
        assert_eq!(before, 0, "SIGWINCH must start as SIG_DFL");
        assert_eq!(
            install_forwarding_handler(SIGWINCH).unwrap(),
            Disposition::Installed
        );
        let (handler, flags) = imp::current(SIGWINCH).unwrap();
        assert_eq!(handler, imp::forwarding_handler_value());
        // macOS（xnu）は読み戻しの `sa_flags` に `SA_RESETHAND` を含めない（`SA_RESTART` 等だけを再構成する）
        // ため、macOS では `SA_RESTART` だけを照合する。`SA_RESETHAND` が効くこと（ハンドラ後に既定動作で
        // 終了すること）は結合試験 `tests/signal_forward.rs` の親のシグナル終了で確かめている。
        #[cfg(target_os = "linux")]
        let want = layout::SA_RESETHAND | layout::SA_RESTART;
        #[cfg(target_os = "macos")]
        let want = layout::SA_RESTART;
        assert_eq!(flags & want, want);
    }

    /// PLUG-7・SUP-6: 登録後に読み戻した `sa_mask` に転送対象 3 シグナル（SIGHUP・SIGINT・SIGTERM）と SIGTTOU だけが
    /// 入っている。両 OS とも 0x204003（bit 0・1・14・21）。
    #[test]
    fn plug7_installed_handler_reads_back_with_forwarded_signal_mask() {
        const SIGPROF: i32 = 27;
        install_forwarding_handler(SIGPROF).unwrap();
        // 先頭 word だけを照合する（残りの word は読み戻し API が返さない）。
        let word = imp::current_mask(SIGPROF).unwrap();
        assert_eq!(word, 0x20_4003);
        // 自分自身（SIGPROF = 27）は含まない（sa_mask は追加で止めるシグナルだけ）。
        assert_eq!(word & (1 << (SIGPROF - 1)), 0);
        // 範囲外の番号は立てられない。
        assert!(layout::mask_of(&[0]).is_none());
        assert!(layout::mask_of(&[-1]).is_none());
        assert!(layout::mask_of(&[100_000]).is_none());
    }

    /// PLUG-7: 登録後の所有者 pid は自プロセスで、照合は所有者のときだけ真（0 は偽）。
    #[test]
    fn plug7_forwarding_is_limited_to_the_registering_process() {
        // SIGVTALRM（Linux・macOS とも 26）。他の試験が読み戻しの前提にする SIGWINCH とは分ける。
        install_forwarding_handler(26).unwrap();
        assert_eq!(imp::owner_pid_for_test(), std::process::id());
        assert!(imp::is_owner_for_test(5, 5));
        assert!(!imp::is_owner_for_test(5, 6));
        assert!(!imp::is_owner_for_test(0, 0));
        assert!(!imp::is_owner_for_test(0, 5));
    }

    /// PLUG-7: SIGCHLD を戻す条件は `SIG_IGN` または `SA_NOCLDWAIT`（macOS は exec で
    /// `P_NOCLDWAIT` が消えないため）。それ以外は変更しない。
    #[test]
    fn plug7_child_reset_reason_covers_ignore_and_nocldwait() {
        assert_eq!(
            imp::child_reset_reason_for_test(1, 0),
            Some(ChildSignal::ResetFromIgnored)
        );
        assert_eq!(
            imp::child_reset_reason_for_test(0, layout::SA_NOCLDWAIT),
            Some(ChildSignal::ResetFromNoCldWait)
        );
        assert_eq!(
            imp::child_reset_reason_for_test(0, layout::SA_RESTART),
            None
        );
        #[cfg(target_os = "linux")]
        assert_eq!(layout::SA_NOCLDWAIT, 2);
        #[cfg(target_os = "macos")]
        assert_eq!(layout::SA_NOCLDWAIT, 0x20);
    }

    /// PLUG-7: 転送対象は SIGHUP・SIGINT・SIGTERM（Linux・macOS 共通の番号）。
    #[test]
    fn plug7_forwarded_signals_are_hup_int_term() {
        assert_eq!(FORWARDED_SIGNALS, [1, 2, 15]);
    }

    /// PLUG-7: `SIG_IGN` のシグナルだけを `SIG_DFL`（フラグ 0）へ戻し、それ以外は変更しない。
    /// SIGCHLD そのものはテストプロセスの他の試験の子の回収に影響するため、同じ処理を SIGURG で照合する。
    #[test]
    fn plug7_reset_if_ignored_restores_default_only_when_ignored() {
        imp::set_ignored_for_test(SIGURG).unwrap();
        // フラグは Linux で `SA_RESTORER` が加わるため照合しない（ハンドラ値 `SIG_IGN` = 1 のみ）。
        assert_eq!(imp::current(SIGURG).unwrap().0, 1);
        assert_eq!(
            imp::reset_if_ignored_for_test(SIGURG).unwrap(),
            ChildSignal::ResetFromIgnored
        );
        let (handler, flags) = imp::current(SIGURG).unwrap();
        assert_eq!(handler, 0);
        assert_eq!(flags & (layout::SA_RESETHAND | layout::SA_RESTART), 0);
        assert_eq!(
            imp::reset_if_ignored_for_test(SIGURG).unwrap(),
            ChildSignal::Kept
        );
        // 範囲外の番号は OS のエラー（EINVAL）。
        let e = imp::reset_if_ignored_for_test(100_000).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(EINVAL));
    }

    /// SIGCHLD の番号は OS ごとの一次情報の値（Linux 17・macOS 20）。
    #[test]
    fn plug7_sigchld_number_matches_platform() {
        #[cfg(target_os = "linux")]
        assert_eq!(layout::SIGCHLD, 17);
        #[cfg(target_os = "macos")]
        assert_eq!(layout::SIGCHLD, 20);
    }
    /// 試験側の非公開定数を `libc` と照合する（方式は `docs/design/ffi-libc-check.md`）。`imp` 側の照合は
    /// `imp::libc_abi`。試験関数内のローカル定数（`SIGPROF`・26）は `imp::libc_abi` で照合している。
    mod libc_abi_fixtures {
        use super::*;

        const _: () = assert!(EINVAL == libc::EINVAL);
        const _: () = assert!(SIGWINCH == libc::SIGWINCH);
        const _: () = assert!(SIGURG == libc::SIGURG);
    }
}

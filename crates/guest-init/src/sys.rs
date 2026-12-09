//! `mount(2)` の薄いラッパー（`unsafe` はこのモジュールに閉じる。#1823 の事前承認の範囲・MAC-1）。
//!
//! ゲスト init が `/proc`・`/sys`・`/dev` と virtiofs の mount、および子の回収（`waitpid(-1)`。
//! pid は -1 固定・flags は 0 か `WNOHANG` の 2 値だけ。MAC-4・#2269）に使う。協調停止（MAC-4・#2270）の
//! ためのシグナル受信（`sigprocmask`・`sigtimedwait`）・全プロセスへの終了要求（`kill(-1)`）・`sync`・
//! `reboot(RB_POWER_OFF)`、cgroup v2 の mount とゲスト内 CLI の降格つき起動（[`spawn_dropped`]。MAC-4・CORE-3・#4658）
//! と、ゲスト内 CLI の中継の vsock の待ち受け（[`vsock`]。MAC-4・#2273）も持つ。
//! ホストを巻き込む `kill(-1)`・`reboot` は PID 1 以外では syscall を呼ばない。公開するのは用途別の安全な関数
//! （virtiofs・proc・sysfs・devtmpfs・`/run` の tmpfs）だけで、任意の flags / data は型の上で渡せない（`MS_BIND`・
//! `MS_MOVE`・`MS_REMOUNT` を呼び出し側が組めない。REPAIR-2）。`unsafe fn` は外へ出さない。`extern "C"` 宣言は自前（外部クレートを使わない）。`libc` との機械照合
//! （#1318・#2076）は試験専用モジュール `libc_abi` が const 評価で行い、固定値テストも併用する。
//!
//! virtiofs の mount 先は文字列パスではなく fd で固定する（#2268・#2080 P2-4・MAC-1・SEC-1）。`/` から
//! 要素ごとに `openat(O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)` で辿り（欠けた要素は `mkdirat`）、最後の fd を
//! `/proc/self/fd/<n>` として `mount(2)` の target に渡す。検査（open）と mount が同じ fd を指すので、
//! 途中の symlink への差し替えで mount 先がずれない。
//!
//! 定数は `O_DIRECTORY`・`O_NOFOLLOW` を除き x86_64 / aarch64 の Linux で同値（この 2 つはアーキごとに cfg で
//! 分ける）。他アーキテクチャへ流用しない（`SUPPORTED` が偽なら
//! `ENOSYS` を返して何も呼ばない）。`c_ulong` が u64 になる LP64 だけを対象にし、x32・ILP32 は `ENOSYS`
//! とする。

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write as _};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command};

/// 対応アーキテクチャ（定数を検証済みのもの）。
/// `c_ulong` が u64 になる LP64 に限る（x32・ILP32 は除外）。
const SUPPORTED: bool = cfg!(all(
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_pointer_width = "64"
));

/// 読み取り専用。
const MS_RDONLY: u64 = 1;
/// setuid / setgid を無効にする。
const MS_NOSUID: u64 = 2;
/// デバイスファイルを無効にする。
const MS_NODEV: u64 = 4;
/// 実行を禁止する。
const MS_NOEXEC: u64 = 8;
/// `open(2)` で制御端末にしない。値は asm-generic（x86_64・aarch64）のもので、`SUPPORTED` と同じ
/// 対象に cfg で閉じる（他 arch の値を流用しない。#3202・MVM-4）。
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub const O_NOCTTY: i32 = 0o400;
/// 対象外 arch では値を確かめていないため flag を付けない（0）。この arch では mount 系が `ENOSYS` を返し
/// init は先へ進まないので、コンソールの開き方の差は実害を生まない。
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub const O_NOCTTY: i32 = 0;

/// パス解決だけに使う fd を開く（読み書きはできない）。
const O_PATH: i32 = 0o10000000;
/// exec で子へ引き継がない（将来の子プロセスへ fd を漏らさない）。
pub const O_CLOEXEC: i32 = 0o2000000;
/// ディレクトリでなければ失敗する。値はアーキごとに違う（asm-generic と arm64 の uapi）。
#[cfg(target_arch = "x86_64")]
const O_DIRECTORY: i32 = 0o200000;
#[cfg(target_arch = "aarch64")]
const O_DIRECTORY: i32 = 0o40000;
/// 末尾要素が symlink なら辿らず失敗する。値はアーキごとに違う。
#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW: i32 = 0o100000;
/// 対象外 arch では `SUPPORTED` が偽で syscall を呼ばないため、値は使われない（0）。
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const O_DIRECTORY: i32 = 0;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const O_NOFOLLOW: i32 = 0;
/// `openat` の dirfd に渡す「カレントディレクトリ」（絶対パスでは無視される）。
const AT_FDCWD: i32 = -100;
/// 要素を開くときのフラグ。呼び出し側からは組めない（REPAIR-2）。
const OPEN_DIR_FLAGS: i32 = O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
/// 所有と mode を fd で変えるために開くときのフラグ（`O_RDONLY` = 0。`O_PATH` の fd は `fchown` できない）。
const READ_DIR_FLAGS: i32 = O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
/// 欠けた要素を作るときの mode（umask 前）。
const MKDIR_MODE: u32 = 0o755;

/// `ENOSYS`（Linux 共通）。
const ENOSYS: i32 = 38;
/// `EINVAL`（Linux 共通）。
const EINVAL: i32 = 22;
/// `ECHILD`（Linux 共通。回収できる子がいない）。
pub const ECHILD: i32 = 10;
/// `EINTR`（Linux 共通。シグナルで中断された）。
pub const EINTR: i32 = 4;
/// `waitpid` の flags。待たずに戻る。
const WNOHANG: i32 = 1;
/// `EAGAIN`（Linux 共通。`sigtimedwait` の期限切れ）。
pub const EAGAIN: i32 = 11;
/// `ESRCH`（Linux 共通。シグナルの送り先のプロセスが無い）。
pub const ESRCH: i32 = 3;
/// `EPERM`（Linux 共通。PID 1 でないときの停止系 syscall の拒否に使う）。
const EPERM: i32 = 1;
/// `SIGKILL`（x86_64・aarch64 で同値）。
const SIGKILL: i32 = 9;
/// `SIGTERM`（同上）。
const SIGTERM: i32 = 15;
/// `SIGCHLD`（x86_64・aarch64 の Linux で 17）。
const SIGCHLD: i32 = 17;
/// `SIGPWR`（x86_64・aarch64 の Linux で 30。停止要求として使う。mips・alpha 等では値が違うため流用しない）。
const SIGPWR: i32 = 30;
/// `sigprocmask` の how。ブロック集合に加える。
const SIG_BLOCK: i32 = 0;
/// `sigprocmask` の how。ブロック集合を置き換える（降格つき起動の子でマスクを空へ戻す。#4658）。
const SIG_SETMASK: i32 = 2;
/// `reboot(2)` の cmd。電源断（`LINUX_REBOOT_CMD_POWER_OFF`）。
const RB_POWER_OFF: u32 = 0x4321_fedc;
/// `prctl` の option（試験専用）。子孫の孤児の再親付け先を自分にする。
#[cfg(test)]
const PR_SET_CHILD_SUBREAPER: i32 = 36;
/// `prctl` の option（試験専用）。subreaper の設定を読み戻す。
#[cfg(test)]
const PR_GET_CHILD_SUBREAPER: i32 = 37;

unsafe extern "C" {
    // SAFETY（宣言そのものの妥当性）: `int mount(const char *source, const char *target,
    // const char *fstype, unsigned long flags, const void *data)`。`c_ulong` は LP64（x86_64・aarch64 の
    // Linux。glibc / musl）で u64。
    fn mount(
        source: *const core::ffi::c_char,
        target: *const core::ffi::c_char,
        fstype: *const core::ffi::c_char,
        flags: u64,
        data: *const core::ffi::c_void,
    ) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int openat(int dirfd, const char *path, int flags, ...)`。
    // 可変長引数は `O_CREAT`・`O_TMPFILE` のときだけ読まれ、本モジュールは常に渡さない。
    fn openat(dirfd: i32, path: *const core::ffi::c_char, flags: i32, ...) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int mkdirat(int dirfd, const char *path, mode_t mode)`。
    // `mode_t` は Linux で u32。
    fn mkdirat(dirfd: i32, path: *const core::ffi::c_char, mode: u32) -> i32;

    // SAFETY（宣言そのものの妥当性）: `pid_t waitpid(pid_t pid, int *wstatus, int options)`。
    // `pid_t` は Linux で i32。
    fn waitpid(pid: i32, wstatus: *mut i32, options: i32) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int kill(pid_t pid, int sig)`。`pid_t` は Linux で i32。
    fn kill(pid: i32, sig: i32) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int sigprocmask(int how, const sigset_t *set, sigset_t *oldset)`。
    // `sigset_t` は glibc・musl とも 128 バイト（`SigSet` と同じ配置）。単一スレッド（スレッドを作る前）から
    // だけ呼ぶ（マルチスレッドの挙動は未規定のため）。
    fn sigprocmask(how: i32, set: *const SigSet, oldset: *mut SigSet) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int sigtimedwait(const sigset_t *set, siginfo_t *info,
    // const struct timespec *timeout)`。info は常に null を渡す（情報を受け取らない）ため型は `c_void`。
    fn sigtimedwait(
        set: *const SigSet,
        info: *mut core::ffi::c_void,
        timeout: *const Timespec,
    ) -> i32;

    // SAFETY（宣言そのものの妥当性）: `void sync(void)`。
    fn sync();

    // SAFETY（宣言そのものの妥当性）: glibc / musl の `int reboot(int cmd)`（magic はライブラリが補う）。
    fn reboot(cmd: i32) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int prctl(int option, ...)`。試験専用で、本モジュールは
    // `PR_SET_CHILD_SUBREAPER`・`PR_GET_CHILD_SUBREAPER` だけを、残りの引数を 4 つの u64 / ポインタで渡す。
    #[cfg(test)]
    fn prctl(option: i32, ...) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int setgroups(size_t size, const gid_t *list)`。`size_t` は LP64 で
    // usize、`gid_t` は Linux で u32。
    fn setgroups(size: usize, list: *const u32) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int setgid(gid_t gid)`・`int setuid(uid_t uid)`。どちらも u32。
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int getresuid(uid_t *r, uid_t *e, uid_t *s)`・`getresgid` も同形。
    fn getresuid(ruid: *mut u32, euid: *mut u32, suid: *mut u32) -> i32;
    fn getresgid(rgid: *mut u32, egid: *mut u32, sgid: *mut u32) -> i32;

    // SAFETY（宣言そのものの妥当性）: `int getgroups(int size, gid_t list[])`。size 0 なら list を読み書きせず件数を返す。
    fn getgroups(size: i32, list: *mut u32) -> i32;
}

/// カーネルの `sigset_t` を包む glibc・musl の 1024 bit の集合（128 バイト）。
#[repr(C)]
struct SigSet([u64; 16]);

impl SigSet {
    /// 空集合。
    const fn empty() -> Self {
        Self([0; 16])
    }

    /// シグナル番号（1..=64）を加える。範囲外は何もしない。
    fn add(&mut self, sig: i32) {
        if (1..=64).contains(&sig) {
            let idx = usize::try_from((sig - 1) / 64).unwrap_or(0);
            let bit = u32::try_from((sig - 1) % 64).unwrap_or(0);
            if let Some(w) = self.0.get_mut(idx) {
                *w |= 1u64 << bit;
            }
        }
    }
}

/// `struct timespec`（LP64 の Linux。x86_64・aarch64 の glibc・musl で `{ i64, i64 }`）。
#[repr(C)]
struct Timespec {
    tv_sec: i64,
    tv_nsec: i64,
}

fn cstring(bytes: &[u8]) -> io::Result<CString> {
    // NUL を含む入力は EINVAL にする（カーネルへ切り詰めた文字列を渡さない）。
    CString::new(bytes).map_err(|_| io::Error::from_raw_os_error(EINVAL))
}

/// 1 要素の名前だけを許す（空・`.`・`..`・`/` を含む・NUL を含むものは EINVAL）。
/// `MountPoint` の検証に加えた多重防御で、親 fd の外へ出る解決を作らない。
fn single_element(name: &str) -> io::Result<CString> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return Err(io::Error::from_raw_os_error(EINVAL));
    }
    cstring(name.as_bytes())
}

fn wrap_fd(rc: i32) -> io::Result<OwnedFd> {
    if rc >= 0 {
        // SAFETY: `rc` は直前に成功した fd を返す syscall（`openat`・`socket`・`accept4`）の戻り値で、
        // 他に所有者がいない。
        Ok(unsafe { OwnedFd::from_raw_fd(rc) })
    } else {
        // 直後に errno を取る（間に libc 呼び出しを挟まない）。
        Err(io::Error::last_os_error())
    }
}

fn open_dir_at(dirfd: i32, path: &CString, flags: i32) -> io::Result<OwnedFd> {
    if !SUPPORTED {
        return Err(io::Error::from_raw_os_error(ENOSYS));
    }
    // SAFETY: `path` は NUL 終端の `CString` でこの呼び出しが戻るまで生存する。`dirfd` は呼び出し元の
    // `BorrowedFd`（借用中は有効）か `AT_FDCWD`。`flags` は本モジュールの定数（`OPEN_DIR_FLAGS`・
    // `READ_DIR_FLAGS`）だけで `O_CREAT` を含まないので可変長引数は読まれない。errno は `wrap_fd` が直後に取る。
    let rc = unsafe { openat(dirfd, path.as_ptr(), flags) };
    wrap_fd(rc)
}

/// `/` を symlink を辿らずに開く（fd 起点の辿りの出発点。MAC-1）。
pub fn open_root_dir() -> io::Result<OwnedFd> {
    open_dir_at(AT_FDCWD, &cstring(b"/")?, OPEN_DIR_FLAGS)
}

/// `parent` 直下の実ディレクトリ `name` を開く。symlink・非ディレクトリは `ENOTDIR` で失敗する。
pub fn open_child_dir(parent: BorrowedFd<'_>, name: &str) -> io::Result<OwnedFd> {
    let name = single_element(name)?;
    open_dir_at(parent.as_raw_fd(), &name, OPEN_DIR_FLAGS)
}

/// `parent` 直下の実ディレクトリ `name` を読み取りで開く（`fchown`・`fchmod`・`fstat` 用。MAC-4・#5309）。
/// symlink・非ディレクトリは失敗する（`ELOOP` か `ENOTDIR`）。
pub fn open_child_dir_readable(parent: BorrowedFd<'_>, name: &str) -> io::Result<File> {
    let name = single_element(name)?;
    open_dir_at(parent.as_raw_fd(), &name, READ_DIR_FLAGS).map(File::from)
}

/// `parent` 直下にディレクトリ `name` を作る（mode 0o755）。既存なら `EEXIST`。
pub fn mkdir_child(parent: BorrowedFd<'_>, name: &str) -> io::Result<()> {
    let name = single_element(name)?;
    if !SUPPORTED {
        return Err(io::Error::from_raw_os_error(ENOSYS));
    }
    // SAFETY: `name` は NUL 終端の `CString` でこの呼び出しが戻るまで生存し、`parent` は借用中有効な fd。
    // mkdirat(2) はポインタ先を読むだけで保持しない。errno は直後に取る。
    let rc = unsafe { mkdirat(parent.as_raw_fd(), name.as_ptr(), MKDIR_MODE) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// 任意の子（pid -1）を 1 つ回収する（MAC-4・#2269）。PID 1 の回収ループ（`reap`）が `init` の
/// `LinuxWaiter` 経由で呼ぶ。`nohang` が真なら `WNOHANG` で、回収できる子が今は無ければ `Ok(None)`。
/// 成功は (pid, 生の wait status)。子がいなければ `ECHILD`、中断なら `EINTR` を `io::Error` で返す。
/// pid と flags は型の上で固定され、特定の子の指定や `WUNTRACED` 等は渡せない（REPAIR-2）。
pub fn wait_any_child(nohang: bool) -> io::Result<Option<(i32, i32)>> {
    if !SUPPORTED {
        return Err(io::Error::from_raw_os_error(ENOSYS));
    }
    let flags = if nohang { WNOHANG } else { 0 };
    let mut status: i32 = 0;
    // SAFETY: `&mut status` は有効な `int` で、この呼び出しが戻るまで生存し、waitpid(2) は戻るまでの間だけ
    // 書き込む。pid は -1 固定、flags は 0 か `WNOHANG` の 2 値だけで、他のプロセスの状態を変える値は
    // 渡さない。errno は直後に取る。
    let rc = unsafe { waitpid(-1, &mut status, flags) };
    match rc {
        0 => Ok(None),
        n if n > 0 => Ok(Some((n, status))),
        _ => Err(io::Error::last_os_error()),
    }
}

/// 停止要求として扱うシグナルと `SIGCHLD` を、以後に作るスレッドを含めてブロックする（MAC-4・#2270）。
///
/// PID 1 は SIG_DFL のシグナルをカーネルが捨てるが、blocked なら捨てずに保留する。ブロックして
/// [`wait_signal`] で受けることで、ハンドラ（非同期シグナルの制約）を置かずに停止要求と子の終了で
/// 起きる。スレッドを作る前の 1 回だけ呼ぶ（スレッドはマスクを継承する）。
pub fn block_lifecycle_signals() -> io::Result<()> {
    if !SUPPORTED {
        return Err(io::Error::from_raw_os_error(ENOSYS));
    }
    let mut set = SigSet::empty();
    for s in [SIGCHLD, SIGTERM, SIGPWR] {
        set.add(s);
    }
    // SAFETY: `&set` は有効な 128 バイトの集合でこの呼び出しが戻るまで生存する。oldset は null（読み出さない）。
    // how は `SIG_BLOCK` 固定で、呼び出し元は単一スレッドの段階（スレッドを作る前）。errno は直後に取る。
    let rc = unsafe { sigprocmask(SIG_BLOCK, &raw const set, core::ptr::null_mut()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// [`wait_signal`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignalWait {
    /// `SIGCHLD`（子が状態を変えた）。
    Child,
    /// 停止要求（`SIGTERM` または `SIGPWR`）。
    Stop,
    /// 期限切れ（`EAGAIN`）。
    Timeout,
    /// シグナルのハンドラに割り込まれた（`EINTR`）。
    Interrupted,
    /// 想定外のシグナル番号・失敗（errno。取れなければ 0）。
    Other(i32),
}

/// ブロック済みの `SIGCHLD`・`SIGTERM`・`SIGPWR` のいずれかを最大 `timeout` 待つ（MAC-4・#2270）。
/// 呼び出し元のスレッドは [`block_lifecycle_signals`] の後のスレッドでなければならない。
pub fn wait_signal(timeout: std::time::Duration) -> SignalWait {
    if !SUPPORTED {
        return SignalWait::Other(ENOSYS);
    }
    let mut set = SigSet::empty();
    for s in [SIGCHLD, SIGTERM, SIGPWR] {
        set.add(s);
    }
    let ts = Timespec {
        tv_sec: i64::try_from(timeout.as_secs()).unwrap_or(i64::MAX),
        tv_nsec: i64::from(timeout.subsec_nanos()),
    };
    // SAFETY: `&set`・`&ts` は有効でこの呼び出しが戻るまで生存し、sigtimedwait(2) は読むだけ。info は null
    // （受け取らない）。errno は直後に取る。
    let rc = unsafe { sigtimedwait(&raw const set, core::ptr::null_mut(), &raw const ts) };
    if rc > 0 {
        return classify_signal(rc);
    }
    match io::Error::last_os_error().raw_os_error() {
        Some(EAGAIN) => SignalWait::Timeout,
        Some(EINTR) => SignalWait::Interrupted,
        Some(n) => SignalWait::Other(n),
        None => SignalWait::Other(0),
    }
}

/// 受け取ったシグナル番号の分類（OS 非依存の判断なので単体で試験する）。
fn classify_signal(sig: i32) -> SignalWait {
    match sig {
        SIGCHLD => SignalWait::Child,
        SIGTERM | SIGPWR => SignalWait::Stop,
        other => SignalWait::Other(other),
    }
}

/// 自プロセスへ停止要求（`SIGPWR`）を送る。power button の監視スレッドが使う（MAC-4・#2270）。
/// `SIGPWR` はブロック済みで、メインスレッドの [`wait_signal`] が受ける。
pub fn request_stop() -> io::Result<()> {
    if !SUPPORTED {
        return Err(io::Error::from_raw_os_error(ENOSYS));
    }
    let me = i32::try_from(std::process::id()).unwrap_or(-1);
    if me <= 0 {
        return Err(io::Error::from_raw_os_error(EINVAL));
    }
    // SAFETY: 送り先は自プロセス固定（正の pid）、sig は `SIGPWR` 固定。ポインタを渡さない。
    let rc = unsafe { kill(me, SIGPWR) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// 終了要求の強さ。型の上で `SIGTERM` と `SIGKILL` の 2 値に限る（REPAIR-2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Escalation {
    /// `SIGTERM`（猶予あり）。
    Term,
    /// `SIGKILL`。
    Kill,
}

/// PID 1 自身と呼び出し元を除く全プロセスへ終了要求を送る（`kill(-1, sig)`。MAC-4・#2270）。
/// 他にプロセスがなければ `ESRCH`。ホストの全プロセスを殺しうるため、PID 1 でなければ syscall を呼ばず
/// `EPERM` を返す（開発機・試験での誤実行の防止）。
pub fn signal_all_others(how: Escalation) -> io::Result<()> {
    if !SUPPORTED {
        return Err(io::Error::from_raw_os_error(ENOSYS));
    }
    if std::process::id() != 1 {
        return Err(io::Error::from_raw_os_error(EPERM));
    }
    let sig = match how {
        Escalation::Term => SIGTERM,
        Escalation::Kill => SIGKILL,
    };
    // SAFETY: pid は -1 固定（呼び出し元の PID 1 は対象外）、sig は上の 2 値だけ。PID 1 でなければ上で返っている。
    // ポインタを渡さない。errno は直後に取る。
    let rc = unsafe { kill(-1, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `/proc` を走査して数える対象の上限（無制限に読まない。REPAIR-5）。
const MAX_PROC_SCAN: usize = 65_536;

/// `/proc/<pid>/stat` の内容が「終了を待つべきユーザープロセス」か。カーネルスレッド（親が `kthreadd`＝PID 2）
/// と回収待ちのゾンビ（`Z`・`X`）は数えない。`comm` は括弧内に `)` を含みうるので最後の `)` で区切る。
/// 解釈できなければ安全側（数える）。
fn stat_is_live_user_process(stat: &str) -> bool {
    let Some(rest) = stat.rsplit_once(')').map(|(_, r)| r) else {
        return true;
    };
    let mut it = rest.split_ascii_whitespace();
    let state = it.next();
    let ppid = it.next().and_then(|p| p.parse::<i64>().ok());
    !matches!((state, ppid), (Some("Z" | "X"), _) | (_, Some(2)))
}

/// PID 1 以外にまだ終了を待つべきプロセスが残っているか（MAC-4・#2270）。`kill(-1, 0)` はカーネルスレッドも
/// 数えて常に真になり猶予を使い切るため、`/proc` を走査してカーネルスレッド（ppid=2、PID 2 自身）とゾンビを
/// 除く。`/proc` が読めないときだけ `kill(-1, 0)` の存在確認へ縮退する（シグナルは送らない）。
/// 回収前のゾンビを除くので呼び出し側の回収は必須ではないが、先に回収する。PID 1 でなければ偽。
pub fn others_alive() -> bool {
    if !SUPPORTED || std::process::id() != 1 {
        return false;
    }
    match proc_has_user_process() {
        Some(alive) => alive,
        None => kill_probe_alive(),
    }
}

/// `/proc` の走査。読めなければ `None`。
fn proc_has_user_process() -> Option<bool> {
    let dir = std::fs::read_dir("/proc").ok()?;
    for entry in dir.take(MAX_PROC_SCAN) {
        let Ok(entry) = entry else { continue };
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if pid <= 2 {
            continue;
        }
        // 走査中に消えたプロセスは読めないだけで、残っていないものとして扱う。
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        if stat_is_live_user_process(&stat) {
            return Some(true);
        }
    }
    Some(false)
}

/// `/proc` が読めないときの縮退（カーネルスレッドも数えるので過大に真になりうる）。
fn kill_probe_alive() -> bool {
    // SAFETY: sig 0 は存在確認だけでシグナルを送らない。pid は -1 固定。ポインタを渡さない。errno は直後に取る。
    let rc = unsafe { kill(-1, 0) };
    if rc == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() != Some(ESRCH)
}

/// 書き込みをバッファからデバイスへ流す（`sync(2)`。失敗しない）。
pub fn sync_all() {
    // SAFETY: 引数なしで失敗を返さない syscall。
    unsafe { sync() }
}

/// `reboot(RB_POWER_OFF)` で電源を落とす（MAC-4・#2270）。成功すると戻らない。戻ったときは失敗の errno。
/// ホストを落としうるため、PID 1 でなければ syscall を呼ばず `EPERM` を返す。
pub fn power_off() -> io::Error {
    if !SUPPORTED {
        return io::Error::from_raw_os_error(ENOSYS);
    }
    if std::process::id() != 1 {
        return io::Error::from_raw_os_error(EPERM);
    }
    // SAFETY: cmd は `RB_POWER_OFF` 固定（`cast_signed` で i32 に写す。値は定義上 0x4321fedc）。PID 1 でなければ
    // 上で返っている。成功すれば戻らず、失敗なら -1 と errno。ポインタを渡さない。errno は直後に取る。
    let rc = unsafe { reboot(RB_POWER_OFF.cast_signed()) };
    let _ = rc;
    io::Error::last_os_error()
}

/// 自プロセスを子孫の孤児の再親付け先（subreaper）にし、読み戻して確かめる。試験専用（本物の PID 1 でない
/// 試験プロセスで孤児の再親付けを起こすため。MAC-4・#2269）。プロセス全体に効くので、再起動した子プロセス
/// の中でだけ呼ぶ。
#[cfg(test)]
pub fn set_child_subreaper() -> io::Result<()> {
    if !SUPPORTED {
        return Err(io::Error::from_raw_os_error(ENOSYS));
    }
    // SAFETY: 可変長引数は 4 つの u64 で、`PR_SET_CHILD_SUBREAPER` は arg2 の値だけを読む。ポインタを
    // 受け取らず、戻り値だけを見る。errno は直後に取る。
    let rc = unsafe { prctl(PR_SET_CHILD_SUBREAPER, 1u64, 0u64, 0u64, 0u64) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut v: i32 = 0;
    // SAFETY: `PR_GET_CHILD_SUBREAPER` は arg2 を `int *` として書き込む。`&mut v` は有効でこの呼び出しが
    // 戻るまで生存する。残りの引数は無視される 0。errno は直後に取る。
    let rc = unsafe { prctl(PR_GET_CHILD_SUBREAPER, &raw mut v, 0u64, 0u64, 0u64) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if v == 1 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(EINVAL))
    }
}

/// fd を指す `/proc/self/fd/<n>`（`mount(2)` の target に渡す。先に mount 済みの proc が前提）。
fn proc_fd_path(fd: RawFd) -> String {
    format!("/proc/self/fd/{fd}")
}

/// virtiofs の mount flags（nosuid・nodev は fail-closed の既定。`ro` は必ず `MS_RDONLY`）。
fn virtiofs_flags(read_only: bool) -> u64 {
    let flags = MS_NOSUID | MS_NODEV;
    if read_only { flags | MS_RDONLY } else { flags }
}

/// proc・sysfs の flags（nosuid・nodev・noexec）。
const PSEUDO_STRICT: u64 = MS_NOSUID | MS_NODEV | MS_NOEXEC;
/// devtmpfs の flags（デバイスノードを置くため nodev は付けない）。
const DEVTMPFS_FLAGS: u64 = MS_NOSUID | MS_NOEXEC;
/// `/run` の tmpfs の data（MAC-4・OCI-5・#5309）。中身は状態ルートの小さなファイルとログ（1 MiB × 3 世代 × 2 本）。
/// - `size=128m`: 既定の VM メモリ（1 GiB）の 1/8。ゲスト内の書き込みでゲストのメモリを使い切らせない
/// - `nr_inodes=4096`: 1 コンテナ 20 個前後 × 上限 64 コンテナの約 3 倍。件数の暴走を止める
/// - 満ちたら書き込みが `ENOSPC` で失敗する（黙って広げない）。全コンテナのログが満杯なら約 21 コンテナで
///   満ちる（64 × 6 MiB は入らない）。実機での見直しは #2282
const RUN_TMPFS_DATA: &str = "mode=0755,size=128m,nr_inodes=4096";

/// `mount(source, target, fstype, flags, data)` を呼ぶ。本モジュール内の用途別関数だけが呼ぶ。
/// 失敗は直後の errno を `io::Error` で返す。
fn mount_raw(
    source: &str,
    target: &Path,
    fstype: &str,
    flags: u64,
    data: Option<&str>,
) -> io::Result<()> {
    if !SUPPORTED {
        return Err(io::Error::from_raw_os_error(ENOSYS));
    }
    let source = cstring(source.as_bytes())?;
    let target = cstring(target.as_os_str().as_bytes())?;
    let fstype = cstring(fstype.as_bytes())?;
    let data = data.map(|d| cstring(d.as_bytes())).transpose()?;
    let data_ptr = data.as_ref().map_or(core::ptr::null(), |d| {
        d.as_ptr().cast::<core::ffi::c_void>()
    });
    // SAFETY: `source`・`target`・`fstype` は NUL 終端の `CString` で、この呼び出しが戻るまで生存する。
    // `data` は null か、同様に生存する NUL 終端文字列（呼び出し元は本モジュールの用途別関数だけで、
    // devtmpfs の `mode=0755`・`RUN_TMPFS_DATA` の固定値か null）。`flags` は `c_ulong`（u64、LP64 のみ `SUPPORTED`）と同幅。
    // mount(2) はポインタ先を読むだけで保持しない。errno は直後に取る。
    let rc = unsafe {
        mount(
            source.as_ptr(),
            target.as_ptr(),
            fstype.as_ptr(),
            flags,
            data_ptr,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        // 直後に errno を取る（間に libc 呼び出しを挟まない）。
        Err(io::Error::last_os_error())
    }
}

/// virtiofs（`tag`）を、開いた fd が指すディレクトリへ mount する。`init` の `GuestOps::mount_virtiofs` から
/// 呼ばれる（MAC-1・#2268）。`target` は呼び出しが戻るまで借用で生きている。
pub fn mount_virtiofs_at(tag: &str, target: BorrowedFd<'_>, read_only: bool) -> io::Result<()> {
    let path = proc_fd_path(target.as_raw_fd());
    mount_raw(
        tag,
        Path::new(&path),
        "virtiofs",
        virtiofs_flags(read_only),
        None,
    )
}

/// proc を `target` へ mount する（nosuid・nodev・noexec）。
pub fn mount_proc(target: &Path) -> io::Result<()> {
    mount_raw("proc", target, "proc", PSEUDO_STRICT, None)
}

/// sysfs を `target` へ mount する（nosuid・nodev・noexec）。
pub fn mount_sysfs(target: &Path) -> io::Result<()> {
    mount_raw("sysfs", target, "sysfs", PSEUDO_STRICT, None)
}

/// tmpfs を、開いた fd が指すディレクトリ（ゲストの `/run`）へ mount する（nosuid・nodev・noexec、data は
/// [`RUN_TMPFS_DATA`] 固定。MAC-4・OCI-5・#5309）。`target` は呼び出しが戻るまで借用で生きている。
pub fn mount_run_tmpfs_at(target: BorrowedFd<'_>) -> io::Result<()> {
    let path = proc_fd_path(target.as_raw_fd());
    mount_raw(
        "tmpfs",
        Path::new(&path),
        "tmpfs",
        PSEUDO_STRICT,
        Some(RUN_TMPFS_DATA),
    )
}

/// cgroup v2 を `target` へ mount する（nosuid・nodev・noexec。MAC-4・CORE-3・#4658）。
pub fn mount_cgroup2(target: &Path) -> io::Result<()> {
    mount_raw("cgroup2", target, "cgroup2", PSEUDO_STRICT, None)
}

/// devtmpfs を `target` へ mount する（nosuid・noexec、`mode=0755` 固定）。
pub fn mount_devtmpfs(target: &Path) -> io::Result<()> {
    mount_raw(
        "devtmpfs",
        target,
        "devtmpfs",
        DEVTMPFS_FLAGS,
        Some("mode=0755"),
    )
}

/// `cmd` を、`procs` が指す cgroup へ入れて非特権の `uid`・`gid`（補助グループ 0 件）へ降格してから exec する
/// （MAC-4・CORE-3・#4658）。ID は数値で渡し `/etc/passwd` を読まない。
/// - 前提: 呼び出し元は root。`procs` は移動先のリーフ cgroup の `cgroup.procs` を書き込みで開いたもの
/// - 前提: `waitpid(-1)` の回収ループと排他に呼ぶ（std は exec の失敗時に子を自分で回収する）。返した `Child` で
///   `wait` しない（回収は [`crate::reap`] の契約どおり回収ループが担う）
/// - エラー: `uid`・`gid` が 0 なら fork せず `EINVAL`。子での移動・降格・確認のどれかが失敗すると exec せずに
///   子が終わり、`spawn` が失敗を返す（root のまま exec する経路を持たない）
pub fn spawn_dropped(mut cmd: Command, procs: &File, uid: u32, gid: u32) -> io::Result<Child> {
    if !SUPPORTED {
        return Err(io::Error::from_raw_os_error(ENOSYS));
    }
    if uid == 0 || gid == 0 {
        return Err(io::Error::from_raw_os_error(EINVAL));
    }
    // 複製は CLOEXEC（std の `try_clone`）で、exec 後の CLI へは渡らない。
    let mut procs = procs.try_clone()?;
    // SAFETY: クロージャは fork 後・exec 前の子（単一スレッド）で走る。中身は write と ID 系の syscall だけで、
    // 割り当て・ロックをしない（async-signal-safe）。std は uid / gid を設定しない（`Command::uid` を使わない）
    // ため、降格はこのクロージャだけが行う。std はマスクを戻した後で closure を登録順に走らせる。
    // ここでの戻しは std の挙動に依存しない守りで、先に登録された closure のブロックも外す。
    unsafe {
        cmd.pre_exec(move || {
            clear_signal_mask()?;
            enter_and_drop(&mut procs, uid, gid)
        });
    }
    cmd.spawn()
}

/// 呼び出したスレッドのシグナルマスクを空にする（fork 後の子で使う。`sigprocmask` は async-signal-safe）。
/// PID 1 がブロックした `SIGCHLD`・`SIGTERM`・`SIGPWR` を CLI へ継承させない。std の暗黙の戻しには頼らない。
fn clear_signal_mask() -> io::Result<()> {
    let empty = SigSet::empty();
    // SAFETY: `&empty` は有効な 128 バイトの集合で呼び出しが戻るまで生存する。oldset は null。
    check(unsafe { sigprocmask(SIG_SETMASK, &raw const empty, core::ptr::null_mut()) })
}

/// 子側の手順: cgroup へ移る（root のうち。共通の祖先への書き込み権が要る）→ setgroups → setgid → setuid → 確認。
fn enter_and_drop(procs: &mut File, uid: u32, gid: u32) -> io::Result<()> {
    // "0" は書き込んだプロセス自身を指す。
    procs.write_all(b"0")?;
    // SAFETY: 件数 0・null を渡し、カーネルはリストを読まない。
    check(unsafe { setgroups(0, core::ptr::null()) })?;
    // SAFETY: 値を渡すだけでポインタを渡さない。setuid より先に行う（後では権限が無い）。
    check(unsafe { setgid(gid) })?;
    // SAFETY: 同上。root からの setuid は実・実効・保存の 3 つを変え、capability を落とす。
    check(unsafe { setuid(uid) })?;
    verify_dropped(uid, gid)
}

/// 降格の結果を確かめる。実・実効・保存の ID が一致し、補助グループが 0 件で、root へ戻れないこと。
fn verify_dropped(uid: u32, gid: u32) -> io::Result<()> {
    let denied = || io::Error::from_raw_os_error(EPERM);
    let (mut r, mut e, mut s) = (u32::MAX, u32::MAX, u32::MAX);
    // SAFETY: 3 つのポインタは有効な u32 を指し、呼び出しが戻るまで生存する。カーネルは書き込むだけ。
    check(unsafe { getresuid(&raw mut r, &raw mut e, &raw mut s) })?;
    if [r, e, s] != [uid; 3] {
        return Err(denied());
    }
    // SAFETY: 同上。
    check(unsafe { getresgid(&raw mut r, &raw mut e, &raw mut s) })?;
    if [r, e, s] != [gid; 3] {
        return Err(denied());
    }
    // SAFETY: size 0 ではリストを読み書きしない。
    let n = unsafe { getgroups(0, core::ptr::null_mut()) };
    if n != 0 {
        return Err(if n < 0 {
            io::Error::last_os_error()
        } else {
            denied()
        });
    }
    // SAFETY: 値を渡すだけ。成功は root へ戻れたことを意味し、そのときは exec せずに失敗させる。
    if unsafe { setgid(0) } == 0 || unsafe { setuid(0) } == 0 {
        return Err(denied());
    }
    Ok(())
}

/// 戻り値 0 を成功、それ以外を直後の errno の失敗にする。
fn check(rc: i32) -> io::Result<()> {
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// ゲスト内 CLI の中継の vsock の待ち受け（`socket`・`bind`・`listen`・`accept4`。MAC-4・#2273）。
///
/// 接続元の判定（ホストの CID だけを受けるか）は呼び出し元が [`accept`](vsock::accept) の返す CID で行う。
pub mod vsock {
    use super::{EINVAL, ENOSYS, O_CLOEXEC, SUPPORTED, check, wrap_fd};
    use std::io;
    use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};

    /// vsock（`linux/socket.h`・`linux/net.h`・`asm-generic/fcntl.h`。x86_64・aarch64 で同値）。
    const AF_VSOCK: i32 = 40;
    const SOCK_STREAM: i32 = 1;
    const SOCK_CLOEXEC: i32 = O_CLOEXEC;
    /// 任意の CID で受ける（`VMADDR_CID_ANY`。`linux/vm_sockets.h`）。
    const VMADDR_CID_ANY: u32 = u32::MAX;
    /// 空きポートの自動割り当て（`VMADDR_PORT_ANY`）。ホストが知るべき固定ポートで待つため受けない。
    const VMADDR_PORT_ANY: u32 = u32::MAX;
    /// `svm_family` に入れる `AF_VSOCK`（`sa_family_t` は u16）。
    const AF_VSOCK_FAMILY: u16 = 40;
    const _: () = assert!(AF_VSOCK_FAMILY as i32 == AF_VSOCK);

    unsafe extern "C" {
        // SAFETY（宣言そのものの妥当性）: `int socket(int, int, int)`・`int listen(int, int)`。
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn listen(fd: i32, backlog: i32) -> i32;
        // SAFETY（宣言そのものの妥当性）: `int bind(int, const struct sockaddr *, socklen_t)`・
        // `int accept4(int, struct sockaddr *, socklen_t *, int)`。アドレスは `sockaddr_vm` に限って渡す。
        fn bind(fd: i32, addr: *const SockaddrVm, addrlen: u32) -> i32;
        fn accept4(fd: i32, addr: *mut SockaddrVm, addrlen: *mut u32, flags: i32) -> i32;
    }

    /// `struct sockaddr_vm`（`linux/vm_sockets.h`）と同じレイアウト。
    #[repr(C)]
    struct SockaddrVm {
        svm_family: u16,
        svm_reserved1: u16,
        svm_port: u32,
        svm_cid: u32,
        svm_flags: u8,
        svm_zero: [u8; 3],
    }

    const _: () = assert!(core::mem::size_of::<SockaddrVm>() == 16);
    /// `socklen_t` に渡す長さ（上の assert により 16）。
    const SOCKADDR_VM_LEN: u32 = core::mem::size_of::<SockaddrVm>() as u32;

    impl SockaddrVm {
        fn new(cid: u32, port: u32) -> Self {
            Self {
                svm_family: AF_VSOCK_FAMILY,
                svm_reserved1: 0,
                svm_port: port,
                svm_cid: cid,
                svm_flags: 0,
                svm_zero: [0; 3],
            }
        }

        /// カーネルが書き込む先（family も 0）。書かれなかったことを family で見分けられる。
        fn zeroed() -> Self {
            Self {
                svm_family: 0,
                ..Self::new(0, 0)
            }
        }
    }

    /// 任意の CID・`port` で待ち受ける blocking の vsock listener（CLOEXEC）を開く。
    /// - エラー: `port` が `VMADDR_PORT_ANY` なら syscall を呼ばずに `EINVAL`。他は `socket`・`bind`・
    ///   `listen` の errno（vsock の無いカーネルでは `EAFNOSUPPORT`）。失敗時に開いた fd は閉じる
    pub fn listen_any_cid(port: u32, backlog: i32) -> io::Result<OwnedFd> {
        if !SUPPORTED {
            return Err(io::Error::from_raw_os_error(ENOSYS));
        }
        if port == VMADDR_PORT_ANY {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }
        // SAFETY: 整数引数のみの syscall。成功時の fd は `wrap_fd` が所有へ移す。
        let fd = wrap_fd(unsafe { socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0) })?;
        let sa = SockaddrVm::new(VMADDR_CID_ANY, port);
        // SAFETY: `sa` は有効な 16 バイトの `sockaddr_vm` で、長さに `SOCKADDR_VM_LEN` を渡す。カーネルは読むだけ。
        check(unsafe { bind(fd.as_raw_fd(), &raw const sa, SOCKADDR_VM_LEN) })?;
        // SAFETY: 整数引数のみの syscall。`fd` は所有中で有効。
        check(unsafe { listen(fd.as_raw_fd(), backlog) })?;
        Ok(fd)
    }

    /// 接続を 1 件受け、接続の fd（CLOEXEC）と接続元の CID を返す。
    /// - 前提: 接続元の CID の判定は呼び出し元が行う（この関数は CID を選ばない）
    /// - エラー: `accept4` の errno（`EINTR` も再試行せずに返す）。返ったアドレスが `sockaddr_vm` の長さ未満か
    ///   family が vsock でなければ、受けた接続を閉じて `EINVAL`
    pub fn accept(listener: BorrowedFd<'_>) -> io::Result<(OwnedFd, u32)> {
        if !SUPPORTED {
            return Err(io::Error::from_raw_os_error(ENOSYS));
        }
        let mut sa = SockaddrVm::zeroed();
        let mut len = SOCKADDR_VM_LEN;
        // SAFETY: `sa` は初期化済みで padding の無い 16 バイトの書き込み先（どのバイト列も有効な値）、`len` は
        // その長さで、どちらも戻るまで生存する。カーネルは `len` を超えて書かない。`listener` は借用中で有効。
        let rc = unsafe {
            accept4(
                listener.as_raw_fd(),
                &raw mut sa,
                &raw mut len,
                SOCK_CLOEXEC,
            )
        };
        let fd = wrap_fd(rc)?;
        if len < SOCKADDR_VM_LEN || i32::from(sa.svm_family) != AF_VSOCK {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }
        Ok((fd, sa.svm_cid))
    }

    /// `libc` との照合（親の `libc_abi` と同じ方式・同じ対象ターゲット）。`sockaddr_vm` は `libc` の旧ヘッダ形
    /// （`svm_zero: [u8; 4]`）と比べ、自前の `svm_flags`(1) + `svm_zero`(3) が同じ末尾 4 バイトを占めることを見る。
    #[cfg(all(
        test,
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    ))]
    mod libc_abi {
        use super::*;

        const _: () = {
            use core::mem::{align_of, offset_of, size_of};
            assert!(AF_VSOCK == libc::AF_VSOCK);
            assert!(SOCK_STREAM == libc::SOCK_STREAM);
            assert!(SOCK_CLOEXEC == libc::SOCK_CLOEXEC);
            assert!(VMADDR_CID_ANY == libc::VMADDR_CID_ANY);
            assert!(VMADDR_PORT_ANY == libc::VMADDR_PORT_ANY);
            assert!(size_of::<SockaddrVm>() == size_of::<libc::sockaddr_vm>());
            assert!(align_of::<SockaddrVm>() == align_of::<libc::sockaddr_vm>());
            assert!(
                offset_of!(SockaddrVm, svm_family) == offset_of!(libc::sockaddr_vm, svm_family)
            );
            assert!(
                offset_of!(SockaddrVm, svm_reserved1)
                    == offset_of!(libc::sockaddr_vm, svm_reserved1)
            );
            assert!(offset_of!(SockaddrVm, svm_port) == offset_of!(libc::sockaddr_vm, svm_port));
            assert!(offset_of!(SockaddrVm, svm_cid) == offset_of!(libc::sockaddr_vm, svm_cid));
            assert!(offset_of!(SockaddrVm, svm_flags) == offset_of!(libc::sockaddr_vm, svm_zero));
        };
        const _: libc::sa_family_t = AF_VSOCK_FAMILY;
        type SocketFn = unsafe extern "C" fn(libc::c_int, libc::c_int, libc::c_int) -> libc::c_int;
        const _: SocketFn = socket;
        const _: SocketFn = libc::socket;
        type ListenFn = unsafe extern "C" fn(libc::c_int, libc::c_int) -> libc::c_int;
        const _: ListenFn = listen;
        const _: ListenFn = libc::listen;
        // アドレスは自前が `SockaddrVm`、`libc` が `sockaddr` で名前が違うため、型は個数・幅だけを照合する。
        type BindFn =
            unsafe extern "C" fn(libc::c_int, *const SockaddrVm, libc::socklen_t) -> libc::c_int;
        const _: BindFn = bind;
        type Accept4Fn = unsafe extern "C" fn(
            libc::c_int,
            *mut SockaddrVm,
            *mut libc::socklen_t,
            libc::c_int,
        ) -> libc::c_int;
        const _: Accept4Fn = accept4;
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::fd::AsFd as _;
        use std::time::Duration;

        /// EOF を待つ上限（相手が閉じていれば即座に戻る。閉じ忘れなら期限切れで失敗にする。REPAIR-5）。
        const EOF_WITHIN: Duration = Duration::from_secs(5);

        #[test]
        fn mac4_2273_vsock_constants() {
            assert_eq!(AF_VSOCK, 40);
            assert_eq!(SOCK_STREAM, 1);
            assert_eq!(SOCK_CLOEXEC, 0o2000000);
            assert_eq!(VMADDR_CID_ANY, 0xffff_ffff);
            assert_eq!(VMADDR_PORT_ANY, 0xffff_ffff);
            assert_eq!(SOCKADDR_VM_LEN, 16);
        }

        /// `accept` の書き込み先は family も 0。カーネルが書かなければ family の検査（`EINVAL`）に当たる。
        #[test]
        fn mac4_2273_accept_buffer_starts_without_vsock_family() {
            let sa = SockaddrVm::zeroed();
            assert_eq!(
                (sa.svm_family, sa.svm_reserved1, sa.svm_port, sa.svm_cid),
                (0, 0, 0, 0)
            );
            assert_eq!((sa.svm_flags, sa.svm_zero), (0, [0; 3]));
            assert_ne!(i32::from(sa.svm_family), AF_VSOCK);
        }

        /// 自動割り当てのポートは syscall の前に拒否する（ホストが接続先を知れない）。
        #[test]
        fn mac4_2273_listen_rejects_port_any() {
            let e = listen_any_cid(VMADDR_PORT_ANY, 1).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(EINVAL));
        }

        /// vsock の socket を作れる環境では、要求どおりの family・CID・ポートで待ち、fd は CLOEXEC。
        /// 作れない環境（vsock の無いカーネル・コンテナの seccomp）では、同じ errno で失敗することだけを見る。
        #[test]
        fn mac4_2273_listen_binds_requested_port_or_reports_unsupported() {
            // SAFETY: 整数引数のみの syscall。成功時の fd は直後に所有へ移す。
            let probe = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
            let unavailable = (probe < 0).then(|| io::Error::last_os_error().raw_os_error());
            if probe >= 0 {
                // SAFETY: 直前に成功した `socket` の fd で、他に所有者がいない。
                drop(unsafe { <OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(probe) });
            }
            // 同時に走る別の試験プロセスと衝突しにくいよう pid からポートを決める。
            let port = 0x4000_0000 | std::process::id();
            let fd = match (listen_any_cid(port, 4), unavailable) {
                (Ok(fd), None) => fd,
                (Err(e), Some(want)) => {
                    assert_eq!(e.raw_os_error(), want, "{e}");
                    return;
                }
                (got, want) => panic!("probe errno {want:?}, listen {:?}", got.map(drop)),
            };
            // SAFETY: 所有中の fd に対する読み取りのみ。
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert_eq!(flags & libc::FD_CLOEXEC, libc::FD_CLOEXEC);
            let mut sa = SockaddrVm::zeroed();
            let mut len = SOCKADDR_VM_LEN;
            // SAFETY: `sa` は 16 バイトの書き込み先、`len` はその長さ。どちらも呼び出しが戻るまで生存する。
            let rc =
                unsafe { libc::getsockname(fd.as_raw_fd(), (&raw mut sa).cast(), &raw mut len) };
            assert_eq!(rc, 0);
            assert_eq!(len, SOCKADDR_VM_LEN);
            assert_eq!(sa.svm_family, AF_VSOCK_FAMILY);
            assert_eq!(sa.svm_port, port);
            assert_eq!(sa.svm_cid, VMADDR_CID_ANY);
        }

        /// socket でない fd では `accept4` の errno（`ENOTSOCK`）をそのまま返す。
        #[test]
        fn mac4_2273_accept_on_non_socket_returns_enotsock() {
            let f = std::fs::File::open("/dev/null").unwrap();
            let e = accept(f.as_fd()).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK));
        }

        /// 受けた接続が vsock でなければ `EINVAL` で、受けた fd は閉じている（相手が EOF を読む）。
        /// UNIX（名前なし。返る長さが 2 で長さの検査に当たる）と TCP（長さ 16 で family の検査に当たる）の 2 通り。
        #[test]
        fn mac4_2273_accept_rejects_non_vsock_peer_and_closes_it() {
            let dir = crate::test_root::test_root("fandhe-guest-init", "guest-init-vsock-accept");
            let unix = std::os::unix::net::UnixListener::bind(dir.join("s")).unwrap();
            let unix_client = std::os::unix::net::UnixStream::connect(dir.join("s")).unwrap();
            unix_client.set_read_timeout(Some(EOF_WITHIN)).unwrap();
            let e = accept(unix.as_fd()).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(EINVAL));
            assert_eof(unix_client);

            let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let tcp_client = std::net::TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
            tcp_client.set_read_timeout(Some(EOF_WITHIN)).unwrap();
            let e = accept(tcp.as_fd()).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(EINVAL));
            assert_eof(tcp_client);
        }

        fn assert_eof(mut s: impl io::Read) {
            let mut buf = [0u8; 1];
            assert_eq!(s.read(&mut buf).unwrap(), 0);
        }
    }
}
/// 自前の FFI 宣言・定数と `libc`（dev-dependencies のみ）のコンパイル時照合（#2076・#1318・MVM-4・REPAIR-12。
/// 方式は docs/design/ffi-libc-check.md）。食い違えば const 評価（E0080）か型不一致（E0308）で
/// ビルドが落ちる。評価されるターゲット: x86_64-unknown-linux-gnu（ネイティブ）、
/// aarch64-unknown-linux-gnu と製品のターゲット aarch64-unknown-linux-musl（cross-target-check の型検査。
/// const は評価される）。libc 0.2.189 では下記の値も `mount` の宣言も x86_64・aarch64 の gnu と musl で
/// 同一なので `target_env` では分けない（一次情報: libc の `unix/linux_like/mod.rs`・`linux_l4re_shared.rs`、
/// Linux uapi の `linux/mount.h`・`asm-generic/fcntl.h`・`asm-generic/errno-base.h`・`errno.h`）。
/// `SUPPORTED` と同じ LP64（x86_64・aarch64）に限る。他は `SUPPORTED` が偽で呼ばないため評価しない。
/// 対象外: `SUPPORTED`（cfg の判定で FFI でない）、`PSEUDO_STRICT`・`DEVTMPFS_FLAGS`・`virtiofs_flags`
/// （方針値で `libc` に無い。構成要素は照合済みで組み合わせは固定値テストが見る）、安全なラッパー群。
#[cfg(all(
    test,
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_pointer_width = "64"
))]
mod libc_abi {
    use super::*;

    // 型合わせに `as` は使わない。LP64 では u64 == c_ulong、i32 == c_int なので型が変われば E0308 になる。
    const _: () = {
        let _: libc::c_ulong = MS_RDONLY;
        assert!(MS_RDONLY == libc::MS_RDONLY);
        assert!(MS_NOSUID == libc::MS_NOSUID);
        assert!(MS_NODEV == libc::MS_NODEV);
        assert!(MS_NOEXEC == libc::MS_NOEXEC);
        assert!(O_NOCTTY == libc::O_NOCTTY);
        assert!(ENOSYS == libc::ENOSYS);
        assert!(EINVAL == libc::EINVAL);
        let _: libc::c_int = O_PATH;
        assert!(O_PATH == libc::O_PATH);
        assert!(O_DIRECTORY == libc::O_DIRECTORY);
        assert!(O_NOFOLLOW == libc::O_NOFOLLOW);
        assert!(O_CLOEXEC == libc::O_CLOEXEC);
        assert!(AT_FDCWD == libc::AT_FDCWD);
        let _: libc::mode_t = MKDIR_MODE;
        assert!(ECHILD == libc::ECHILD);
        assert!(EINTR == libc::EINTR);
        assert!(WNOHANG == libc::WNOHANG);
        assert!(EAGAIN == libc::EAGAIN);
        assert!(ESRCH == libc::ESRCH);
        assert!(EPERM == libc::EPERM);
        assert!(SIGKILL == libc::SIGKILL);
        assert!(SIGTERM == libc::SIGTERM);
        assert!(SIGCHLD == libc::SIGCHLD);
        assert!(SIGPWR == libc::SIGPWR);
        assert!(SIG_BLOCK == libc::SIG_BLOCK);
        assert!(SIG_SETMASK == libc::SIG_SETMASK);
        // libc の RB_POWER_OFF は c_int。自前は u32 で持ち、cast_signed で渡す値と一致を見る。
        assert!(RB_POWER_OFF.cast_signed() == libc::RB_POWER_OFF);
        // sigset_t・timespec は配置（大きさ・アラインメント）で照合する。
        assert!(core::mem::size_of::<SigSet>() == core::mem::size_of::<libc::sigset_t>());
        assert!(core::mem::align_of::<SigSet>() == core::mem::align_of::<libc::sigset_t>());
        assert!(core::mem::size_of::<Timespec>() == core::mem::size_of::<libc::timespec>());
        assert!(core::mem::align_of::<Timespec>() == core::mem::align_of::<libc::timespec>());
        assert!(PR_SET_CHILD_SUBREAPER == libc::PR_SET_CHILD_SUBREAPER);
        assert!(PR_GET_CHILD_SUBREAPER == libc::PR_GET_CHILD_SUBREAPER);
    };

    // `mount` の型を自前の宣言と `libc` の宣言で同じ関数ポインタ型へ代入して照合する。
    type MountFn = unsafe extern "C" fn(
        *const libc::c_char,
        *const libc::c_char,
        *const libc::c_char,
        libc::c_ulong,
        *const libc::c_void,
    ) -> libc::c_int;
    const _: MountFn = mount;
    const _: MountFn = libc::mount;

    // `openat` は可変長。関数ポインタ型へそのまま代入して照合する（引数・戻り値・可変長の有無が一致すること）。
    type OpenatFn =
        unsafe extern "C" fn(libc::c_int, *const libc::c_char, libc::c_int, ...) -> libc::c_int;
    const _: OpenatFn = openat;
    const _: OpenatFn = libc::openat;
    type MkdiratFn =
        unsafe extern "C" fn(libc::c_int, *const libc::c_char, libc::mode_t) -> libc::c_int;
    const _: MkdiratFn = mkdirat;
    const _: MkdiratFn = libc::mkdirat;
    type WaitpidFn =
        unsafe extern "C" fn(libc::pid_t, *mut libc::c_int, libc::c_int) -> libc::pid_t;
    const _: WaitpidFn = waitpid;
    const _: WaitpidFn = libc::waitpid;
    // `kill`・`sync`・`reboot` は引数がポインタを含まないので関数型をそのまま照合する。
    type KillFn = unsafe extern "C" fn(libc::pid_t, libc::c_int) -> libc::c_int;
    const _: KillFn = kill;
    const _: KillFn = libc::kill;
    type SyncFn = unsafe extern "C" fn();
    const _: SyncFn = sync;
    const _: SyncFn = libc::sync;
    type RebootFn = unsafe extern "C" fn(libc::c_int) -> libc::c_int;
    const _: RebootFn = reboot;
    const _: RebootFn = libc::reboot;
    // `sigprocmask`・`sigtimedwait` の集合・時刻のポインタ型は自前の型（`SigSet`・`Timespec`）で、`libc` の型と
    // 別の名前になるため関数ポインタ型の代入では照合できない。引数の個数・幅は下の型で、型の配置は上の
    // size / align の const assert で見る（`siginfo_t` は null しか渡さないので `c_void` で宣言している）。
    type SigprocmaskFn =
        unsafe extern "C" fn(libc::c_int, *const SigSet, *mut SigSet) -> libc::c_int;
    const _: SigprocmaskFn = sigprocmask;
    type SigtimedwaitFn =
        unsafe extern "C" fn(*const SigSet, *mut core::ffi::c_void, *const Timespec) -> libc::c_int;
    const _: SigtimedwaitFn = sigtimedwait;
    // `prctl` は可変長（試験専用）。
    type PrctlFn = unsafe extern "C" fn(libc::c_int, ...) -> libc::c_int;
    const _: PrctlFn = prctl;
    const _: PrctlFn = libc::prctl;
    // 降格（#4658）。`gid_t`・`uid_t` は u32、`size_t` は usize（LP64）。
    type SetgroupsFn = unsafe extern "C" fn(libc::size_t, *const libc::gid_t) -> libc::c_int;
    const _: SetgroupsFn = setgroups;
    const _: SetgroupsFn = libc::setgroups;
    type SetgidFn = unsafe extern "C" fn(libc::gid_t) -> libc::c_int;
    const _: SetgidFn = setgid;
    const _: SetgidFn = libc::setgid;
    type SetuidFn = unsafe extern "C" fn(libc::uid_t) -> libc::c_int;
    const _: SetuidFn = setuid;
    const _: SetuidFn = libc::setuid;
    type GetresuidFn =
        unsafe extern "C" fn(*mut libc::uid_t, *mut libc::uid_t, *mut libc::uid_t) -> libc::c_int;
    const _: GetresuidFn = getresuid;
    const _: GetresuidFn = libc::getresuid;
    type GetresgidFn =
        unsafe extern "C" fn(*mut libc::gid_t, *mut libc::gid_t, *mut libc::gid_t) -> libc::c_int;
    const _: GetresgidFn = getresgid;
    const _: GetresgidFn = libc::getresgid;
    type GetgroupsFn = unsafe extern "C" fn(libc::c_int, *mut libc::gid_t) -> libc::c_int;
    const _: GetgroupsFn = getgroups;
    const _: GetgroupsFn = libc::getgroups;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_reap::{reap_or_report, reap_within, wait_within};
    use std::os::fd::AsFd;

    #[test]
    fn mac1_flag_constants_match_linux_abi() {
        assert_eq!(MS_RDONLY, 1);
        assert_eq!(MS_NOSUID, 2);
        assert_eq!(MS_NODEV, 4);
        assert_eq!(MS_NOEXEC, 8);
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        assert_eq!(O_NOCTTY, 0o400);
    }

    #[test]
    fn mac1_virtiofs_flags_compose() {
        assert_eq!(virtiofs_flags(true), 7);
        assert_eq!(virtiofs_flags(false), 6);
    }

    #[test]
    fn mac1_pseudo_flags_compose() {
        assert_eq!(PSEUDO_STRICT, 14);
        assert_eq!(DEVTMPFS_FLAGS, 10);
    }

    /// MAC-4・OCI-5・#5309: `/run` の tmpfs の data は固定値で、所有を移す fd は `O_PATH` を含まない。
    #[test]
    fn mac4_5309_run_tmpfs_constants() {
        assert_eq!(RUN_TMPFS_DATA, "mode=0755,size=128m,nr_inodes=4096");
        assert_eq!(READ_DIR_FLAGS & O_PATH, 0);
        assert_eq!(READ_DIR_FLAGS, OPEN_DIR_FLAGS & !O_PATH);
    }

    /// MAC-4・OCI-5・SEC-1・#5309: root で走らせたとき、実際に mount した tmpfs の flags と data を
    /// mountinfo で具体値で確かめる（非 root では `EPERM` で失敗することだけを確かめる）。
    #[test]
    fn mac4_oci5_5309_run_tmpfs_mount_options() {
        let dir = crate::test_root::test_root("fandhe-guest-init", "guest-init-run-tmpfs");
        let target = dir.join("run");
        std::fs::create_dir(&target).unwrap();
        let canon = std::fs::canonicalize(&target).unwrap();
        let fd = File::open(&target).unwrap();
        // SAFETY: 引数なしの読み取り。
        if unsafe { libc::geteuid() } != 0 {
            let e = mount_run_tmpfs_at(fd.as_fd()).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(EPERM));
            return;
        }
        mount_run_tmpfs_at(fd.as_fd()).unwrap();
        // umount までの間に panic しないよう、観測は Result のまま持つ。
        let info = std::fs::read_to_string("/proc/self/mountinfo");
        let mode = std::fs::metadata(&target).map(|m| {
            use std::os::unix::fs::PermissionsExt as _;
            m.permissions().mode() & 0o7777
        });
        let c = CString::new(canon.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` は NUL 終端で呼び出しの間生存する。試験で mount したものを外すだけ。
        let rc = unsafe { libc::umount2(c.as_ptr(), 0) };
        assert_eq!(rc, 0, "umount2");
        let info = info.unwrap();
        let line = info
            .lines()
            .rfind(|l| l.split(' ').nth(4) == Some(canon.to_str().unwrap()))
            .map(str::to_owned);
        let line = line.expect("mountinfo line");
        let (opts, sup) = line.split_once(" - ").unwrap();
        let opts: Vec<&str> = opts.split(' ').nth(5).unwrap().split(',').collect();
        for f in ["nosuid", "nodev", "noexec"] {
            assert!(opts.contains(&f), "{line}");
        }
        let sup: Vec<&str> = sup.split(' ').collect();
        assert_eq!(sup[0], "tmpfs", "{line}");
        let sup: Vec<&str> = sup[2].split(',').collect();
        assert!(sup.contains(&"size=131072k"), "{line}");
        assert!(sup.contains(&"nr_inodes=4096"), "{line}");
        assert_eq!(mode.unwrap(), 0o755);
    }

    #[test]
    #[cfg(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_pointer_width = "64"
    ))]
    fn mac1_supported_on_lp64_targets() {
        const { assert!(SUPPORTED) };
    }

    #[test]
    #[cfg(target_arch = "x86_64")]
    fn mac1_2268_dir_flags_x86_64() {
        assert_eq!(O_DIRECTORY, 0o200000);
        assert_eq!(O_NOFOLLOW, 0o400000);
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn mac1_2268_dir_flags_aarch64() {
        assert_eq!(O_DIRECTORY, 0o40000);
        assert_eq!(O_NOFOLLOW, 0o100000);
    }

    #[test]
    fn mac1_2268_common_constants_and_proc_path() {
        assert_eq!(O_PATH, 0o10000000);
        assert_eq!(O_CLOEXEC, 0o2000000);
        assert_eq!(AT_FDCWD, -100);
        assert_eq!(proc_fd_path(7), "/proc/self/fd/7");
    }

    #[test]
    fn mac1_2268_child_rejects_non_single_element() {
        let root = open_root_dir().unwrap();
        for bad in ["", ".", "..", "a/b", "a\0b"] {
            let e = open_child_dir(root.as_fd(), bad).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(22), "{bad:?}");
            let e = mkdir_child(root.as_fd(), bad).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(22), "{bad:?}");
        }
    }

    #[test]
    fn mac4_2269_wait_constants() {
        assert_eq!(WNOHANG, 1);
        assert_eq!(ECHILD, 10);
        assert_eq!(EINTR, 4);
        assert_eq!(PR_SET_CHILD_SUBREAPER, 36);
        assert_eq!(PR_GET_CHILD_SUBREAPER, 37);
    }

    /// MAC-4・#2270: 停止系の定数は Linux の ABI の値（x86_64・aarch64）。
    #[test]
    fn mac4_2270_shutdown_constants() {
        assert_eq!(SIGKILL, 9);
        assert_eq!(SIGTERM, 15);
        assert_eq!(SIGCHLD, 17);
        assert_eq!(SIGPWR, 30);
        assert_eq!(SIG_BLOCK, 0);
        assert_eq!(SIG_SETMASK, 2);
        assert_eq!(RB_POWER_OFF, 0x4321_fedc);
        assert_eq!(EAGAIN, 11);
        assert_eq!(ESRCH, 3);
        assert_eq!(core::mem::size_of::<SigSet>(), 128);
        assert_eq!(core::mem::size_of::<Timespec>(), 16);
    }

    #[test]
    fn mac4_2270_sigset_add_sets_the_right_bits() {
        let mut s = SigSet::empty();
        s.add(SIGCHLD);
        s.add(SIGTERM);
        s.add(SIGPWR);
        // シグナル n はビット (n - 1)。
        assert_eq!(s.0[0], (1u64 << 16) | (1u64 << 14) | (1u64 << 29));
        assert!(s.0[1..].iter().all(|w| *w == 0));
        // 範囲外は無視する。
        s.add(0);
        s.add(65);
        s.add(-3);
        assert_eq!(s.0[0].count_ones(), 3);
    }

    #[test]
    fn mac4_2270_classify_signal() {
        assert_eq!(classify_signal(SIGCHLD), SignalWait::Child);
        assert_eq!(classify_signal(SIGTERM), SignalWait::Stop);
        assert_eq!(classify_signal(SIGPWR), SignalWait::Stop);
        assert_eq!(classify_signal(10), SignalWait::Other(10));
    }

    /// MAC-4・SEC-1・#2270: PID 1 でなければホストを巻き込む syscall を呼ばない（試験プロセスは PID 1 でない）。
    #[test]
    fn mac4_2270_destructive_calls_refuse_when_not_pid1() {
        assert_ne!(std::process::id(), 1);
        for how in [Escalation::Term, Escalation::Kill] {
            let e = signal_all_others(how).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(EPERM), "{how:?}");
        }
        assert_eq!(power_off().raw_os_error(), Some(EPERM));
        assert!(!others_alive());
    }

    /// MAC-4・#2270: `/proc/<pid>/stat` の判定。カーネルスレッド（ppid=2）とゾンビは数えず、通常の
    /// プロセスと `comm` に `)` を含む場合・解釈不能は数える。
    #[test]
    fn mac4_2270_stat_filter_skips_kernel_threads_and_zombies() {
        assert!(stat_is_live_user_process("123 (sh) S 1 123 123 0 -1"));
        assert!(stat_is_live_user_process("123 (a) b) R 77 1 1"));
        assert!(!stat_is_live_user_process("9 (kworker/0:1) I 2 0 0"));
        assert!(!stat_is_live_user_process("55 (defunct) Z 1 55 55"));
        assert!(stat_is_live_user_process("garbage"));
    }

    /// MAC-4・#2270: ブロック済みのシグナルを `sigtimedwait` で受ける。マスクは呼び出したスレッドだけに効き
    /// （libtest は試験ごとにスレッドを作る）、`raise` はそのスレッド宛てなので、他のスレッドや試験へ届かない。
    /// 本物の PID 1 でなくても、ブロックして受ける経路そのものは同じ。
    #[test]
    fn mac4_2270_wait_signal_receives_blocked_signals_and_times_out() {
        use std::time::Duration;
        block_lifecycle_signals().unwrap();
        let short = Duration::from_millis(30);
        assert_eq!(wait_signal(short), SignalWait::Timeout);
        for (sig, want) in [
            (libc::SIGPWR, SignalWait::Stop),
            (libc::SIGTERM, SignalWait::Stop),
            (libc::SIGCHLD, SignalWait::Child),
        ] {
            // SAFETY: `raise` は呼び出したスレッド自身へシグナルを送る。当該シグナルは直前にこのスレッドで
            // ブロック済みなので、既定動作（終了）は起きず保留される。
            assert_eq!(unsafe { libc::raise(sig) }, 0);
            assert_eq!(wait_signal(Duration::from_secs(5)), want, "signal {sig}");
        }
        // 受け取った後は保留が残らない。
        assert_eq!(wait_signal(short), SignalWait::Timeout);
    }

    /// 起動を試したら印のファイルを作るコマンド（exec に達したかを外から見る）。
    fn marker_cmd(marker: &Path) -> Command {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg("echo ran > \"$1\"").arg("sh").arg(marker);
        c
    }

    /// MAC-4・CORE-3・#4658: uid・gid のどちらかが 0 なら fork もしない（root で起動する経路を持たない）。
    #[test]
    fn mac4_core3_4658_spawn_dropped_rejects_root_ids() {
        let dir = crate::test_root::test_root("fandhe-guest-init", "guest-init-spawn-root-ids");
        let procs = File::create(dir.join("procs")).unwrap();
        let marker = dir.join("marker");
        for (uid, gid) in [(0, 1000), (1000, 0), (0, 0)] {
            let e = spawn_dropped(marker_cmd(&marker), &procs, uid, gid).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(EINVAL), "{uid}:{gid}");
        }
        assert!(!marker.exists());
        assert_eq!(std::fs::read(dir.join("procs")).unwrap(), b"");
    }

    /// MAC-4・CORE-3・#4658: 子での降格が失敗したら exec せず spawn が失敗する（非 root の試験プロセスでは
    /// `setgroups` が `EPERM`）。root で走らせたときは降格の結果を `/proc/self/status` で具体値で確かめる。
    #[test]
    fn mac4_core3_4658_spawn_dropped_fails_closed_or_drops_fully() {
        let dir = crate::test_root::test_root("fandhe-guest-init", "guest-init-spawn-drop");
        let procs_path = dir.join("procs");
        let procs = File::create(&procs_path).unwrap();
        // SAFETY: 引数なしの読み取り。
        if unsafe { libc::geteuid() } != 0 {
            let marker = dir.join("marker");
            let e = spawn_dropped(marker_cmd(&marker), &procs, 1000, 1000).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(EPERM));
            assert!(!marker.exists());
            // 降格の前の cgroup への移動は行われる（root でない試験では通常ファイルへ書くだけ）。
            assert_eq!(std::fs::read(&procs_path).unwrap(), b"0");
            return;
        }
        // 出力は pipe でなくファイルへ受け、終了は期限つきで待つ（期限切れは kill・回収して失敗。REPAIR-5）。
        let out_path = dir.join("status");
        let mut cmd = Command::new("/bin/cat");
        cmd.arg("/proc/self/status")
            .stdout(File::create(&out_path).unwrap());
        // PID 1 と同じブロックを std のマスク戻しの後で入れる（closure は登録順に走る）。
        // `spawn_dropped` の戻しが抜けると SigBlk が非 0 になる。
        // SAFETY: closure は fork 後の子で `sigprocmask` を呼ぶだけ（async-signal-safe）。
        unsafe {
            cmd.pre_exec(block_lifecycle_signals);
        }
        let mut child = spawn_dropped(cmd, &procs, 1000, 1000).unwrap();
        let waited = wait_within(&mut child, reap_within());
        if waited.is_err() {
            reap_or_report(&mut child, reap_within());
        }
        assert!(waited.unwrap().success());
        let status = std::fs::read_to_string(&out_path).unwrap();
        let field = |k: &str| {
            status
                .lines()
                .find_map(|l| l.strip_prefix(k))
                .map(str::trim)
                .unwrap_or_else(|| panic!("{k} missing"))
                .to_owned()
        };
        assert_eq!(field("Uid:"), "1000\t1000\t1000\t1000");
        assert_eq!(field("Gid:"), "1000\t1000\t1000\t1000");
        assert_eq!(field("Groups:"), "");
        assert_eq!(field("CapPrm:"), "0000000000000000");
        assert_eq!(field("CapEff:"), "0000000000000000");
        assert_eq!(field("SigBlk:"), "0000000000000000");
        assert_eq!(std::fs::read(&procs_path).unwrap(), b"0");
    }

    /// MAC-4・CORE-3・#4658: `clear_signal_mask` は直前の pre_exec でブロックした集合を空に戻し、exec 後の
    /// `/proc/self/status` の SigBlk が 0 になる（非 root でも走る）。
    #[test]
    fn mac4_core3_4658_clear_signal_mask_empties_sigblk() {
        let dir = crate::test_root::test_root("fandhe-guest-init", "guest-init-sigmask");
        let out_path = dir.join("status");
        let sigblk = |clear: bool| {
            let mut cmd = Command::new("/bin/cat");
            cmd.arg("/proc/self/status")
                .stdout(File::create(&out_path).unwrap());
            // SAFETY: どちらのクロージャも fork 後の子で sigprocmask だけを呼ぶ（async-signal-safe）。
            unsafe {
                cmd.pre_exec(block_lifecycle_signals);
                if clear {
                    cmd.pre_exec(clear_signal_mask);
                }
            }
            let mut child = cmd.spawn().unwrap();
            let waited = wait_within(&mut child, reap_within());
            if waited.is_err() {
                reap_or_report(&mut child, reap_within());
            }
            assert!(waited.unwrap().success());
            let status = std::fs::read_to_string(&out_path).unwrap();
            status
                .lines()
                .find_map(|l| l.strip_prefix("SigBlk:"))
                .map(|v| v.trim().to_owned())
                .unwrap()
        };
        // 対照: 戻さなければ SIGCHLD（17）・SIGTERM（15）・SIGPWR（30）のビットが残る。
        assert_eq!(sigblk(false), "0000000020014000");
        assert_eq!(sigblk(true), "0000000000000000");
    }

    /// MAC-4・CORE-3・#4658: cgroup への移動（`cgroup.procs` への書き込み）が失敗したら、降格に進まず exec しない。
    #[test]
    fn mac4_core3_4658_spawn_dropped_stops_when_cgroup_move_fails() {
        let dir = crate::test_root::test_root("fandhe-guest-init", "guest-init-spawn-move");
        let procs_path = dir.join("procs");
        File::create(&procs_path).unwrap();
        // 読み取り専用で開いた fd への書き込みは EBADF（9）で失敗する。
        let procs = File::open(&procs_path).unwrap();
        let marker = dir.join("marker");
        let e = spawn_dropped(marker_cmd(&marker), &procs, 1000, 1000).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(9));
        assert!(!marker.exists());
    }

    /// MAC-4・CORE-3・#4658: 実・実効・保存の uid / gid が期待と食い違えば `EPERM`（exec させない）。
    #[test]
    fn mac4_core3_4658_verify_dropped_rejects_mismatch() {
        // SAFETY: 引数なしの読み取り。
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        for (u, g) in [(uid.wrapping_add(1), gid), (uid, gid.wrapping_add(1))] {
            let e = verify_dropped(u, g).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(EPERM), "{u}:{g}");
        }
    }

    #[test]
    fn mac1_mount_rejects_nul_with_einval() {
        let root = open_root_dir().unwrap();
        let e = mount_virtiofs_at("a\0b", root.as_fd(), false).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(22));
    }

    #[test]
    fn mac1_2268_mount_at_fails_without_effect_when_unprivileged() {
        // 一時ディレクトリの fd への virtiofs mount は、非特権なら失敗し何も mount されない
        // （root の環境では tag が存在せず ENODEV 等で失敗する）。
        let dir = std::env::temp_dir();
        let f = std::fs::File::open(&dir).unwrap();
        let e = mount_virtiofs_at("fandhe-no-such-tag", f.as_fd(), true).unwrap_err();
        assert!(e.raw_os_error().is_some_and(|n| n > 0));
    }

    #[test]
    fn mac1_mount_of_unknown_fs_fails_without_effect() {
        // 存在しない fstype・target への mount は権限の有無に関わらず失敗し、何も mount されない。
        let e = mount_raw(
            "x",
            Path::new("/nonexistent-fandhe-guest-init"),
            "nosuchfs",
            0,
            None,
        )
        .unwrap_err();
        assert!(e.raw_os_error().is_some_and(|n| n > 0));
    }

    #[test]
    fn mac1_mount_proc_to_missing_target_fails() {
        let e = mount_proc(Path::new("/nonexistent-fandhe-guest-init")).unwrap_err();
        assert!(e.raw_os_error().is_some_and(|n| n > 0));
    }
}

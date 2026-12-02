//! pod 保持役プロセスの本体（Linux のみ。CRI-2・CORE-1・SEC-5・REPAIR-5・#2874。
//! 設計は `docs/design/pod-namespace-holder.md`）。
//!
//! bin の main が第 1 引数 `pod-holder` で [`run`] へ振り分ける。core の
//! `establish_pod_namespaces`（H1・#2870）で user（写像つき）・ipc・net・mount（hostname を受けたときは uts も。#4610）を作り、
//! READY を返した後は待つだけ。
//!
//! # 手順（案 (a): `unshare(USER)` の後に自身を再 exec して non-dumpable を保つ）
//! **段 1**（argv は `pod-holder [--share-pid] [--hostname <name>]`。順序は固定。`--share-pid` は pod の pid ns も作る〔#4815〕、
//! `--hostname` は pod の uts ns を作ってその名前を付ける〔#4610〕）: 引数の検査（hostname は core と同じ規則で再検査。シェルは
//! 通さない）→ fd 3 以上を閉じる → stdio と SIGTERM の検査 → `PR_SET_DUMPABLE 0` →
//! 権限モデルを `start` と同じ規則で決める → `/proc/self/exe` を開く → namespace を確立 → 素性を引数に載せて
//! 開いた fd を `execveat` で再 exec。**段 2**（`pod-holder --stage2 <10 個の 10 進> <0|1>`。user・ipc・net・mnt・uts の dev / ino
//! で、uts を作らないときは `0 0`。最後は pid の共有）: 直ちに `PR_SET_DUMPABLE 0` →
//! fd を再度閉じる → 引数・dumpable・素性・`uid_map`・子の不在を照合 → pod-init の空の root を作る（#4808。
//! `create_pod_root`。mount ns の `CAP_SYS_ADMIN` が要るので capability を落とす前）→ 自分の mount ns の `/dev/shm` に
//! pod で共有する tmpfs（64 MiB・`nosuid,nodev,noexec`・mode 1777）を載せる（#4821。`mount_pod_shm`）→ pid を共有するときは pod の
//! pid ns を作って pod-init を PID 1 として fork する（#4815。core の `spawn_pod_init`）→ capability を全て落とす →
//! READY を書く → stdin を待つ（EOF で 0、予期しない入力で 1。SIGTERM は既定の動作で終わる）。PDEATHSIG は使わない
//! （#2376 と同じ理由）。
//!
//! pid を共有するときの待ちは、stdin の停止の合図と pod-init の終了の先に起きたほうまでで、pod-init が死んだら終了コード 1 で
//! 終わる（その pid ns では以後 fork できないため。fail-closed）。停止の合図では pod-init を SIGKILL して回収してから終わる。
//!
//! 待ちの間に開いている fd は 0〜2 と空の root の fd 1 本（close-on-exec。pod-init〔P5〕が fork で受け継ぐ）。空の root は
//! どこにも接続しない tmpfs のため、保持役自身の root（段 1 で作った mount ns の private な複製）は変わらない。
//!
//! # なぜ再 exec か
//! `/proc/<pid>/ns/*` の open は `ptrace_may_access` を通り、non-dumpable のプロセスには `mm->user_ns` での
//! `CAP_SYS_PTRACE` が要る。`mm->user_ns` は exec 時の userns で決まるので、再 exec すると pod の userns になり、
//! その作成者（親 ns の同 uid）は全 capability を持って開ける。一方 pod の userns の中の capability を持たない
//! プロセスは開けない。根拠と残余は設計文書の脚注を参照。
//!
//! # 契約
//! 単一スレッドで動く（`CLONE_NEWUSER` の条件）。エラー文言は固定の英文でパス・pid・errno・写像の値を含めない
//! （REPAIR-4）。失敗は READY の前に限り、ERROR フレーム・stderr の 1 行・終了コード 1 で返す。
//! 引数の不正は終了コード 2。

use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::process::ExitCode;
use std::time::Duration;

use fandhe_container_core::exec::Hostname;
use fandhe_container_core::oci_runtime::{
    PodHolderWake, PodInit, create_pod_root, establish_pod_namespaces, mount_pod_shm,
    spawn_pod_init,
};
use fandhe_container_core::traits::types::{ErrorCode, TraitError};

use super::frame::{NsId, PodHolderFrame, PodHolderReady};
use crate::sys;

/// 段 2 を示す固定の第 2 引数。
const STAGE2: &str = "--stage2";
/// 段 1 で pod の pid ns も作ることを示す引数（#4815）。
const SHARE_PID: &str = super::POD_HOLDER_SHARE_PID;
/// 段 1 で pod の uts ns を作り、続く引数の hostname を付けることを示す引数（#4610）。
const HOSTNAME: &str = super::POD_HOLDER_HOSTNAME;
/// 段 1 の引数の形が不正なときの固定文言。
const USAGE_STAGE1: &str = "pod-holder takes only --share-pid and --hostname <name> in this order";
/// 段 1 の hostname が不正なときの固定文言（値を載せない。REPAIR-4）。
const INVALID_HOSTNAME: &str = "invalid pod-holder hostname";
/// 停止の後に pod-init の回収を待つ上限（REPAIR-5）。
const POD_INIT_STOP_LIMIT: Duration = Duration::from_secs(5);
/// 再 exec の `argv[0]`（固定。パス文字列を使わない）。
const HOLDER_ARG0: &str = "fandhe-container-supervisor";
/// `/proc/self/status` を読む上限（バイト）。
const STATUS_LIMIT: u64 = 64 * 1024;
/// 失敗行の stderr 書き込みを待つ上限（読み手が止まっていても終わる。REPAIR-5）。
const FAIL_LINE_TIMEOUT: Duration = Duration::from_millis(500);
/// READY・ERROR フレームの stdout 書き込みを待つ上限（読み手が止まっていても終わる。REPAIR-5）。
const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// SIGTERM のビット（`SigIgn`・`SigBlk` は `1 << (signo - 1)`）。
const SIGTERM_MASK: u64 = 1 << 14;
/// 初期 user namespace の `uid_map` の 1 行目（`inside outside count`）。
const INITIAL_MAP: [&str; 3] = ["0", "0", "4294967295"];

/// 失敗の分類と固定の英文。
struct Fail {
    code: ErrorCode,
    message: &'static str,
}

impl Fail {
    const fn new(code: ErrorCode, message: &'static str) -> Self {
        Self { code, message }
    }
}

fn from_trait(e: &TraitError, fallback: &'static str) -> Fail {
    // 文言は core の固定英文だが、本プロセスの出力は常に固定文言に揃えるため分類だけを引き継ぐ。
    Fail::new(e.code(), fallback)
}

/// 保持役の入口。`args` は `pod-holder` の後ろの引数。
pub(super) fn run(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args: Vec<OsString> = args.collect();
    let result = match args.as_slice() {
        [first, rest @ ..] if first.as_bytes() == STAGE2.as_bytes() => stage2(rest),
        stage1_args => match parse_stage1_args(stage1_args) {
            Ok(parsed) => stage1(parsed),
            Err(m) => return usage_error(m),
        },
    };
    match result {
        // 成功は戻らない（段 1 は exec、段 2 は待ちの後に `Ok` を返す）。
        Ok(()) => ExitCode::SUCCESS,
        Err(StageEnd::Usage(m)) => usage_error(m),
        Err(StageEnd::Fail(f)) => fail(&f),
        Err(StageEnd::Unexpected(m)) => {
            // READY の後なので ERROR フレームは出さない(受信側は READY で解釈を終えている)。
            stderr_line(ErrorCode::FailedPrecondition, m);
            ExitCode::from(1)
        }
    }
}

enum StageEnd {
    Usage(&'static str),
    Fail(Fail),
    /// READY の後の予期しない入力（ERROR フレームは出さない）。
    Unexpected(&'static str),
}

impl From<Fail> for StageEnd {
    fn from(f: Fail) -> Self {
        StageEnd::Fail(f)
    }
}

fn usage_error(message: &'static str) -> ExitCode {
    stderr_line(ErrorCode::InvalidArgument, message);
    ExitCode::from(2)
}

fn fail(f: &Fail) -> ExitCode {
    // READY の前だけ呼ばれる。ERROR フレームは best effort（読み手がいなければ書けない）。
    let _ = write_stdout_bounded(PodHolderFrame::error(f.code).as_bytes());
    stderr_line(f.code, f.message);
    ExitCode::from(1)
}

/// フレームを stdout へ書く。読み手が止まって pipe / socket が満杯でも `FRAME_WRITE_TIMEOUT` で見切る（REPAIR-5）。
///
/// スレッドは作らない: pod の pid ns を作った後（`unshare(CLONE_NEWPID)` で `pid_for_children` が自分の pid ns と違う）は
/// カーネルが `CLONE_THREAD` を `EINVAL` で拒否する（Linux v6.12 `kernel/fork.c` の `copy_process`。#4815）。
fn write_stdout_bounded(bytes: &[u8]) -> Result<(), ()> {
    write_fd_bounded(std::io::stdout().as_fd(), bytes, FRAME_WRITE_TIMEOUT)
}

/// `fd` を一時的に `O_NONBLOCK` にして、`EAGAIN` の間は期限まで再試行しながら書き、元のフラグへ戻す。
///
/// 書き込み自体が待たないため、他の書き手と pipe を共有していて空きを先に埋められても期限で見切れる。フラグは open file
/// description の共有の性質のため、期限までの間だけ同じ出力先の他の書き手にも効く（stdout は保持役専用の pipe / socket、
/// stderr は失敗経路で 1 行書いて終わる直前だけ）。
///
/// `O_NONBLOCK` で待たないことが保証される pipe・socket にだけ書き、それ以外（通常ファイル・端末など。停止した FUSE
/// 上のファイルでは write 自体が止まる）へは書かずに `Err` を返す（REPAIR-5）。stdout は [`check_stdio`] が pipe か socket に
/// 限っているため、省かれうるのは stderr の失敗行だけで、失敗は終了コードで伝わる。
fn write_fd_bounded(fd: BorrowedFd<'_>, bytes: &[u8], limit: Duration) -> Result<(), ()> {
    if is_fifo_or_socket(fd) != Some(true) {
        return Err(());
    }
    let deadline = std::time::Instant::now() + limit;
    let was_nonblocking = sys::set_status_nonblocking(fd, true).map_err(|_| ())?;
    let written = write_nonblocking_until(fd, bytes, deadline);
    if !was_nonblocking {
        let _ = sys::set_status_nonblocking(fd, false);
    }
    written
}

fn write_nonblocking_until(
    fd: BorrowedFd<'_>,
    mut bytes: &[u8],
    deadline: std::time::Instant,
) -> Result<(), ()> {
    let mut out = File::from(fd.try_clone_to_owned().map_err(|_| ())?);
    while !bytes.is_empty() {
        match out.write(bytes) {
            Ok(0) => return Err(()),
            Ok(n) => bytes = bytes.get(n..).ok_or(())?,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return Err(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

/// 失敗行を stderr へ出す。読み手が止まって pipe が満杯でも終了を妨げないよう期限で見切る（失敗経路でだけ呼ぶ。
/// スレッドを作らない理由は [`write_stdout_bounded`] と同じ）。
fn stderr_line(code: ErrorCode, message: &str) {
    let line = format!("error code={} message={message}\n", code.as_str());
    let _ = write_fd_bounded(
        std::io::stderr().as_fd(),
        line.as_bytes(),
        FAIL_LINE_TIMEOUT,
    );
}

// ---- 純関数（ユニット試験の対象） ----

/// `/proc/self/status` の `SigIgn`・`SigBlk` に SIGTERM が含まれていないかを判定する。欄の欠落・壊れた値は `Err`。
pub(super) fn sigterm_is_default(status: &str) -> Result<bool, &'static str> {
    let mut seen = 0u8;
    let mut clear = true;
    for line in status.lines() {
        let (v, bit) = match line.split_once(':') {
            Some(("SigIgn", v)) => (v, 1u8),
            Some(("SigBlk", v)) => (v, 2u8),
            _ => continue,
        };
        let mask = u64::from_str_radix(v.trim(), 16).map_err(|_| "malformed signal mask")?;
        seen |= bit;
        clear &= mask & SIGTERM_MASK == 0;
    }
    if seen != 3 {
        return Err("missing signal mask field");
    }
    Ok(clear)
}

/// 段 1 の引数の解析結果。
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Stage1Args {
    /// pod の pid ns と pod-init も作る（#4815）。
    share_pid: bool,
    /// pod の uts ns に付ける検証済みの hostname（#4610）。`None` は uts を作らない。
    hostname: Option<Hostname>,
}

/// 段 1 の引数（`[--share-pid] [--hostname <name>]`。順序は固定）を解析する。hostname は core の
/// `establish_pod_namespaces` と同じ規則（[`Hostname::new`]。空・64 バイト超・`[A-Za-z0-9-.]` 以外などを拒否）で検査し、
/// 不正なら固定文言 [`INVALID_HOSTNAME`]、形が不正なら [`USAGE_STAGE1`]（いずれも値を載せない）。
///
/// cri の `check_hostname` は空の hostname を `None`（uts を作らない）にするが、保持役は空を受けない。空を「作らない」へ
/// 読み替えるのは呼び出し元（plugin-cri。U3・#4611）の責務で、保持役へは `--hostname` を省いて伝える。
pub(super) fn parse_stage1_args(args: &[OsString]) -> Result<Stage1Args, &'static str> {
    let (share_pid, rest) = match args {
        [first, rest @ ..] if first.as_bytes() == SHARE_PID.as_bytes() => (true, rest),
        rest => (false, rest),
    };
    let hostname = match rest {
        [] => None,
        [flag, value] if flag.as_bytes() == HOSTNAME.as_bytes() => {
            let value = value.to_str().ok_or(INVALID_HOSTNAME)?;
            Some(Hostname::new(value).map_err(|_| INVALID_HOSTNAME)?)
        }
        _ => return Err(USAGE_STAGE1),
    };
    Ok(Stage1Args {
        share_pid,
        hostname,
    })
}

/// 段 2 の引数（10 個の 10 進 u64: user・ipc・net・mnt・uts の dev, ino と、pid の共有の `0` / `1`）を解析する。
/// 個数・形式が不正なら `None`。uts を作らなかったときの uts の欄は `0 0`。
pub(super) fn parse_stage2_args(args: &[OsString]) -> Option<([u64; 10], bool)> {
    let [ids @ .., share] = args else {
        return None;
    };
    if ids.len() != 10 {
        return None;
    }
    let share_pid = match share.as_bytes() {
        b"0" => false,
        b"1" => true,
        _ => return None,
    };
    let mut out = [0u64; 10];
    for (slot, a) in out.iter_mut().zip(ids) {
        let s = std::str::from_utf8(a.as_bytes()).ok()?;
        if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = s.parse().ok()?;
    }
    Some((out, share_pid))
}

/// `uid_map` が初期 user namespace の恒等写像（1 行目が `0 0 4294967295`）か。
pub(super) fn is_initial_uid_map(text: &str) -> bool {
    text.lines()
        .next()
        .is_some_and(|l| l.split_whitespace().eq(INITIAL_MAP))
}

// ---- 共通の検査 ----

fn read_limited(path: &str) -> Result<String, Fail> {
    let mut text = String::new();
    File::open(path)
        .and_then(|f| f.take(STATUS_LIMIT + 1).read_to_string(&mut text))
        .map_err(|_| {
            Fail::new(
                ErrorCode::FailedPrecondition,
                "process status is unreadable",
            )
        })?;
    if text.len() as u64 > STATUS_LIMIT {
        return Err(Fail::new(
            ErrorCode::FailedPrecondition,
            "process status is too large",
        ));
    }
    Ok(text)
}

fn check_sigterm() -> Result<(), Fail> {
    let status = read_limited("/proc/self/status")?;
    match sigterm_is_default(&status) {
        Ok(true) => Ok(()),
        Ok(false) => Err(Fail::new(
            ErrorCode::FailedPrecondition,
            "SIGTERM must not be ignored or blocked",
        )),
        Err(m) => Err(Fail::new(ErrorCode::FailedPrecondition, m)),
    }
}

fn close_inherited_fds() -> Result<(), Fail> {
    sys::close_fds_from(3).map_err(|_| {
        Fail::new(
            ErrorCode::FailedPrecondition,
            "failed to close inherited descriptors",
        )
    })
}

fn check_stdio() -> Result<(), Fail> {
    let bad = || {
        Fail::new(
            ErrorCode::FailedPrecondition,
            "standard streams are not usable",
        )
    };
    if !(0..=2).all(sys::fd_is_open) {
        return Err(bad());
    }
    if is_fifo_or_socket(std::io::stdin().as_fd()) != Some(true)
        || is_fifo_or_socket(std::io::stdout().as_fd()) != Some(true)
    {
        return Err(bad());
    }
    Ok(())
}

/// `fd` が pipe（FIFO）か socket か（`fstat` が失敗したら `None`）。
fn is_fifo_or_socket(fd: BorrowedFd<'_>) -> Option<bool> {
    let t = File::from(fd.try_clone_to_owned().ok()?).metadata().ok()?;
    let ft = t.file_type();
    Some(ft.is_fifo() || ft.is_socket())
}

fn set_non_dumpable() -> Result<(), Fail> {
    sys::set_dumpable(false).map_err(|_| {
        Fail::new(
            ErrorCode::Internal,
            "failed to make the process non-dumpable",
        )
    })
}

fn ns_identity(path: &str) -> Result<NsId, Fail> {
    let md = std::fs::metadata(path).map_err(|_| {
        Fail::new(
            ErrorCode::Internal,
            "failed to inspect a namespace of the process",
        )
    })?;
    Ok(NsId {
        dev: md.dev(),
        ino: md.ino(),
    })
}

// ---- 段 1 ----

fn stage1(args: Stage1Args) -> Result<(), StageEnd> {
    let Stage1Args {
        share_pid,
        hostname,
    } = args;
    close_inherited_fds()?;
    check_stdio()?;
    check_sigterm()?;
    set_non_dumpable()?;
    let (privilege, source) = crate::start_entry::resolve_self_launch_privilege()
        .map_err(|e| from_trait(&e, "failed to resolve the isolation privilege"))?;
    // パス差し替えの TOCTOU を避けるため、実行ファイルは先に開いた fd で exec する(O_CLOEXEC)。
    let exe = File::open("/proc/self/exe").map_err(|_| {
        Fail::new(
            ErrorCode::FailedPrecondition,
            "failed to open the executable",
        )
    })?;
    // hostname を受けたときだけ uts を作る（core が同じ規則で再検査する。#4608・#4610）。
    let ns = establish_pod_namespaces(privilege, source, hostname.as_ref().map(Hostname::as_str))
        .map_err(|e| from_trait(&e, "failed to establish the pod namespaces"))?;
    let (u, i, n, m) = (ns.user(), ns.ipc(), ns.net(), ns.mnt());
    // uts を作らなかったときは `0 0`（nsfs の ino は 0 にならない）。
    let (td, ti) = ns.uts().map_or((0, 0), |t| (t.dev(), t.ino()));
    // 求めた uts が無い（または求めていないのにある）READY を出さない（fail-closed）。
    if hostname.is_some() != ns.uts().is_some() {
        return Err(Fail::new(
            ErrorCode::Internal,
            "pod uts namespace does not match the request",
        )
        .into());
    }
    let cstr = |s: String| {
        CString::new(s).map_err(|_| Fail::new(ErrorCode::Internal, "failed to build arguments"))
    };
    let argv = vec![
        cstr(HOLDER_ARG0.to_owned())?,
        cstr(super::POD_HOLDER_SUBCOMMAND.to_owned())?,
        cstr(STAGE2.to_owned())?,
        cstr(u.dev().to_string())?,
        cstr(u.ino().to_string())?,
        cstr(i.dev().to_string())?,
        cstr(i.ino().to_string())?,
        cstr(n.dev().to_string())?,
        cstr(n.ino().to_string())?,
        cstr(m.dev().to_string())?,
        cstr(m.ino().to_string())?,
        cstr(td.to_string())?,
        cstr(ti.to_string())?,
        cstr(if share_pid { "1" } else { "0" }.to_owned())?,
    ];
    // 成功すれば戻らない。環境変数は渡さない。
    sys::execveat_fd(exe.as_raw_fd(), &argv, &[])
        .map_err(|_| Fail::new(ErrorCode::Internal, "failed to re-execute the holder"))?;
    Err(StageEnd::Fail(Fail::new(
        ErrorCode::Internal,
        "failed to re-execute the holder",
    )))
}

// ---- 段 2 ----

/// 段 2 の dumpable 確認。`PR_GET_DUMPABLE` が 0（`SUID_DUMP_DISABLE`）のときだけ通し、
/// 1・2（`SUID_DUMP_ROOT`）・未知の値・prctl の失敗はすべて拒否する(fail-closed。#4376・SEC-5)。
fn require_non_dumpable(r: std::io::Result<sys::DumpableMode>) -> Result<(), Fail> {
    match r {
        Ok(sys::DumpableMode::Disable) => Ok(()),
        _ => Err(Fail::new(ErrorCode::Internal, "the process is dumpable")),
    }
}

fn stage2(args: &[OsString]) -> Result<(), StageEnd> {
    // exec で dumpable は 1 に戻るため最初に落とす(この窓の間、プロセスは秘密を持たない)。
    let dumpable_reset = set_non_dumpable();
    close_inherited_fds()?;
    let Some((expected, share_pid)) = parse_stage2_args(args) else {
        return Err(StageEnd::Usage("invalid stage 2 arguments"));
    };
    dumpable_reset?;
    check_stdio()?;
    require_non_dumpable(sys::get_dumpable())?;
    let user = ns_identity("/proc/self/ns/user")?;
    let ipc = ns_identity("/proc/self/ns/ipc")?;
    let net = ns_identity("/proc/self/ns/net")?;
    let mnt = ns_identity("/proc/self/ns/mnt")?;
    let want = |d, i| NsId { dev: d, ino: i };
    let [ud, ui, id, ii, nd, ni, md, mi, td, ti] = expected;
    // uts は段 1 で作ったときだけ照合して READY に載せる（#4610）。作らなかったときの uts は親から受け継いだもので載せない。
    let uts = match (td, ti) {
        (0, 0) => None,
        (d, i) => Some((ns_identity("/proc/self/ns/uts")?, want(d, i))),
    };
    if user != want(ud, ui)
        || ipc != want(id, ii)
        || net != want(nd, ni)
        || mnt != want(md, mi)
        || uts.is_some_and(|(got, exp)| got != exp)
    {
        return Err(Fail::new(
            ErrorCode::FailedPrecondition,
            "namespace identities do not match",
        )
        .into());
    }
    // 子の不在は pod-init を作る前に確かめる（pod-init は唯一の子になる）。
    match sys::has_any_child() {
        Ok(false) => {}
        _ => {
            return Err(
                Fail::new(ErrorCode::FailedPrecondition, "unexpected child processes").into(),
            );
        }
    }
    // pod-init の空の root は、段 1 で作った mount ns の中で capability を落とす前に作る(#4808)。待ちの間ずっと持つ。
    let pod_root =
        create_pod_root().map_err(|e| from_trait(&e, "failed to create the pod root"))?;
    // pod の `/dev/shm`（#4821）。保持役自身の mount ns に載せ、コンテナの init が参加して複製する（S2・#4822）。
    // マウントの fd は持たない（待ちの間に開いている fd を増やさない）。
    let shm = mount_pod_shm().map_err(|e| from_trait(&e, "failed to mount the pod /dev/shm"))?;
    let shm = NsId {
        dev: shm.dev(),
        ino: shm.ino(),
    };
    // pod の pid ns と pod-init も capability を落とす前に作る（`unshare(CLONE_NEWPID)` と pod-init の mount の操作に
    // pod の userns の capability が要る。#4815）。
    let pod_init = if share_pid {
        Some(
            spawn_pod_init(&pod_root)
                .map_err(|e| from_trait(&e, "failed to start the pod init"))?,
        )
    } else {
        None
    };
    let pid_ns = match &pod_init {
        Some(_) => Some(ns_identity("/proc/self/ns/pid_for_children")?),
        None => None,
    };
    // 待つだけのプロセスに pod の user namespace の capability を残さない(SEC-1)。
    sys::cap_ambient_clear_all()
        .map_err(|_| Fail::new(ErrorCode::Internal, "failed to drop capabilities"))?;
    sys::cap_set_thread(sys::ThreadCaps {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    })
    .map_err(|_| Fail::new(ErrorCode::Internal, "failed to drop capabilities"))?;

    let uid_map = read_limited("/proc/self/uid_map")?;
    if is_initial_uid_map(&uid_map) {
        return Err(Fail::new(
            ErrorCode::PermissionDenied,
            "the process is not in a pod user namespace",
        )
        .into());
    }
    check_sigterm()?;

    let ready = PodHolderReady::new(std::process::id(), user, ipc, net, mnt, pid_ns, shm)
        .and_then(|r| match uts {
            None => Ok(r),
            Some((got, _)) => r.with_uts(got),
        })
        .map_err(|e| from_trait(&e, "failed to build the READY frame"))?;
    write_stdout_bounded(PodHolderFrame::ready(&ready).as_bytes())
        .map_err(|_| Fail::new(ErrorCode::Unavailable, "failed to write READY"))?;
    match &pod_init {
        None => wait_for_stdin_close(),
        Some(init) => wait_with_pod_init(init),
    }
}

/// pid を共有する保持役の待ち（#4815）。stdin の停止の合図か pod-init の終了の先に起きたほうで終わる。
///
/// pod-init が死んだら、その pid ns では以後 fork できないため終了コード 1 で終わる（受信側は保持役の終了を
/// `SANDBOX_NOTREADY` にする。P6）。停止の合図（EOF）では pod-init を SIGKILL して回収してから 0 で終わる。
fn wait_with_pod_init(init: &PodInit) -> Result<(), StageEnd> {
    let stdin = std::io::stdin();
    loop {
        match init.wait_stop_or_exit(stdin.as_fd()) {
            Ok(PodHolderWake::PodInitExited) => {
                return Err(StageEnd::Unexpected("the pod init exited"));
            }
            Ok(PodHolderWake::StopReadable) => {}
            Ok(_) | Err(_) => {
                let _ = init.kill_and_reap(POD_INIT_STOP_LIMIT);
                return Err(StageEnd::Unexpected("failed to wait for the stop signal"));
            }
        }
        let mut byte = [0u8; 1];
        let end = match stdin.lock().read(&mut byte) {
            Ok(0) => Ok(()),
            Ok(_) => Err(StageEnd::Unexpected("unexpected input on the stop channel")),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => Err(StageEnd::Unexpected("failed to wait for the stop signal")),
        };
        return match (init.kill_and_reap(POD_INIT_STOP_LIMIT), end) {
            (Ok(()), end) => end,
            (Err(_), _) => Err(StageEnd::Unexpected("the pod init did not stop")),
        };
    }
}

/// stdin の EOF まで待つ。1 バイトでも来たら予期しない入力として失敗する(net の holder の `wait_for_stop` に合わせる)。
fn wait_for_stdin_close() -> Result<(), StageEnd> {
    // stdin を直接読む(fd を複製しないので、待ちの間に開いている fd は 0〜2 だけに保たれる)。
    let mut input = std::io::stdin();
    let mut byte = [0u8; 1];
    loop {
        match input.read(&mut byte) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(StageEnd::Unexpected("unexpected input on the stop channel")),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(StageEnd::Unexpected("failed to wait for the stop signal")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    /// CRI-2・SEC-5・#4376: 戻り値 0 のときだけ通り、1・2・未知・prctl の失敗は拒否する。
    #[test]
    fn cri2_sec5_4376_stage2_rejects_suid_dump_root() {
        let mode = |rc| Ok(sys::dumpable_mode_from_prctl(rc));
        assert!(require_non_dumpable(mode(0)).is_ok());
        for rc in [1, 2, 3] {
            let f = require_non_dumpable(mode(rc)).expect_err("must reject");
            assert_eq!(f.code, ErrorCode::Internal);
            assert_eq!(f.message, "the process is dumpable");
        }
        let f = require_non_dumpable(Err(std::io::Error::from(std::io::ErrorKind::Unsupported)))
            .expect_err("must reject");
        assert_eq!(f.message, "the process is dumpable");
    }

    /// CRI-2・REPAIR-5・#2874: SIGTERM が無視・ブロックされた起動を見分ける。
    #[test]
    fn cri2_sigterm_mask_parser() {
        let ok = "Name:\tx\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000001000\n";
        assert_eq!(sigterm_is_default(ok), Ok(true));
        let ign = "SigBlk:\t0000000000000000\nSigIgn:\t0000000000004000\n";
        assert_eq!(sigterm_is_default(ign), Ok(false));
        let blk = "SigBlk:\t0000000000004000\nSigIgn:\t0000000000000000\n";
        assert_eq!(sigterm_is_default(blk), Ok(false));
        assert!(sigterm_is_default("SigIgn:\t0\n").is_err());
        assert!(sigterm_is_default("SigIgn:\tzz\nSigBlk:\t0\n").is_err());
        assert!(sigterm_is_default("").is_err());
    }

    /// 段 2 の引数は 10 個の 10 進（user・ipc・net・mnt・uts の dev / ino。#4808・#4610）と、pid の共有の `0` か `1`（#4815）だけを受ける。
    #[test]
    fn cri2_stage2_args_parser() {
        let ids = ["4", "1", "4", "2", "4", "3", "4", "5", "4", "6"];
        let with = |last_id: &str, share: &str| {
            let mut v = vec!["1", "2", "3", "4", "5", "6", "7", "8", "9"];
            v.push(last_id);
            v.push(share);
            parse_stage2_args(&os(&v))
        };
        for (share, want) in [("0", false), ("1", true)] {
            let mut v = ids.to_vec();
            v.push(share);
            assert_eq!(
                parse_stage2_args(&os(&v)),
                Some(([4, 1, 4, 2, 4, 3, 4, 5, 4, 6], want))
            );
        }
        assert_eq!(parse_stage2_args(&os(&ids)), None);
        // 旧い形（8 個 + share）と 1 個多い形は受けない。
        assert_eq!(
            parse_stage2_args(&os(&["1", "2", "3", "4", "5", "6", "7", "8", "0"])),
            None
        );
        assert_eq!(
            parse_stage2_args(&os(&[
                "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "0"
            ])),
            None
        );
        for bad in ["-8", "", "0x8", "18446744073709551616"] {
            assert_eq!(with(bad, "0"), None, "{bad:?}");
        }
        for bad in ["2", "", "true", "01"] {
            assert_eq!(with("8", bad), None, "{bad:?}");
        }
    }

    /// CRI-2・CORE-3・SEC-5・#4610: 段 1 の引数は `[--share-pid] [--hostname <name>]` の順だけを受け、hostname は core と
    /// 同じ規則で検査する（空も拒否）。拒否は値を載せない固定文言。
    #[test]
    fn cri2_core3_sec5_4610_stage1_args_parser() {
        let host = |h: &str| Some(Hostname::new(h).unwrap());
        let ok = |share_pid, hostname| {
            Ok(Stage1Args {
                share_pid,
                hostname,
            })
        };
        assert_eq!(parse_stage1_args(&os(&[])), ok(false, None));
        assert_eq!(parse_stage1_args(&os(&["--share-pid"])), ok(true, None));
        assert_eq!(
            parse_stage1_args(&os(&["--hostname", "fandhe-pod-4610"])),
            ok(false, host("fandhe-pod-4610"))
        );
        assert_eq!(
            parse_stage1_args(&os(&["--share-pid", "--hostname", "a.b-c"])),
            ok(true, host("a.b-c"))
        );
        let len64 = format!("{}.{}", "a".repeat(31), "b".repeat(32));
        assert_eq!(len64.len(), 64);
        assert_eq!(
            parse_stage1_args(&os(&["--hostname", &len64])),
            ok(false, host(&len64))
        );
        let len65 = format!("{len64}c");
        for bad in [
            "",
            "pod/a",
            "a b",
            "-a",
            "a_b",
            "a.",
            "a\u{0}b",
            len65.as_str(),
        ] {
            assert_eq!(
                parse_stage1_args(&os(&["--hostname", bad])),
                Err(INVALID_HOSTNAME),
                "{bad:?}"
            );
        }
        // UTF-8 でない値も同じ文言で拒否する。
        let non_utf8 = vec![
            OsString::from("--hostname"),
            std::ffi::OsStr::from_bytes(b"a\xffb").to_owned(),
        ];
        assert_eq!(parse_stage1_args(&non_utf8), Err(INVALID_HOSTNAME));
        for bad in [
            &["--hostname"][..],
            &["--hostname", "a", "b"],
            &["--hostname", "a", "--share-pid"],
            &["--share-pid", "--share-pid"],
            &["--share-pid", "x"],
            &["x"],
            &["--hostname=a"],
        ] {
            assert_eq!(parse_stage1_args(&os(bad)), Err(USAGE_STAGE1), "{bad:?}");
        }
    }

    /// 初期 user namespace の恒等写像だけを拒否する。
    #[test]
    fn cri2_initial_uid_map_detection() {
        assert!(is_initial_uid_map("         0          0 4294967295\n"));
        assert!(!is_initial_uid_map("         0       1000          1\n"));
        assert!(!is_initial_uid_map("         0          0          1\n"));
        assert!(!is_initial_uid_map(""));
    }

    /// REPAIR-5・#4815: 読み手の止まった満杯の pipe への書き込みは期限で見切り、`O_NONBLOCK` を元へ戻す。読めれば全部届く。
    #[test]
    fn repair5_4815_write_fd_bounded_gives_up_on_full_pipe() {
        let (_r, w) = std::io::pipe().expect("pipe");
        let started = std::time::Instant::now();
        let big = vec![7u8; 1 << 20];
        assert_eq!(
            write_fd_bounded(w.as_fd(), &big, Duration::from_millis(200)),
            Err(())
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            sys::set_status_nonblocking(w.as_fd(), false).ok(),
            Some(false)
        );

        let (mut r2, w2) = std::io::pipe().expect("pipe");
        assert_eq!(
            write_fd_bounded(w2.as_fd(), b"ready\n", Duration::from_secs(1)),
            Ok(())
        );
        drop(w2);
        let mut got = Vec::new();
        r2.read_to_end(&mut got).expect("read");
        assert_eq!(got, b"ready\n");

        // 通常ファイルへは O_NONBLOCK が効かないため書かない。
        let dir = std::env::temp_dir().join(format!("repair5-4815-{}", std::process::id()));
        let file = File::create(&dir).expect("create");
        assert_eq!(
            write_fd_bounded(file.as_fd(), b"x", Duration::from_secs(1)),
            Err(())
        );
        assert_eq!(file.metadata().expect("stat").len(), 0);
        let _ = std::fs::remove_file(&dir);
    }
}

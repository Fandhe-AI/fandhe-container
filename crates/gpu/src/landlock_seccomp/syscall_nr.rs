// 出典: Linux v7.3（commit c03c1a14507dfaf8b856c2608f9ac216021fc222）の次の 2 ファイル。
//       x86_64: arch/x86/entry/syscalls/syscall_64.tbl（abi が common・64 の行。x32 の行は除く）
//       aarch64: scripts/syscall.tbl（arch/arm64/tools/syscall_64.tbl はこのファイルへの symlink。abi は
//                arch/arm64/kernel/Makefile.syscalls の common・64・renameat・rlimit・memfd_secret の行）
// 改変: moby_default::RULES に出る名前の行だけを名前の順（バイト順）に並べ替えて写した。番号は変えていない。
//       元のリポジトリに NOTICE は無い。写したのはカーネル ABI の番号で、core の seccomp の番号表と同じ扱い。

//! moby 既定 seccomp の syscall 名を x86_64・aarch64 の番号へ解決する表（GPU-3・TASK-128.3・MS-10）。
//!
//! - 両アーキの表を常に組み込み、[`Arch`] で選ぶ。組み立てるアーキと試験を回すアーキが違っても照合でき、
//!   どの CI のターゲットでも両方の表を試験できるため。ビルド対象のアーキは [`Arch::for_target`] が `cfg` で決める
//! - 各アーキの表は別々に写し、値が同じでも他アーキの値を流用しない（取り違えは誤許可・誤拒否に直結する）
//! - 表に無い名前は、そのアーキに無い syscall（`chown32`・`arch_prctl` の aarch64 等）。上流の libseccomp と同じく
//!   使う側は読み飛ばす。綴りの誤りと区別するため、[`RULES`](super::moby_default::RULES) の名前はすべて
//!   各アーキの表か試験の「無い名前」の一覧のどちらか一方に入ることを試験で確かめる
//! - 上流（moby の移植データ・カーネル）を更新するときは、出典の commit と表と「無い名前」の一覧を同じ PR で直す

/// 番号表を持つアーキ（どちらも 64 bit の native ABI。x32・aarch64 ILP32 は対象外）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    /// x86_64。
    X86_64,
    /// aarch64。
    Aarch64,
}

impl Arch {
    /// ビルド対象のアーキ。表を持たないアーキでは `None` で、使う側は組み立てを止める（fail-closed）。
    pub fn for_target() -> Option<Self> {
        if cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
            Some(Self::X86_64)
        } else if cfg!(all(target_arch = "aarch64", target_pointer_width = "64")) {
            Some(Self::Aarch64)
        } else {
            None
        }
    }

    /// `seccomp_data.arch` と比べる `AUDIT_ARCH_*` の値。
    ///
    /// 出典: `include/uapi/linux/audit.h`。Linux v7.3 の uapi で値を確認。libc 0.2.189 に無い。
    pub const fn audit_arch(self) -> u32 {
        match self {
            // EM_X86_64(62) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
            Self::X86_64 => 0xC000_003E,
            // EM_AARCH64(183) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
            Self::Aarch64 => 0xC000_00B7,
        }
    }

    /// syscall 名の番号。表は moby の `RULES` に出る名前だけを持ち、それ以外とこのアーキに無い名前は `None`。
    pub fn syscall_nr(self, name: &str) -> Option<u32> {
        let table = self.table();
        table
            .binary_search_by(|(n, _)| (*n).cmp(name))
            .ok()
            .map(|i| table[i].1)
    }

    fn table(self) -> &'static [(&'static str, u32)] {
        match self {
            Self::X86_64 => X86_64,
            Self::Aarch64 => AARCH64,
        }
    }
}

/// x86_64 の番号（名前のバイト順）。
#[rustfmt::skip]
const X86_64: &[(&str, u32)] = &[
    ("accept", 43), ("accept4", 288), ("access", 21), ("acct", 163), ("adjtimex", 159),
    ("alarm", 37), ("arch_prctl", 158), ("bind", 49), ("bpf", 321), ("brk", 12), ("cachestat", 451),
    ("capget", 125), ("capset", 126), ("chdir", 80), ("chmod", 90), ("chown", 92), ("chroot", 161),
    ("clock_adjtime", 305), ("clock_getres", 229), ("clock_gettime", 228), ("clock_nanosleep", 230),
    ("clock_settime", 227), ("clone", 56), ("clone3", 435), ("close", 3), ("close_range", 436),
    ("connect", 42), ("copy_file_range", 326), ("creat", 85), ("delete_module", 176), ("dup", 32),
    ("dup2", 33), ("dup3", 292), ("epoll_create", 213), ("epoll_create1", 291), ("epoll_ctl", 233),
    ("epoll_ctl_old", 214), ("epoll_pwait", 281), ("epoll_pwait2", 441), ("epoll_wait", 232),
    ("epoll_wait_old", 215), ("eventfd", 284), ("eventfd2", 290), ("execve", 59), ("execveat", 322),
    ("exit", 60), ("exit_group", 231), ("faccessat", 269), ("faccessat2", 439), ("fadvise64", 221),
    ("fallocate", 285), ("fanotify_init", 300), ("fanotify_mark", 301), ("fchdir", 81),
    ("fchmod", 91), ("fchmodat", 268), ("fchmodat2", 452), ("fchown", 93), ("fchownat", 260),
    ("fcntl", 72), ("fdatasync", 75), ("fgetxattr", 193), ("finit_module", 313),
    ("flistxattr", 196), ("flock", 73), ("fork", 57), ("fremovexattr", 199), ("fsconfig", 431),
    ("fsetxattr", 190), ("fsmount", 432), ("fsopen", 430), ("fspick", 433), ("fstat", 5),
    ("fstatfs", 138), ("fsync", 74), ("ftruncate", 77), ("futex", 202), ("futex_requeue", 456),
    ("futex_wait", 455), ("futex_waitv", 449), ("futex_wake", 454), ("futimesat", 261),
    ("get_mempolicy", 239), ("get_robust_list", 274), ("get_thread_area", 211), ("getcpu", 309),
    ("getcwd", 79), ("getdents", 78), ("getdents64", 217), ("getegid", 108), ("geteuid", 107),
    ("getgid", 104), ("getgroups", 115), ("getitimer", 36), ("getpeername", 52), ("getpgid", 121),
    ("getpgrp", 111), ("getpid", 39), ("getppid", 110), ("getpriority", 140), ("getrandom", 318),
    ("getresgid", 120), ("getresuid", 118), ("getrlimit", 97), ("getrusage", 98), ("getsid", 124),
    ("getsockname", 51), ("getsockopt", 55), ("gettid", 186), ("gettimeofday", 96), ("getuid", 102),
    ("getxattr", 191), ("getxattrat", 464), ("init_module", 175), ("inotify_add_watch", 254),
    ("inotify_init", 253), ("inotify_init1", 294), ("inotify_rm_watch", 255), ("io_cancel", 210),
    ("io_destroy", 207), ("io_getevents", 208), ("io_pgetevents", 333), ("io_setup", 206),
    ("io_submit", 209), ("ioctl", 16), ("ioperm", 173), ("iopl", 172), ("ioprio_get", 252),
    ("ioprio_set", 251), ("kcmp", 312), ("kill", 62), ("landlock_add_rule", 445),
    ("landlock_create_ruleset", 444), ("landlock_restrict_self", 446), ("lchown", 94),
    ("lgetxattr", 192), ("link", 86), ("linkat", 265), ("listen", 50), ("listmount", 458),
    ("listxattr", 194), ("listxattrat", 465), ("llistxattr", 195), ("lookup_dcookie", 212),
    ("lremovexattr", 198), ("lseek", 8), ("lsetxattr", 189), ("lsm_get_self_attr", 459),
    ("lsm_list_modules", 461), ("lsm_set_self_attr", 460), ("lstat", 6), ("madvise", 28),
    ("map_shadow_stack", 453), ("mbind", 237), ("membarrier", 324), ("memfd_create", 319),
    ("memfd_secret", 447), ("mincore", 27), ("mkdir", 83), ("mkdirat", 258), ("mknod", 133),
    ("mknodat", 259), ("mlock", 149), ("mlock2", 325), ("mlockall", 151), ("mmap", 9),
    ("modify_ldt", 154), ("mount", 165), ("mount_setattr", 442), ("move_mount", 429),
    ("mprotect", 10), ("mq_getsetattr", 245), ("mq_notify", 244), ("mq_open", 240),
    ("mq_timedreceive", 243), ("mq_timedsend", 242), ("mq_unlink", 241), ("mremap", 25),
    ("mseal", 462), ("msgctl", 71), ("msgget", 68), ("msgrcv", 70), ("msgsnd", 69), ("msync", 26),
    ("munlock", 150), ("munlockall", 152), ("munmap", 11), ("name_to_handle_at", 303),
    ("nanosleep", 35), ("newfstatat", 262), ("open", 2), ("open_by_handle_at", 304),
    ("open_tree", 428), ("openat", 257), ("openat2", 437), ("pause", 34), ("perf_event_open", 298),
    ("personality", 135), ("pidfd_getfd", 438), ("pidfd_open", 434), ("pidfd_send_signal", 424),
    ("pipe", 22), ("pipe2", 293), ("pkey_alloc", 330), ("pkey_free", 331), ("pkey_mprotect", 329),
    ("poll", 7), ("ppoll", 271), ("prctl", 157), ("pread64", 17), ("preadv", 295), ("preadv2", 327),
    ("prlimit64", 302), ("process_madvise", 440), ("process_mrelease", 448),
    ("process_vm_readv", 310), ("process_vm_writev", 311), ("pselect6", 270), ("ptrace", 101),
    ("pwrite64", 18), ("pwritev", 296), ("pwritev2", 328), ("quotactl", 179), ("quotactl_fd", 443),
    ("read", 0), ("readahead", 187), ("readlink", 89), ("readlinkat", 267), ("readv", 19),
    ("reboot", 169), ("recvfrom", 45), ("recvmmsg", 299), ("recvmsg", 47),
    ("remap_file_pages", 216), ("removexattr", 197), ("removexattrat", 466), ("rename", 82),
    ("renameat", 264), ("renameat2", 316), ("restart_syscall", 219), ("rmdir", 84), ("rseq", 334),
    ("rt_sigaction", 13), ("rt_sigpending", 127), ("rt_sigprocmask", 14), ("rt_sigqueueinfo", 129),
    ("rt_sigreturn", 15), ("rt_sigsuspend", 130), ("rt_sigtimedwait", 128),
    ("rt_tgsigqueueinfo", 297), ("sched_get_priority_max", 146), ("sched_get_priority_min", 147),
    ("sched_getaffinity", 204), ("sched_getattr", 315), ("sched_getparam", 143),
    ("sched_getscheduler", 145), ("sched_rr_get_interval", 148), ("sched_setaffinity", 203),
    ("sched_setattr", 314), ("sched_setparam", 142), ("sched_setscheduler", 144),
    ("sched_yield", 24), ("seccomp", 317), ("select", 23), ("semctl", 66), ("semget", 64),
    ("semop", 65), ("semtimedop", 220), ("sendfile", 40), ("sendmmsg", 307), ("sendmsg", 46),
    ("sendto", 44), ("set_mempolicy", 238), ("set_mempolicy_home_node", 450),
    ("set_robust_list", 273), ("set_thread_area", 205), ("set_tid_address", 218),
    ("setdomainname", 171), ("setfsgid", 123), ("setfsuid", 122), ("setgid", 106),
    ("setgroups", 116), ("sethostname", 170), ("setitimer", 38), ("setns", 308), ("setpgid", 109),
    ("setpriority", 141), ("setregid", 114), ("setresgid", 119), ("setresuid", 117),
    ("setreuid", 113), ("setrlimit", 160), ("setsid", 112), ("setsockopt", 54),
    ("settimeofday", 164), ("setuid", 105), ("setxattr", 188), ("setxattrat", 463), ("shmat", 30),
    ("shmctl", 31), ("shmdt", 67), ("shmget", 29), ("shutdown", 48), ("sigaltstack", 131),
    ("signalfd", 282), ("signalfd4", 289), ("socket", 41), ("socketpair", 53), ("splice", 275),
    ("stat", 4), ("statfs", 137), ("statmount", 457), ("statx", 332), ("symlink", 88),
    ("symlinkat", 266), ("sync", 162), ("sync_file_range", 277), ("syncfs", 306), ("sysinfo", 99),
    ("syslog", 103), ("tee", 276), ("tgkill", 234), ("time", 201), ("timer_create", 222),
    ("timer_delete", 226), ("timer_getoverrun", 225), ("timer_gettime", 224),
    ("timer_settime", 223), ("timerfd_create", 283), ("timerfd_gettime", 287),
    ("timerfd_settime", 286), ("times", 100), ("tkill", 200), ("truncate", 76), ("umask", 95),
    ("umount2", 166), ("uname", 63), ("unlink", 87), ("unlinkat", 263), ("unshare", 272),
    ("uretprobe", 335), ("utime", 132), ("utimensat", 280), ("utimes", 235), ("vfork", 58),
    ("vhangup", 153), ("vmsplice", 278), ("wait4", 61), ("waitid", 247), ("write", 1),
    ("writev", 20),
];

/// aarch64 の番号（名前のバイト順）。
#[rustfmt::skip]
const AARCH64: &[(&str, u32)] = &[
    ("accept", 202), ("accept4", 242), ("acct", 89), ("adjtimex", 171), ("bind", 200), ("bpf", 280),
    ("brk", 214), ("cachestat", 451), ("capget", 90), ("capset", 91), ("chdir", 49), ("chroot", 51),
    ("clock_adjtime", 266), ("clock_getres", 114), ("clock_gettime", 113), ("clock_nanosleep", 115),
    ("clock_settime", 112), ("clone", 220), ("clone3", 435), ("close", 57), ("close_range", 436),
    ("connect", 203), ("copy_file_range", 285), ("delete_module", 106), ("dup", 23), ("dup3", 24),
    ("epoll_create1", 20), ("epoll_ctl", 21), ("epoll_pwait", 22), ("epoll_pwait2", 441),
    ("eventfd2", 19), ("execve", 221), ("execveat", 281), ("exit", 93), ("exit_group", 94),
    ("faccessat", 48), ("faccessat2", 439), ("fadvise64", 223), ("fallocate", 47),
    ("fanotify_init", 262), ("fanotify_mark", 263), ("fchdir", 50), ("fchmod", 52),
    ("fchmodat", 53), ("fchmodat2", 452), ("fchown", 55), ("fchownat", 54), ("fcntl", 25),
    ("fdatasync", 83), ("fgetxattr", 10), ("finit_module", 273), ("flistxattr", 13), ("flock", 32),
    ("fremovexattr", 16), ("fsconfig", 431), ("fsetxattr", 7), ("fsmount", 432), ("fsopen", 430),
    ("fspick", 433), ("fstat", 80), ("fstatfs", 44), ("fsync", 82), ("ftruncate", 46),
    ("futex", 98), ("futex_requeue", 456), ("futex_wait", 455), ("futex_waitv", 449),
    ("futex_wake", 454), ("get_mempolicy", 236), ("get_robust_list", 100), ("getcpu", 168),
    ("getcwd", 17), ("getdents64", 61), ("getegid", 177), ("geteuid", 175), ("getgid", 176),
    ("getgroups", 158), ("getitimer", 102), ("getpeername", 205), ("getpgid", 155), ("getpid", 172),
    ("getppid", 173), ("getpriority", 141), ("getrandom", 278), ("getresgid", 150),
    ("getresuid", 148), ("getrlimit", 163), ("getrusage", 165), ("getsid", 156),
    ("getsockname", 204), ("getsockopt", 209), ("gettid", 178), ("gettimeofday", 169),
    ("getuid", 174), ("getxattr", 8), ("getxattrat", 464), ("init_module", 105),
    ("inotify_add_watch", 27), ("inotify_init1", 26), ("inotify_rm_watch", 28), ("io_cancel", 3),
    ("io_destroy", 1), ("io_getevents", 4), ("io_pgetevents", 292), ("io_setup", 0),
    ("io_submit", 2), ("ioctl", 29), ("ioprio_get", 31), ("ioprio_set", 30), ("kcmp", 272),
    ("kill", 129), ("landlock_add_rule", 445), ("landlock_create_ruleset", 444),
    ("landlock_restrict_self", 446), ("lgetxattr", 9), ("linkat", 37), ("listen", 201),
    ("listmount", 458), ("listxattr", 11), ("listxattrat", 465), ("llistxattr", 12),
    ("lookup_dcookie", 18), ("lremovexattr", 15), ("lseek", 62), ("lsetxattr", 6),
    ("lsm_get_self_attr", 459), ("lsm_list_modules", 461), ("lsm_set_self_attr", 460),
    ("madvise", 233), ("map_shadow_stack", 453), ("mbind", 235), ("membarrier", 283),
    ("memfd_create", 279), ("memfd_secret", 447), ("mincore", 232), ("mkdirat", 34),
    ("mknodat", 33), ("mlock", 228), ("mlock2", 284), ("mlockall", 230), ("mmap", 222),
    ("mount", 40), ("mount_setattr", 442), ("move_mount", 429), ("mprotect", 226),
    ("mq_getsetattr", 185), ("mq_notify", 184), ("mq_open", 180), ("mq_timedreceive", 183),
    ("mq_timedsend", 182), ("mq_unlink", 181), ("mremap", 216), ("mseal", 462), ("msgctl", 187),
    ("msgget", 186), ("msgrcv", 188), ("msgsnd", 189), ("msync", 227), ("munlock", 229),
    ("munlockall", 231), ("munmap", 215), ("name_to_handle_at", 264), ("nanosleep", 101),
    ("newfstatat", 79), ("open_by_handle_at", 265), ("open_tree", 428), ("openat", 56),
    ("openat2", 437), ("perf_event_open", 241), ("personality", 92), ("pidfd_getfd", 438),
    ("pidfd_open", 434), ("pidfd_send_signal", 424), ("pipe2", 59), ("pkey_alloc", 289),
    ("pkey_free", 290), ("pkey_mprotect", 288), ("ppoll", 73), ("prctl", 167), ("pread64", 67),
    ("preadv", 69), ("preadv2", 286), ("prlimit64", 261), ("process_madvise", 440),
    ("process_mrelease", 448), ("process_vm_readv", 270), ("process_vm_writev", 271),
    ("pselect6", 72), ("ptrace", 117), ("pwrite64", 68), ("pwritev", 70), ("pwritev2", 287),
    ("quotactl", 60), ("quotactl_fd", 443), ("read", 63), ("readahead", 213), ("readlinkat", 78),
    ("readv", 65), ("reboot", 142), ("recvfrom", 207), ("recvmmsg", 243), ("recvmsg", 212),
    ("remap_file_pages", 234), ("removexattr", 14), ("removexattrat", 466), ("renameat", 38),
    ("renameat2", 276), ("restart_syscall", 128), ("rseq", 293), ("rt_sigaction", 134),
    ("rt_sigpending", 136), ("rt_sigprocmask", 135), ("rt_sigqueueinfo", 138),
    ("rt_sigreturn", 139), ("rt_sigsuspend", 133), ("rt_sigtimedwait", 137),
    ("rt_tgsigqueueinfo", 240), ("sched_get_priority_max", 125), ("sched_get_priority_min", 126),
    ("sched_getaffinity", 123), ("sched_getattr", 275), ("sched_getparam", 121),
    ("sched_getscheduler", 120), ("sched_rr_get_interval", 127), ("sched_setaffinity", 122),
    ("sched_setattr", 274), ("sched_setparam", 118), ("sched_setscheduler", 119),
    ("sched_yield", 124), ("seccomp", 277), ("semctl", 191), ("semget", 190), ("semop", 193),
    ("semtimedop", 192), ("sendfile", 71), ("sendmmsg", 269), ("sendmsg", 211), ("sendto", 206),
    ("set_mempolicy", 237), ("set_mempolicy_home_node", 450), ("set_robust_list", 99),
    ("set_tid_address", 96), ("setdomainname", 162), ("setfsgid", 152), ("setfsuid", 151),
    ("setgid", 144), ("setgroups", 159), ("sethostname", 161), ("setitimer", 103), ("setns", 268),
    ("setpgid", 154), ("setpriority", 140), ("setregid", 143), ("setresgid", 149),
    ("setresuid", 147), ("setreuid", 145), ("setrlimit", 164), ("setsid", 157), ("setsockopt", 208),
    ("settimeofday", 170), ("setuid", 146), ("setxattr", 5), ("setxattrat", 463), ("shmat", 196),
    ("shmctl", 195), ("shmdt", 197), ("shmget", 194), ("shutdown", 210), ("sigaltstack", 132),
    ("signalfd4", 74), ("socket", 198), ("socketpair", 199), ("splice", 76), ("statfs", 43),
    ("statmount", 457), ("statx", 291), ("symlinkat", 36), ("sync", 81), ("sync_file_range", 84),
    ("syncfs", 267), ("sysinfo", 179), ("syslog", 116), ("tee", 77), ("tgkill", 131),
    ("timer_create", 107), ("timer_delete", 111), ("timer_getoverrun", 109), ("timer_gettime", 108),
    ("timer_settime", 110), ("timerfd_create", 85), ("timerfd_gettime", 87),
    ("timerfd_settime", 86), ("times", 153), ("tkill", 130), ("truncate", 45), ("umask", 166),
    ("umount2", 39), ("uname", 160), ("unlinkat", 35), ("unshare", 97), ("utimensat", 88),
    ("vhangup", 58), ("vmsplice", 75), ("wait4", 260), ("waitid", 95), ("write", 64),
    ("writev", 66),
];

#[cfg(test)]
mod tests {
    use super::super::moby_default::RULES;
    use super::*;
    use std::collections::BTreeSet;

    const ARCHES: [Arch; 2] = [Arch::X86_64, Arch::Aarch64];

    /// RULES の名前のうち x86_64 に無いもの（出典の表に common・64 の行が無い）。
    #[rustfmt::skip]
    const X86_64_ABSENT: &[&str] = &[
        "_llseek", "_newselect", "arm_fadvise64_64", "arm_sync_file_range", "breakpoint",
        "cacheflush", "chown32", "clock_adjtime64", "clock_getres_time64", "clock_gettime64",
        "clock_nanosleep_time64", "clock_settime64", "fadvise64_64", "fchown32", "fcntl64",
        "fstat64", "fstatat64", "fstatfs64", "ftruncate64", "futex_time64", "getegid32",
        "geteuid32", "getgid32", "getgroups32", "getresgid32", "getresuid32", "getuid32",
        "io_pgetevents_time64", "ipc", "lchown32", "lstat64", "mmap2", "mq_timedreceive_time64",
        "mq_timedsend_time64", "ppoll_time64", "pselect6_time64", "recv", "recvmmsg_time64",
        "riscv_flush_icache", "riscv_hwprobe", "rt_sigtimedwait_time64", "s390_pci_mmio_read",
        "s390_pci_mmio_write", "s390_runtime_instr", "sched_rr_get_interval_time64",
        "semtimedop_time64", "send", "sendfile64", "set_tls", "setfsgid32", "setfsuid32",
        "setgid32", "setgroups32", "setregid32", "setresgid32", "setresuid32", "setreuid32",
        "setuid32", "sigprocmask", "sigreturn", "socketcall", "stat64", "statfs64", "stime",
        "swapcontext", "sync_file_range2", "timer_gettime64", "timer_settime64",
        "timerfd_gettime64", "timerfd_settime64", "truncate64", "ugetrlimit", "umount",
        "utimensat_time64", "waitpid",
    ];

    /// RULES の名前のうち aarch64 に無いもの（出典の表に arm64 の abi の行が無い）。
    #[rustfmt::skip]
    const AARCH64_ABSENT: &[&str] = &[
        "_llseek", "_newselect", "access", "alarm", "arch_prctl", "arm_fadvise64_64",
        "arm_sync_file_range", "breakpoint", "cacheflush", "chmod", "chown", "chown32",
        "clock_adjtime64", "clock_getres_time64", "clock_gettime64", "clock_nanosleep_time64",
        "clock_settime64", "creat", "dup2", "epoll_create", "epoll_ctl_old", "epoll_wait",
        "epoll_wait_old", "eventfd", "fadvise64_64", "fchown32", "fcntl64", "fork", "fstat64",
        "fstatat64", "fstatfs64", "ftruncate64", "futex_time64", "futimesat", "get_thread_area",
        "getdents", "getegid32", "geteuid32", "getgid32", "getgroups32", "getpgrp", "getresgid32",
        "getresuid32", "getuid32", "inotify_init", "io_pgetevents_time64", "ioperm", "iopl", "ipc",
        "lchown", "lchown32", "link", "lstat", "lstat64", "mkdir", "mknod", "mmap2", "modify_ldt",
        "mq_timedreceive_time64", "mq_timedsend_time64", "open", "pause", "pipe", "poll",
        "ppoll_time64", "pselect6_time64", "readlink", "recv", "recvmmsg_time64", "rename",
        "riscv_flush_icache", "riscv_hwprobe", "rmdir", "rt_sigtimedwait_time64",
        "s390_pci_mmio_read", "s390_pci_mmio_write", "s390_runtime_instr",
        "sched_rr_get_interval_time64", "select", "semtimedop_time64", "send", "sendfile64",
        "set_thread_area", "set_tls", "setfsgid32", "setfsuid32", "setgid32", "setgroups32",
        "setregid32", "setresgid32", "setresuid32", "setreuid32", "setuid32", "signalfd",
        "sigprocmask", "sigreturn", "socketcall", "stat", "stat64", "statfs64", "stime",
        "swapcontext", "symlink", "sync_file_range2", "time", "timer_gettime64", "timer_settime64",
        "timerfd_gettime64", "timerfd_settime64", "truncate64", "ugetrlimit", "umount", "unlink",
        "uretprobe", "utime", "utimensat_time64", "utimes", "vfork", "waitpid",
    ];

    fn absent(arch: Arch) -> &'static [&'static str] {
        match arch {
            Arch::X86_64 => X86_64_ABSENT,
            Arch::Aarch64 => AARCH64_ABSENT,
        }
    }

    fn rule_names() -> BTreeSet<&'static str> {
        RULES.iter().flat_map(|r| r.names.iter().copied()).collect()
    }

    /// GPU-3: 表は名前のバイト順で重複が無い（binary_search の前提）。
    #[test]
    fn gpu3_tables_are_strictly_sorted() {
        for arch in ARCHES {
            let t = arch.table();
            assert!(t.windows(2).all(|w| w[0].0 < w[1].0), "{arch:?}");
            let a = absent(arch);
            assert!(a.windows(2).all(|w| w[0] < w[1]), "{arch:?} absent");
        }
    }

    /// GPU-3: RULES の名前は各アーキで表か「無い名前」のどちらか一方だけに入り、どちらにも RULES に無い名前は無い
    /// （綴りの誤り・上流の更新漏れの検出）。
    #[test]
    fn gpu3_every_rule_name_is_classified() {
        let names = rule_names();
        for arch in ARCHES {
            let present: BTreeSet<&str> = arch.table().iter().map(|(n, _)| *n).collect();
            let missing: BTreeSet<&str> = absent(arch).iter().copied().collect();
            assert!(present.is_disjoint(&missing), "{arch:?}");
            let all: BTreeSet<&str> = present.union(&missing).copied().collect();
            assert_eq!(all, names, "{arch:?}");
        }
    }

    /// GPU-3: 主な番号を具体値で照合する。同じ名前でもアーキで値が違い、流用していないこと。
    #[test]
    fn gpu3_known_numbers() {
        let cases = [
            ("read", Some(0), Some(63)),
            ("io_setup", Some(206), Some(0)),
            ("unshare", Some(272), Some(97)),
            ("newfstatat", Some(262), Some(79)),
            ("socket", Some(41), Some(198)),
            ("renameat", Some(264), Some(38)),
            ("getrlimit", Some(97), Some(163)),
            ("memfd_secret", Some(447), Some(447)),
            ("clone3", Some(435), Some(435)),
            ("arch_prctl", Some(158), None),
            ("open", Some(2), None),
            ("chown32", None, None),
            ("no_such_syscall", None, None),
        ];
        for (name, x86, arm) in cases {
            assert_eq!(Arch::X86_64.syscall_nr(name), x86, "x86_64 {name}");
            assert_eq!(Arch::Aarch64.syscall_nr(name), arm, "aarch64 {name}");
        }
        assert_eq!(Arch::X86_64.audit_arch(), 0xC000_003E);
        assert_eq!(Arch::Aarch64.audit_arch(), 0xC000_00B7);
    }

    /// GPU-3: ビルド対象のアーキは cfg のとおり（CI の x86_64・aarch64 の各ターゲットで確かめる）。
    #[test]
    fn gpu3_for_target_follows_cfg() {
        let want = if cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
            Some(Arch::X86_64)
        } else if cfg!(all(target_arch = "aarch64", target_pointer_width = "64")) {
            Some(Arch::Aarch64)
        } else {
            None
        };
        assert_eq!(Arch::for_target(), want);
    }
}

/// ビルド対象のアーキの表を libc の `SYS_*` と照合する（GPU-3。libc は dev-dependency で、対象の番号しか持たない）。
/// libc 0.2.189 に無い新しい syscall（`cachestat`・`listmount` 等）は出典の表だけで確かめる。
#[cfg(all(
    test,
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod libc_abi {
    use super::Arch;

    #[test]
    fn gpu3_numbers_match_libc() {
        #[cfg(target_arch = "x86_64")]
        #[rustfmt::skip]
        let (arch, cases): (Arch, &[(&str, libc::c_long)]) = (Arch::X86_64, &[
            ("accept", libc::SYS_accept), ("accept4", libc::SYS_accept4),
            ("access", libc::SYS_access), ("acct", libc::SYS_acct),
            ("adjtimex", libc::SYS_adjtimex), ("alarm", libc::SYS_alarm),
            ("arch_prctl", libc::SYS_arch_prctl), ("bind", libc::SYS_bind),
            ("bpf", libc::SYS_bpf), ("brk", libc::SYS_brk), ("capget", libc::SYS_capget),
            ("capset", libc::SYS_capset), ("chdir", libc::SYS_chdir), ("chmod", libc::SYS_chmod),
            ("chown", libc::SYS_chown), ("chroot", libc::SYS_chroot),
            ("clock_adjtime", libc::SYS_clock_adjtime), ("clock_getres", libc::SYS_clock_getres),
            ("clock_gettime", libc::SYS_clock_gettime),
            ("clock_nanosleep", libc::SYS_clock_nanosleep),
            ("clock_settime", libc::SYS_clock_settime), ("clone", libc::SYS_clone),
            ("clone3", libc::SYS_clone3), ("close", libc::SYS_close),
            ("close_range", libc::SYS_close_range), ("connect", libc::SYS_connect),
            ("copy_file_range", libc::SYS_copy_file_range), ("creat", libc::SYS_creat),
            ("delete_module", libc::SYS_delete_module), ("dup", libc::SYS_dup),
            ("dup2", libc::SYS_dup2), ("dup3", libc::SYS_dup3),
            ("epoll_create", libc::SYS_epoll_create), ("epoll_create1", libc::SYS_epoll_create1),
            ("epoll_ctl", libc::SYS_epoll_ctl), ("epoll_ctl_old", libc::SYS_epoll_ctl_old),
            ("epoll_pwait", libc::SYS_epoll_pwait), ("epoll_pwait2", libc::SYS_epoll_pwait2),
            ("epoll_wait", libc::SYS_epoll_wait), ("epoll_wait_old", libc::SYS_epoll_wait_old),
            ("eventfd", libc::SYS_eventfd), ("eventfd2", libc::SYS_eventfd2),
            ("execve", libc::SYS_execve), ("execveat", libc::SYS_execveat),
            ("exit", libc::SYS_exit), ("exit_group", libc::SYS_exit_group),
            ("faccessat", libc::SYS_faccessat), ("faccessat2", libc::SYS_faccessat2),
            ("fadvise64", libc::SYS_fadvise64), ("fallocate", libc::SYS_fallocate),
            ("fanotify_init", libc::SYS_fanotify_init),
            ("fanotify_mark", libc::SYS_fanotify_mark), ("fchdir", libc::SYS_fchdir),
            ("fchmod", libc::SYS_fchmod), ("fchmodat", libc::SYS_fchmodat),
            ("fchmodat2", libc::SYS_fchmodat2), ("fchown", libc::SYS_fchown),
            ("fchownat", libc::SYS_fchownat), ("fcntl", libc::SYS_fcntl),
            ("fdatasync", libc::SYS_fdatasync), ("fgetxattr", libc::SYS_fgetxattr),
            ("finit_module", libc::SYS_finit_module), ("flistxattr", libc::SYS_flistxattr),
            ("flock", libc::SYS_flock), ("fork", libc::SYS_fork),
            ("fremovexattr", libc::SYS_fremovexattr), ("fsconfig", libc::SYS_fsconfig),
            ("fsetxattr", libc::SYS_fsetxattr), ("fsmount", libc::SYS_fsmount),
            ("fsopen", libc::SYS_fsopen), ("fspick", libc::SYS_fspick),
            ("fstat", libc::SYS_fstat), ("fstatfs", libc::SYS_fstatfs),
            ("fsync", libc::SYS_fsync), ("ftruncate", libc::SYS_ftruncate),
            ("futex", libc::SYS_futex), ("futex_waitv", libc::SYS_futex_waitv),
            ("futimesat", libc::SYS_futimesat), ("get_mempolicy", libc::SYS_get_mempolicy),
            ("get_robust_list", libc::SYS_get_robust_list),
            ("get_thread_area", libc::SYS_get_thread_area), ("getcpu", libc::SYS_getcpu),
            ("getcwd", libc::SYS_getcwd), ("getdents", libc::SYS_getdents),
            ("getdents64", libc::SYS_getdents64), ("getegid", libc::SYS_getegid),
            ("geteuid", libc::SYS_geteuid), ("getgid", libc::SYS_getgid),
            ("getgroups", libc::SYS_getgroups), ("getitimer", libc::SYS_getitimer),
            ("getpeername", libc::SYS_getpeername), ("getpgid", libc::SYS_getpgid),
            ("getpgrp", libc::SYS_getpgrp), ("getpid", libc::SYS_getpid),
            ("getppid", libc::SYS_getppid), ("getpriority", libc::SYS_getpriority),
            ("getrandom", libc::SYS_getrandom), ("getresgid", libc::SYS_getresgid),
            ("getresuid", libc::SYS_getresuid), ("getrlimit", libc::SYS_getrlimit),
            ("getrusage", libc::SYS_getrusage), ("getsid", libc::SYS_getsid),
            ("getsockname", libc::SYS_getsockname), ("getsockopt", libc::SYS_getsockopt),
            ("gettid", libc::SYS_gettid), ("gettimeofday", libc::SYS_gettimeofday),
            ("getuid", libc::SYS_getuid), ("getxattr", libc::SYS_getxattr),
            ("init_module", libc::SYS_init_module),
            ("inotify_add_watch", libc::SYS_inotify_add_watch),
            ("inotify_init", libc::SYS_inotify_init), ("inotify_init1", libc::SYS_inotify_init1),
            ("inotify_rm_watch", libc::SYS_inotify_rm_watch), ("io_cancel", libc::SYS_io_cancel),
            ("io_destroy", libc::SYS_io_destroy), ("io_getevents", libc::SYS_io_getevents),
            ("io_setup", libc::SYS_io_setup), ("io_submit", libc::SYS_io_submit),
            ("ioctl", libc::SYS_ioctl), ("ioperm", libc::SYS_ioperm), ("iopl", libc::SYS_iopl),
            ("ioprio_get", libc::SYS_ioprio_get), ("ioprio_set", libc::SYS_ioprio_set),
            ("kcmp", libc::SYS_kcmp), ("kill", libc::SYS_kill),
            ("landlock_add_rule", libc::SYS_landlock_add_rule),
            ("landlock_create_ruleset", libc::SYS_landlock_create_ruleset),
            ("landlock_restrict_self", libc::SYS_landlock_restrict_self),
            ("lchown", libc::SYS_lchown), ("lgetxattr", libc::SYS_lgetxattr),
            ("link", libc::SYS_link), ("linkat", libc::SYS_linkat), ("listen", libc::SYS_listen),
            ("listxattr", libc::SYS_listxattr), ("llistxattr", libc::SYS_llistxattr),
            ("lookup_dcookie", libc::SYS_lookup_dcookie),
            ("lremovexattr", libc::SYS_lremovexattr), ("lseek", libc::SYS_lseek),
            ("lsetxattr", libc::SYS_lsetxattr), ("lstat", libc::SYS_lstat),
            ("madvise", libc::SYS_madvise), ("mbind", libc::SYS_mbind),
            ("membarrier", libc::SYS_membarrier), ("memfd_create", libc::SYS_memfd_create),
            ("memfd_secret", libc::SYS_memfd_secret), ("mincore", libc::SYS_mincore),
            ("mkdir", libc::SYS_mkdir), ("mkdirat", libc::SYS_mkdirat),
            ("mknod", libc::SYS_mknod), ("mknodat", libc::SYS_mknodat),
            ("mlock", libc::SYS_mlock), ("mlock2", libc::SYS_mlock2),
            ("mlockall", libc::SYS_mlockall), ("mmap", libc::SYS_mmap),
            ("modify_ldt", libc::SYS_modify_ldt), ("mount", libc::SYS_mount),
            ("mount_setattr", libc::SYS_mount_setattr), ("move_mount", libc::SYS_move_mount),
            ("mprotect", libc::SYS_mprotect), ("mq_getsetattr", libc::SYS_mq_getsetattr),
            ("mq_notify", libc::SYS_mq_notify), ("mq_open", libc::SYS_mq_open),
            ("mq_timedreceive", libc::SYS_mq_timedreceive),
            ("mq_timedsend", libc::SYS_mq_timedsend), ("mq_unlink", libc::SYS_mq_unlink),
            ("mremap", libc::SYS_mremap), ("mseal", libc::SYS_mseal),
            ("msgctl", libc::SYS_msgctl), ("msgget", libc::SYS_msgget),
            ("msgrcv", libc::SYS_msgrcv), ("msgsnd", libc::SYS_msgsnd),
            ("msync", libc::SYS_msync), ("munlock", libc::SYS_munlock),
            ("munlockall", libc::SYS_munlockall), ("munmap", libc::SYS_munmap),
            ("name_to_handle_at", libc::SYS_name_to_handle_at),
            ("nanosleep", libc::SYS_nanosleep), ("newfstatat", libc::SYS_newfstatat),
            ("open", libc::SYS_open), ("open_by_handle_at", libc::SYS_open_by_handle_at),
            ("open_tree", libc::SYS_open_tree), ("openat", libc::SYS_openat),
            ("openat2", libc::SYS_openat2), ("pause", libc::SYS_pause),
            ("perf_event_open", libc::SYS_perf_event_open),
            ("personality", libc::SYS_personality), ("pidfd_getfd", libc::SYS_pidfd_getfd),
            ("pidfd_open", libc::SYS_pidfd_open),
            ("pidfd_send_signal", libc::SYS_pidfd_send_signal), ("pipe", libc::SYS_pipe),
            ("pipe2", libc::SYS_pipe2), ("pkey_alloc", libc::SYS_pkey_alloc),
            ("pkey_free", libc::SYS_pkey_free), ("pkey_mprotect", libc::SYS_pkey_mprotect),
            ("poll", libc::SYS_poll), ("ppoll", libc::SYS_ppoll), ("prctl", libc::SYS_prctl),
            ("pread64", libc::SYS_pread64), ("preadv", libc::SYS_preadv),
            ("preadv2", libc::SYS_preadv2), ("prlimit64", libc::SYS_prlimit64),
            ("process_madvise", libc::SYS_process_madvise),
            ("process_mrelease", libc::SYS_process_mrelease),
            ("process_vm_readv", libc::SYS_process_vm_readv),
            ("process_vm_writev", libc::SYS_process_vm_writev), ("pselect6", libc::SYS_pselect6),
            ("ptrace", libc::SYS_ptrace), ("pwrite64", libc::SYS_pwrite64),
            ("pwritev", libc::SYS_pwritev), ("pwritev2", libc::SYS_pwritev2),
            ("quotactl", libc::SYS_quotactl), ("quotactl_fd", libc::SYS_quotactl_fd),
            ("read", libc::SYS_read), ("readahead", libc::SYS_readahead),
            ("readlink", libc::SYS_readlink), ("readlinkat", libc::SYS_readlinkat),
            ("readv", libc::SYS_readv), ("reboot", libc::SYS_reboot),
            ("recvfrom", libc::SYS_recvfrom), ("recvmmsg", libc::SYS_recvmmsg),
            ("recvmsg", libc::SYS_recvmsg), ("remap_file_pages", libc::SYS_remap_file_pages),
            ("removexattr", libc::SYS_removexattr), ("rename", libc::SYS_rename),
            ("renameat", libc::SYS_renameat), ("renameat2", libc::SYS_renameat2),
            ("restart_syscall", libc::SYS_restart_syscall), ("rmdir", libc::SYS_rmdir),
            ("rseq", libc::SYS_rseq), ("rt_sigaction", libc::SYS_rt_sigaction),
            ("rt_sigpending", libc::SYS_rt_sigpending),
            ("rt_sigprocmask", libc::SYS_rt_sigprocmask),
            ("rt_sigqueueinfo", libc::SYS_rt_sigqueueinfo),
            ("rt_sigreturn", libc::SYS_rt_sigreturn), ("rt_sigsuspend", libc::SYS_rt_sigsuspend),
            ("rt_sigtimedwait", libc::SYS_rt_sigtimedwait),
            ("rt_tgsigqueueinfo", libc::SYS_rt_tgsigqueueinfo),
            ("sched_get_priority_max", libc::SYS_sched_get_priority_max),
            ("sched_get_priority_min", libc::SYS_sched_get_priority_min),
            ("sched_getaffinity", libc::SYS_sched_getaffinity),
            ("sched_getattr", libc::SYS_sched_getattr),
            ("sched_getparam", libc::SYS_sched_getparam),
            ("sched_getscheduler", libc::SYS_sched_getscheduler),
            ("sched_rr_get_interval", libc::SYS_sched_rr_get_interval),
            ("sched_setaffinity", libc::SYS_sched_setaffinity),
            ("sched_setattr", libc::SYS_sched_setattr),
            ("sched_setparam", libc::SYS_sched_setparam),
            ("sched_setscheduler", libc::SYS_sched_setscheduler),
            ("sched_yield", libc::SYS_sched_yield), ("seccomp", libc::SYS_seccomp),
            ("select", libc::SYS_select), ("semctl", libc::SYS_semctl),
            ("semget", libc::SYS_semget), ("semop", libc::SYS_semop),
            ("semtimedop", libc::SYS_semtimedop), ("sendfile", libc::SYS_sendfile),
            ("sendmmsg", libc::SYS_sendmmsg), ("sendmsg", libc::SYS_sendmsg),
            ("sendto", libc::SYS_sendto), ("set_mempolicy", libc::SYS_set_mempolicy),
            ("set_mempolicy_home_node", libc::SYS_set_mempolicy_home_node),
            ("set_robust_list", libc::SYS_set_robust_list),
            ("set_thread_area", libc::SYS_set_thread_area),
            ("set_tid_address", libc::SYS_set_tid_address),
            ("setdomainname", libc::SYS_setdomainname), ("setfsgid", libc::SYS_setfsgid),
            ("setfsuid", libc::SYS_setfsuid), ("setgid", libc::SYS_setgid),
            ("setgroups", libc::SYS_setgroups), ("sethostname", libc::SYS_sethostname),
            ("setitimer", libc::SYS_setitimer), ("setns", libc::SYS_setns),
            ("setpgid", libc::SYS_setpgid), ("setpriority", libc::SYS_setpriority),
            ("setregid", libc::SYS_setregid), ("setresgid", libc::SYS_setresgid),
            ("setresuid", libc::SYS_setresuid), ("setreuid", libc::SYS_setreuid),
            ("setrlimit", libc::SYS_setrlimit), ("setsid", libc::SYS_setsid),
            ("setsockopt", libc::SYS_setsockopt), ("settimeofday", libc::SYS_settimeofday),
            ("setuid", libc::SYS_setuid), ("setxattr", libc::SYS_setxattr),
            ("shmat", libc::SYS_shmat), ("shmctl", libc::SYS_shmctl), ("shmdt", libc::SYS_shmdt),
            ("shmget", libc::SYS_shmget), ("shutdown", libc::SYS_shutdown),
            ("sigaltstack", libc::SYS_sigaltstack), ("signalfd", libc::SYS_signalfd),
            ("signalfd4", libc::SYS_signalfd4), ("socket", libc::SYS_socket),
            ("socketpair", libc::SYS_socketpair), ("splice", libc::SYS_splice),
            ("stat", libc::SYS_stat), ("statfs", libc::SYS_statfs), ("statx", libc::SYS_statx),
            ("symlink", libc::SYS_symlink), ("symlinkat", libc::SYS_symlinkat),
            ("sync", libc::SYS_sync), ("sync_file_range", libc::SYS_sync_file_range),
            ("syncfs", libc::SYS_syncfs), ("sysinfo", libc::SYS_sysinfo),
            ("syslog", libc::SYS_syslog), ("tee", libc::SYS_tee), ("tgkill", libc::SYS_tgkill),
            ("time", libc::SYS_time), ("timer_create", libc::SYS_timer_create),
            ("timer_delete", libc::SYS_timer_delete),
            ("timer_getoverrun", libc::SYS_timer_getoverrun),
            ("timer_gettime", libc::SYS_timer_gettime),
            ("timer_settime", libc::SYS_timer_settime),
            ("timerfd_create", libc::SYS_timerfd_create),
            ("timerfd_gettime", libc::SYS_timerfd_gettime),
            ("timerfd_settime", libc::SYS_timerfd_settime), ("times", libc::SYS_times),
            ("tkill", libc::SYS_tkill), ("truncate", libc::SYS_truncate),
            ("umask", libc::SYS_umask), ("umount2", libc::SYS_umount2),
            ("uname", libc::SYS_uname), ("unlink", libc::SYS_unlink),
            ("unlinkat", libc::SYS_unlinkat), ("unshare", libc::SYS_unshare),
            ("utime", libc::SYS_utime), ("utimensat", libc::SYS_utimensat),
            ("utimes", libc::SYS_utimes), ("vfork", libc::SYS_vfork),
            ("vhangup", libc::SYS_vhangup), ("vmsplice", libc::SYS_vmsplice),
            ("wait4", libc::SYS_wait4), ("waitid", libc::SYS_waitid), ("write", libc::SYS_write),
            ("writev", libc::SYS_writev),
        ]);
        #[cfg(target_arch = "aarch64")]
        #[rustfmt::skip]
        let (arch, cases): (Arch, &[(&str, libc::c_long)]) = (Arch::Aarch64, &[
            ("accept", libc::SYS_accept), ("accept4", libc::SYS_accept4),
            ("acct", libc::SYS_acct), ("adjtimex", libc::SYS_adjtimex), ("bind", libc::SYS_bind),
            ("bpf", libc::SYS_bpf), ("brk", libc::SYS_brk), ("capget", libc::SYS_capget),
            ("capset", libc::SYS_capset), ("chdir", libc::SYS_chdir),
            ("chroot", libc::SYS_chroot), ("clock_adjtime", libc::SYS_clock_adjtime),
            ("clock_getres", libc::SYS_clock_getres), ("clock_gettime", libc::SYS_clock_gettime),
            ("clock_nanosleep", libc::SYS_clock_nanosleep),
            ("clock_settime", libc::SYS_clock_settime), ("clone", libc::SYS_clone),
            ("clone3", libc::SYS_clone3), ("close", libc::SYS_close),
            ("close_range", libc::SYS_close_range), ("connect", libc::SYS_connect),
            ("copy_file_range", libc::SYS_copy_file_range),
            ("delete_module", libc::SYS_delete_module), ("dup", libc::SYS_dup),
            ("dup3", libc::SYS_dup3), ("epoll_create1", libc::SYS_epoll_create1),
            ("epoll_ctl", libc::SYS_epoll_ctl), ("epoll_pwait", libc::SYS_epoll_pwait),
            ("epoll_pwait2", libc::SYS_epoll_pwait2), ("eventfd2", libc::SYS_eventfd2),
            ("execve", libc::SYS_execve), ("execveat", libc::SYS_execveat),
            ("exit", libc::SYS_exit), ("exit_group", libc::SYS_exit_group),
            ("faccessat", libc::SYS_faccessat), ("faccessat2", libc::SYS_faccessat2),
            ("fadvise64", libc::SYS_fadvise64), ("fallocate", libc::SYS_fallocate),
            ("fanotify_init", libc::SYS_fanotify_init),
            ("fanotify_mark", libc::SYS_fanotify_mark), ("fchdir", libc::SYS_fchdir),
            ("fchmod", libc::SYS_fchmod), ("fchmodat", libc::SYS_fchmodat),
            ("fchown", libc::SYS_fchown), ("fchownat", libc::SYS_fchownat),
            ("fcntl", libc::SYS_fcntl), ("fdatasync", libc::SYS_fdatasync),
            ("fgetxattr", libc::SYS_fgetxattr), ("finit_module", libc::SYS_finit_module),
            ("flistxattr", libc::SYS_flistxattr), ("flock", libc::SYS_flock),
            ("fremovexattr", libc::SYS_fremovexattr), ("fsconfig", libc::SYS_fsconfig),
            ("fsetxattr", libc::SYS_fsetxattr), ("fsmount", libc::SYS_fsmount),
            ("fsopen", libc::SYS_fsopen), ("fspick", libc::SYS_fspick),
            ("fstat", libc::SYS_fstat), ("fstatfs", libc::SYS_fstatfs),
            ("fsync", libc::SYS_fsync), ("ftruncate", libc::SYS_ftruncate),
            ("futex", libc::SYS_futex), ("futex_waitv", libc::SYS_futex_waitv),
            ("get_mempolicy", libc::SYS_get_mempolicy),
            ("get_robust_list", libc::SYS_get_robust_list), ("getcpu", libc::SYS_getcpu),
            ("getcwd", libc::SYS_getcwd), ("getdents64", libc::SYS_getdents64),
            ("getegid", libc::SYS_getegid), ("geteuid", libc::SYS_geteuid),
            ("getgid", libc::SYS_getgid), ("getgroups", libc::SYS_getgroups),
            ("getitimer", libc::SYS_getitimer), ("getpeername", libc::SYS_getpeername),
            ("getpgid", libc::SYS_getpgid), ("getpid", libc::SYS_getpid),
            ("getppid", libc::SYS_getppid), ("getpriority", libc::SYS_getpriority),
            ("getrandom", libc::SYS_getrandom), ("getresgid", libc::SYS_getresgid),
            ("getresuid", libc::SYS_getresuid), ("getrusage", libc::SYS_getrusage),
            ("getsid", libc::SYS_getsid), ("getsockname", libc::SYS_getsockname),
            ("getsockopt", libc::SYS_getsockopt), ("gettid", libc::SYS_gettid),
            ("gettimeofday", libc::SYS_gettimeofday), ("getuid", libc::SYS_getuid),
            ("getxattr", libc::SYS_getxattr), ("init_module", libc::SYS_init_module),
            ("inotify_add_watch", libc::SYS_inotify_add_watch),
            ("inotify_init1", libc::SYS_inotify_init1),
            ("inotify_rm_watch", libc::SYS_inotify_rm_watch), ("io_cancel", libc::SYS_io_cancel),
            ("io_destroy", libc::SYS_io_destroy), ("io_getevents", libc::SYS_io_getevents),
            ("io_setup", libc::SYS_io_setup), ("io_submit", libc::SYS_io_submit),
            ("ioctl", libc::SYS_ioctl), ("ioprio_get", libc::SYS_ioprio_get),
            ("ioprio_set", libc::SYS_ioprio_set), ("kcmp", libc::SYS_kcmp),
            ("kill", libc::SYS_kill), ("landlock_add_rule", libc::SYS_landlock_add_rule),
            ("landlock_create_ruleset", libc::SYS_landlock_create_ruleset),
            ("landlock_restrict_self", libc::SYS_landlock_restrict_self),
            ("lgetxattr", libc::SYS_lgetxattr), ("linkat", libc::SYS_linkat),
            ("listen", libc::SYS_listen), ("listxattr", libc::SYS_listxattr),
            ("llistxattr", libc::SYS_llistxattr), ("lookup_dcookie", libc::SYS_lookup_dcookie),
            ("lremovexattr", libc::SYS_lremovexattr), ("lseek", libc::SYS_lseek),
            ("lsetxattr", libc::SYS_lsetxattr), ("madvise", libc::SYS_madvise),
            ("mbind", libc::SYS_mbind), ("membarrier", libc::SYS_membarrier),
            ("memfd_create", libc::SYS_memfd_create), ("memfd_secret", libc::SYS_memfd_secret),
            ("mincore", libc::SYS_mincore), ("mkdirat", libc::SYS_mkdirat),
            ("mknodat", libc::SYS_mknodat), ("mlock", libc::SYS_mlock),
            ("mlock2", libc::SYS_mlock2), ("mlockall", libc::SYS_mlockall),
            ("mmap", libc::SYS_mmap), ("mount", libc::SYS_mount),
            ("mount_setattr", libc::SYS_mount_setattr), ("move_mount", libc::SYS_move_mount),
            ("mprotect", libc::SYS_mprotect), ("mq_getsetattr", libc::SYS_mq_getsetattr),
            ("mq_notify", libc::SYS_mq_notify), ("mq_open", libc::SYS_mq_open),
            ("mq_timedreceive", libc::SYS_mq_timedreceive),
            ("mq_timedsend", libc::SYS_mq_timedsend), ("mq_unlink", libc::SYS_mq_unlink),
            ("mremap", libc::SYS_mremap), ("mseal", libc::SYS_mseal),
            ("msgctl", libc::SYS_msgctl), ("msgget", libc::SYS_msgget),
            ("msgrcv", libc::SYS_msgrcv), ("msgsnd", libc::SYS_msgsnd),
            ("msync", libc::SYS_msync), ("munlock", libc::SYS_munlock),
            ("munlockall", libc::SYS_munlockall), ("munmap", libc::SYS_munmap),
            ("name_to_handle_at", libc::SYS_name_to_handle_at),
            ("nanosleep", libc::SYS_nanosleep), ("newfstatat", libc::SYS_newfstatat),
            ("open_by_handle_at", libc::SYS_open_by_handle_at),
            ("open_tree", libc::SYS_open_tree), ("openat", libc::SYS_openat),
            ("openat2", libc::SYS_openat2), ("perf_event_open", libc::SYS_perf_event_open),
            ("personality", libc::SYS_personality), ("pidfd_getfd", libc::SYS_pidfd_getfd),
            ("pidfd_open", libc::SYS_pidfd_open),
            ("pidfd_send_signal", libc::SYS_pidfd_send_signal), ("pipe2", libc::SYS_pipe2),
            ("pkey_alloc", libc::SYS_pkey_alloc), ("pkey_free", libc::SYS_pkey_free),
            ("pkey_mprotect", libc::SYS_pkey_mprotect), ("ppoll", libc::SYS_ppoll),
            ("prctl", libc::SYS_prctl), ("pread64", libc::SYS_pread64),
            ("preadv", libc::SYS_preadv), ("preadv2", libc::SYS_preadv2),
            ("prlimit64", libc::SYS_prlimit64), ("process_madvise", libc::SYS_process_madvise),
            ("process_mrelease", libc::SYS_process_mrelease),
            ("process_vm_readv", libc::SYS_process_vm_readv),
            ("process_vm_writev", libc::SYS_process_vm_writev), ("pselect6", libc::SYS_pselect6),
            ("ptrace", libc::SYS_ptrace), ("pwrite64", libc::SYS_pwrite64),
            ("pwritev", libc::SYS_pwritev), ("pwritev2", libc::SYS_pwritev2),
            ("quotactl", libc::SYS_quotactl), ("quotactl_fd", libc::SYS_quotactl_fd),
            ("read", libc::SYS_read), ("readahead", libc::SYS_readahead),
            ("readlinkat", libc::SYS_readlinkat), ("readv", libc::SYS_readv),
            ("reboot", libc::SYS_reboot), ("recvfrom", libc::SYS_recvfrom),
            ("recvmmsg", libc::SYS_recvmmsg), ("recvmsg", libc::SYS_recvmsg),
            ("remap_file_pages", libc::SYS_remap_file_pages),
            ("removexattr", libc::SYS_removexattr), ("renameat2", libc::SYS_renameat2),
            ("restart_syscall", libc::SYS_restart_syscall), ("rseq", libc::SYS_rseq),
            ("rt_sigaction", libc::SYS_rt_sigaction), ("rt_sigpending", libc::SYS_rt_sigpending),
            ("rt_sigprocmask", libc::SYS_rt_sigprocmask),
            ("rt_sigqueueinfo", libc::SYS_rt_sigqueueinfo),
            ("rt_sigreturn", libc::SYS_rt_sigreturn), ("rt_sigsuspend", libc::SYS_rt_sigsuspend),
            ("rt_sigtimedwait", libc::SYS_rt_sigtimedwait),
            ("rt_tgsigqueueinfo", libc::SYS_rt_tgsigqueueinfo),
            ("sched_get_priority_max", libc::SYS_sched_get_priority_max),
            ("sched_get_priority_min", libc::SYS_sched_get_priority_min),
            ("sched_getaffinity", libc::SYS_sched_getaffinity),
            ("sched_getattr", libc::SYS_sched_getattr),
            ("sched_getparam", libc::SYS_sched_getparam),
            ("sched_getscheduler", libc::SYS_sched_getscheduler),
            ("sched_rr_get_interval", libc::SYS_sched_rr_get_interval),
            ("sched_setaffinity", libc::SYS_sched_setaffinity),
            ("sched_setattr", libc::SYS_sched_setattr),
            ("sched_setparam", libc::SYS_sched_setparam),
            ("sched_setscheduler", libc::SYS_sched_setscheduler),
            ("sched_yield", libc::SYS_sched_yield), ("seccomp", libc::SYS_seccomp),
            ("semctl", libc::SYS_semctl), ("semget", libc::SYS_semget),
            ("semop", libc::SYS_semop), ("semtimedop", libc::SYS_semtimedop),
            ("sendfile", libc::SYS_sendfile), ("sendmmsg", libc::SYS_sendmmsg),
            ("sendmsg", libc::SYS_sendmsg), ("sendto", libc::SYS_sendto),
            ("set_mempolicy", libc::SYS_set_mempolicy),
            ("set_mempolicy_home_node", libc::SYS_set_mempolicy_home_node),
            ("set_robust_list", libc::SYS_set_robust_list),
            ("set_tid_address", libc::SYS_set_tid_address),
            ("setdomainname", libc::SYS_setdomainname), ("setfsgid", libc::SYS_setfsgid),
            ("setfsuid", libc::SYS_setfsuid), ("setgid", libc::SYS_setgid),
            ("setgroups", libc::SYS_setgroups), ("sethostname", libc::SYS_sethostname),
            ("setitimer", libc::SYS_setitimer), ("setns", libc::SYS_setns),
            ("setpgid", libc::SYS_setpgid), ("setpriority", libc::SYS_setpriority),
            ("setregid", libc::SYS_setregid), ("setresgid", libc::SYS_setresgid),
            ("setresuid", libc::SYS_setresuid), ("setreuid", libc::SYS_setreuid),
            ("setsid", libc::SYS_setsid), ("setsockopt", libc::SYS_setsockopt),
            ("settimeofday", libc::SYS_settimeofday), ("setuid", libc::SYS_setuid),
            ("setxattr", libc::SYS_setxattr), ("shmat", libc::SYS_shmat),
            ("shmctl", libc::SYS_shmctl), ("shmdt", libc::SYS_shmdt),
            ("shmget", libc::SYS_shmget), ("shutdown", libc::SYS_shutdown),
            ("sigaltstack", libc::SYS_sigaltstack), ("signalfd4", libc::SYS_signalfd4),
            ("socket", libc::SYS_socket), ("socketpair", libc::SYS_socketpair),
            ("splice", libc::SYS_splice), ("statfs", libc::SYS_statfs),
            ("statx", libc::SYS_statx), ("symlinkat", libc::SYS_symlinkat),
            ("sync", libc::SYS_sync), ("syncfs", libc::SYS_syncfs),
            ("sysinfo", libc::SYS_sysinfo), ("syslog", libc::SYS_syslog), ("tee", libc::SYS_tee),
            ("tgkill", libc::SYS_tgkill), ("timer_create", libc::SYS_timer_create),
            ("timer_delete", libc::SYS_timer_delete),
            ("timer_getoverrun", libc::SYS_timer_getoverrun),
            ("timer_gettime", libc::SYS_timer_gettime),
            ("timer_settime", libc::SYS_timer_settime),
            ("timerfd_create", libc::SYS_timerfd_create),
            ("timerfd_gettime", libc::SYS_timerfd_gettime),
            ("timerfd_settime", libc::SYS_timerfd_settime), ("times", libc::SYS_times),
            ("tkill", libc::SYS_tkill), ("truncate", libc::SYS_truncate),
            ("umask", libc::SYS_umask), ("umount2", libc::SYS_umount2),
            ("uname", libc::SYS_uname), ("unlinkat", libc::SYS_unlinkat),
            ("unshare", libc::SYS_unshare), ("utimensat", libc::SYS_utimensat),
            ("vhangup", libc::SYS_vhangup), ("vmsplice", libc::SYS_vmsplice),
            ("wait4", libc::SYS_wait4), ("waitid", libc::SYS_waitid), ("write", libc::SYS_write),
            ("writev", libc::SYS_writev),
        ]);
        for (name, want) in cases {
            assert_eq!(arch.syscall_nr(name), u32::try_from(*want).ok(), "{name}");
        }
    }
}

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

    /// `seccomp_data.arch` と比べる `AUDIT_ARCH_*` の値（`include/uapi/linux/audit.h`）。
    pub const fn audit_arch(self) -> u32 {
        match self {
            // EM_X86_64(62) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
            Self::X86_64 => 0xC000_003E,
            // EM_AARCH64(183) | __AUDIT_ARCH_64BIT | __AUDIT_ARCH_LE
            Self::Aarch64 => 0xC000_00B7,
        }
    }

    /// syscall 名の番号。このアーキに無い名前は `None`。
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

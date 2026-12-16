//! moby 既定 seccomp の規則から組んだ cBPF を公開 API で解釈して照合する結合試験（GPU-3・TASK-128.3・MS-10）。
//!
//! 命令列を試験内の小さな cBPF 解釈器で実行し、`seccomp_data`（arch・nr・args）ごとの戻り値を具体値で確かめる。
//! 値は `include/uapi/linux/filter.h`・`seccomp.h` のもの。

use fandhe_container_gpu::landlock_seccomp::seccomp_filter::{
    GpuSeccompProgram, moby_default_filter,
};
use fandhe_container_gpu::landlock_seccomp::syscall_nr::Arch;

const ALL_CAPS: &[&str] = &[
    "CAP_DAC_READ_SEARCH",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_CHROOT",
    "CAP_SYS_MODULE",
    "CAP_SYS_PACCT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_SYS_NICE",
    "CAP_SYSLOG",
    "CAP_BPF",
    "CAP_PERFMON",
    "CAP_SYS_RESOURCE",
];
const KERNEL: (u32, u32) = (6, 8);
const ALLOW: u32 = 0x7fff_0000;
const ERRNO: u32 = 0x0005_0000;
const EPERM: u32 = ERRNO | 1;
const KILL: u32 = 0x8000_0000;
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// cBPF の解釈器（ld w abs・and k・ret k・jeq / jgt / jge / jset k だけを扱う）。
fn run(p: &GpuSeccompProgram, arch: u32, nr: u32, args: [u64; 6]) -> u32 {
    let mut data = Vec::new();
    data.extend(nr.to_le_bytes());
    data.extend(arch.to_le_bytes());
    data.extend(0u64.to_le_bytes());
    for a in args {
        data.extend(a.to_le_bytes());
    }
    let (mut acc, mut pc) = (0u32, 0usize);
    loop {
        let i = p.instructions()[pc];
        pc += 1;
        let k = i.k();
        let cond = match i.code() {
            0x20 => {
                let at = k as usize;
                acc = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
                continue;
            }
            0x54 => {
                acc &= k;
                continue;
            }
            0x06 => return k,
            0x15 => acc == k,
            0x25 => acc > k,
            0x35 => acc >= k,
            0x45 => acc & k != 0,
            c => panic!("unexpected opcode {c:#x}"),
        };
        pc += usize::from(if cond { i.jt() } else { i.jf() });
    }
}

fn nr(arch: Arch, name: &str) -> u32 {
    arch.syscall_nr(name).unwrap()
}

fn call(arch: Arch, caps: &[&str], kernel: (u32, u32), name: &str, args: [u64; 6]) -> u32 {
    let p = moby_default_filter(arch, caps, kernel).unwrap();
    run(&p, arch.audit_arch(), nr(arch, name), args)
}

/// GPU-3: 両アーキ・caps の有無で組み立てられ、命令数は上限（4096）内で、最後は既定の ERRNO(EPERM)。
#[test]
fn gpu3_task128_3_builds_for_both_arches() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        for caps in [&[][..], ALL_CAPS] {
            let p = moby_default_filter(arch, caps, KERNEL).unwrap();
            let len = p.instructions().len();
            assert!((300..4096).contains(&len), "{arch:?} {len}");
            assert_eq!(p.instructions().last().map(|i| i.k()), Some(EPERM));
        }
    }
}

/// GPU-3: arch の違う呼び出しと x86_64 の x32 の番号は KILL_PROCESS。aarch64 は x32 の検査を持たない。
#[test]
fn gpu3_task128_3_arch_mismatch_and_x32_are_killed() {
    let x86 = moby_default_filter(Arch::X86_64, &[], KERNEL).unwrap();
    let arm = moby_default_filter(Arch::Aarch64, &[], KERNEL).unwrap();
    let read_x86 = nr(Arch::X86_64, "read");
    assert_eq!(
        run(&x86, Arch::X86_64.audit_arch(), read_x86, [0; 6]),
        ALLOW
    );
    assert_eq!(
        run(&x86, Arch::Aarch64.audit_arch(), read_x86, [0; 6]),
        KILL
    );
    assert_eq!(run(&arm, Arch::X86_64.audit_arch(), 63, [0; 6]), KILL);
    assert_eq!(
        run(
            &x86,
            Arch::X86_64.audit_arch(),
            read_x86 | X32_SYSCALL_BIT,
            [0; 6]
        ),
        KILL
    );
    assert_eq!(
        run(
            &arm,
            Arch::Aarch64.audit_arch(),
            X32_SYSCALL_BIT | 63,
            [0; 6]
        ),
        EPERM
    );
}

/// GPU-3: 許可リストの syscall は ALLOW、どの規則にも無い番号と cap の要る syscall は ERRNO(EPERM)。
#[test]
fn gpu3_task128_3_allow_list_and_default() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        for name in ["read", "ioctl", "mmap"] {
            assert_eq!(
                call(arch, &[], KERNEL, name, [0; 6]),
                ALLOW,
                "{arch:?} {name}"
            );
        }
        assert_eq!(call(arch, &[], KERNEL, "mount", [0; 6]), EPERM, "{arch:?}");
        assert_eq!(
            call(arch, &["CAP_SYS_ADMIN"], KERNEL, "mount", [0; 6]),
            ALLOW,
            "{arch:?}"
        );
        let p = moby_default_filter(arch, &[], KERNEL).unwrap();
        assert_eq!(run(&p, arch.audit_arch(), 4000, [0; 6]), EPERM, "{arch:?}");
    }
    assert_eq!(call(Arch::X86_64, &[], KERNEL, "arch_prctl", [0; 6]), ALLOW);
}

/// GPU-3: clone3 は CAP_SYS_ADMIN が無ければ ERRNO(ENOSYS)、あれば ALLOW。
#[test]
fn gpu3_task128_3_clone3_enosys_without_sys_admin() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        assert_eq!(
            call(arch, &[], KERNEL, "clone3", [0; 6]),
            ERRNO | 38,
            "{arch:?}"
        );
        assert_eq!(
            call(arch, &["CAP_SYS_ADMIN"], KERNEL, "clone3", [0; 6]),
            ALLOW,
            "{arch:?}"
        );
    }
}

/// GPU-3: 引数の比較（Lt・Eq・MaskedEq）は 64 bit で行い、上位 32 bit も見る。
#[test]
fn gpu3_task128_3_arg_conditions_compare_64_bits() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        let one =
            |name: &str, caps: &[&str], v: u64| call(arch, caps, KERNEL, name, [v, 0, 0, 0, 0, 0]);
        // socket: family < 38 か 39・41 等だけ許可（AF_VSOCK = 40 は拒否）
        assert_eq!(one("socket", &[], 37), ALLOW, "{arch:?}");
        assert_eq!(one("socket", &[], 38), EPERM, "{arch:?}");
        assert_eq!(one("socket", &[], 39), ALLOW, "{arch:?}");
        assert_eq!(one("socket", &[], 40), EPERM, "{arch:?}");
        assert_eq!(one("socket", &[], (1 << 32) | 1), EPERM, "{arch:?}");
        // personality: 決まった値だけ許可
        assert_eq!(one("personality", &[], 0xffff_ffff), ALLOW, "{arch:?}");
        assert_eq!(one("personality", &[], 0x1_ffff_ffff), EPERM, "{arch:?}");
        assert_eq!(one("personality", &[], 1), EPERM, "{arch:?}");
        // clone: CAP_SYS_ADMIN が無ければ CLONE_NEW* の立った flags（arg0）を拒否
        assert_eq!(one("clone", &[], 0x0001_1200), ALLOW, "{arch:?}");
        assert_eq!(one("clone", &[], 0x0002_0000), EPERM, "{arch:?}");
        assert_eq!(one("clone", &[], 0x1_0000_0000), ALLOW, "{arch:?}");
        assert_eq!(
            one("clone", &["CAP_SYS_ADMIN"], 0x0002_0000),
            ALLOW,
            "{arch:?}"
        );
    }
}

/// GPU-3: min_kernel（4.8）の規則はカーネルが下回ると選ばれない。
#[test]
fn gpu3_task128_3_min_kernel() {
    for arch in [Arch::X86_64, Arch::Aarch64] {
        assert_eq!(call(arch, &[], (4, 8), "ptrace", [0; 6]), ALLOW, "{arch:?}");
        assert_eq!(call(arch, &[], (4, 7), "ptrace", [0; 6]), EPERM, "{arch:?}");
    }
}

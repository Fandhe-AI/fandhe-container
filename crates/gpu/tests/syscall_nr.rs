//! syscall 名から x86_64・aarch64 の番号への解決を公開 API で照合する結合試験（GPU-3・TASK-128.3・MS-10）。
//!
//! 期待値は出典（Linux v7.3 の `syscall_64.tbl`・`scripts/syscall.tbl`・`include/uapi/linux/audit.h`）の値。
//! 表の網羅（moby の全名の分類）と libc との照合は単体試験が担う。

use fandhe_container_gpu::landlock_seccomp::moby_default::RULES;
use fandhe_container_gpu::landlock_seccomp::syscall_nr::Arch;

/// GPU-3: 同じ名前でもアーキで番号が違い、どちらの表も常に引ける（ビルド対象のアーキに依らない）。
#[test]
fn gpu3_task128_3_numbers_per_arch() {
    let cases = [
        ("read", Some(0), Some(63)),
        ("ioctl", Some(16), Some(29)),
        ("mmap", Some(9), Some(222)),
        ("unshare", Some(272), Some(97)),
        ("clone", Some(56), Some(220)),
        ("clone3", Some(435), Some(435)),
        ("personality", Some(135), Some(92)),
        ("socket", Some(41), Some(198)),
    ];
    for (name, x86, arm) in cases {
        assert_eq!(Arch::X86_64.syscall_nr(name), x86, "x86_64 {name}");
        assert_eq!(Arch::Aarch64.syscall_nr(name), arm, "aarch64 {name}");
    }
}

/// GPU-3: そのアーキに無い syscall・32 bit 専用の名前・未知の名前は `None`。
#[test]
fn gpu3_task128_3_absent_names_are_none() {
    for name in ["open", "fork", "arch_prctl", "iopl"] {
        assert!(Arch::X86_64.syscall_nr(name).is_some(), "x86_64 {name}");
        assert_eq!(Arch::Aarch64.syscall_nr(name), None, "aarch64 {name}");
    }
    for name in [
        "chown32",
        "mmap2",
        "socketcall",
        "s390_runtime_instr",
        "",
        "READ",
    ] {
        assert_eq!(Arch::X86_64.syscall_nr(name), None, "x86_64 {name}");
        assert_eq!(Arch::Aarch64.syscall_nr(name), None, "aarch64 {name}");
    }
}

/// GPU-3: moby の規則の名前は x86_64 で 351 個、aarch64 で 307 個が番号に解決する。
#[test]
fn gpu3_task128_3_resolved_rule_names() {
    let mut names: Vec<&str> = RULES.iter().flat_map(|r| r.names.iter().copied()).collect();
    names.sort_unstable();
    names.dedup();
    let count = |arch: Arch| {
        names
            .iter()
            .filter(|n| arch.syscall_nr(n).is_some())
            .count()
    };
    assert_eq!(count(Arch::X86_64), 351);
    assert_eq!(count(Arch::Aarch64), 307);
}

/// GPU-3: `AUDIT_ARCH_*` の値と、ビルド対象のアーキの選び方。
#[test]
fn gpu3_task128_3_audit_arch_and_target() {
    assert_eq!(Arch::X86_64.audit_arch(), 0xC000_003E);
    assert_eq!(Arch::Aarch64.audit_arch(), 0xC000_00B7);
    let want = if cfg!(all(target_arch = "x86_64", target_pointer_width = "64")) {
        Some(Arch::X86_64)
    } else if cfg!(all(target_arch = "aarch64", target_pointer_width = "64")) {
        Some(Arch::Aarch64)
    } else {
        None
    };
    assert_eq!(Arch::for_target(), want);
}

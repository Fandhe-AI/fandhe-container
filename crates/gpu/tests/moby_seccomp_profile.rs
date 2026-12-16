//! moby 既定 seccomp プロファイルの移植データを公開 API で照合する結合試験（GPU-3・TASK-128.2・MS-10）。
//!
//! 期待値は移植元（moby/profiles `seccomp/default.json`・commit 65adc7e）の値。全体の一致は単体試験の
//! ハッシュ照合が担い、ここでは使う側が頼る具体値（既定の errno・件数・条件付きの規則）を照合する。

use fandhe_container_gpu::landlock_seccomp::moby_default::{
    Action, ArgCond, ArgOp, DEFAULT_ERRNO, Filter, RULES, Rule,
};

fn rules_with(name: &str) -> Vec<&'static Rule> {
    RULES.iter().filter(|r| r.names.contains(&name)).collect()
}

/// GPU-3・TASK-128.2: 既定の errno は EPERM（1）で、規則は 37 件・names は 446 件。
#[test]
fn gpu3_task128_2_default_errno_and_counts() {
    assert_eq!(DEFAULT_ERRNO, 1);
    assert_eq!(RULES.len(), 37);
    assert_eq!(RULES.iter().map(|r| r.names.len()).sum::<usize>(), 446);
}

/// GPU-3・TASK-128.2: 先頭の規則は無条件の許可で、GPU ドライバが使う `ioctl`・`mmap` を含む。
#[test]
fn gpu3_task128_2_first_rule_is_unconditional_allow() {
    let first = RULES.first().expect("RULES は空でない");
    assert_eq!(first.action, Action::Allow);
    assert!(first.args.is_empty());
    assert_eq!(first.includes, Filter::NONE);
    assert_eq!(first.excludes, Filter::NONE);
    assert_eq!(first.names.len(), 361);
    for name in ["ioctl", "mmap", "read", "write", "openat"] {
        assert!(first.names.contains(&name), "{name}");
    }
}

/// GPU-3・TASK-128.2: `mount`・`unshare`・`setns`・`bpf` は CAP_SYS_ADMIN を持つときだけ許可する
/// （`bpf` は CAP_BPF の規則にも載る）。
#[test]
fn gpu3_task128_2_sys_admin_rule() {
    let admin: Vec<&Rule> = RULES
        .iter()
        .filter(|r| r.includes.caps == ["CAP_SYS_ADMIN"])
        .collect();
    assert_eq!(admin.len(), 1);
    let r = admin[0];
    assert_eq!(r.action, Action::Allow);
    assert!(r.args.is_empty());
    assert_eq!(r.names.len(), 26);
    for name in ["mount", "unshare", "setns", "bpf"] {
        assert!(r.names.contains(&name), "{name}");
    }
    let bpf: Vec<&[&str]> = rules_with("bpf").iter().map(|r| r.includes.caps).collect();
    assert_eq!(bpf, [["CAP_SYS_ADMIN"], ["CAP_BPF"]]);
}

/// GPU-3・TASK-128.2: `clone3` は CAP_SYS_ADMIN が無いと ENOSYS（38）、`ptrace` 等は minKernel 4.8 が条件。
#[test]
fn gpu3_task128_2_conditional_rules() {
    let clone3 = rules_with("clone3");
    assert_eq!(clone3.len(), 2);
    let errno = clone3
        .iter()
        .find(|r| r.action != Action::Allow)
        .expect("clone3 の ERRNO 規則");
    assert_eq!(errno.action, Action::Errno(38));
    assert_eq!(errno.includes, Filter::NONE);
    assert_eq!(errno.excludes.caps, ["CAP_SYS_ADMIN"]);
    assert!(errno.excludes.arches.is_empty());

    let ptrace = rules_with("ptrace");
    let kernel = ptrace
        .iter()
        .find(|r| r.includes.min_kernel.is_some())
        .expect("minKernel 付きの規則");
    assert_eq!(kernel.includes.min_kernel, Some((4, 8)));
    assert_eq!(
        kernel.names,
        ["process_vm_readv", "process_vm_writev", "ptrace"]
    );
}

/// GPU-3・TASK-128.2: `clone` は CAP_SYS_ADMIN が無いとき、名前空間フラグ（マスク 0x7E020000）を
/// 立てない呼び出しだけ許可する。s390 は引数の位置が違うので別の規則。
#[test]
fn gpu3_task128_2_clone_masked_eq() {
    let mask = ArgCond {
        index: 0,
        value: 0x7E02_0000,
        value_two: 0,
        op: ArgOp::MaskedEq,
    };
    let clone: Vec<&Rule> = rules_with("clone")
        .into_iter()
        .filter(|r| !r.args.is_empty())
        .collect();
    assert_eq!(clone.len(), 2);
    assert_eq!(clone[0].args, [mask]);
    assert_eq!(clone[0].excludes.caps, ["CAP_SYS_ADMIN"]);
    assert_eq!(clone[0].excludes.arches, ["s390", "s390x"]);
    assert_eq!(clone[1].args, [ArgCond { index: 1, ..mask }]);
    assert_eq!(clone[1].includes.arches, ["s390", "s390x"]);
}

/// GPU-3・TASK-128.2: `personality` は引数が既定値の 5 通り（0・8・0x20000・0x20008・0xFFFFFFFF）だけ許可する。
#[test]
fn gpu3_task128_2_personality_args() {
    let values: Vec<u64> = rules_with("personality")
        .iter()
        .map(|r| {
            assert_eq!(r.args.len(), 1);
            assert_eq!(r.args[0].op, ArgOp::Eq);
            r.args[0].value
        })
        .collect();
    assert_eq!(values, [0, 8, 0x2_0000, 0x2_0008, 0xFFFF_FFFF]);
}

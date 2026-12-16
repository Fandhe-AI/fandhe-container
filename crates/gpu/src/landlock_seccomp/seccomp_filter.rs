//! moby 既定 seccomp の規則から cBPF のフィルタを組む（GPU-3・TASK-128.3・MS-10）。syscall は行わない純粋関数。
//!
//! - 規則の選別は moby の `setupSeccomp` に従う（[`moby_default`](super::moby_default) の doc）。arches は
//!   x86_64 を `amd64`、aarch64 を `arm64` として照らす
//! - 命令列: `seccomp_data.arch` の照合（違えば KILL_PROCESS）→ x86_64 では x32 の番号を KILL_PROCESS
//!   （core の `build_deny_filter` と同じ。arch の照合では x32 を区別できない）→ syscall ごとの判定 →
//!   既定の `ERRNO(EPERM)`
//! - 同じ syscall の規則は OR。動作の違う規則が同時に選ばれたら組み立てを失敗させる（libseccomp と同じく）
//! - 引数は 64 bit を上位・下位の 32 bit に分けて比べる（`seccomp_data.args` は両アーキとも little endian）
//! - 適用はしない。core へ渡す口は適用の本で足す（REPAIR-3）
//!
//! ponytail: syscall を番号順に線形に比べる（約 700 命令）。判定の重さが問題になったら二分探索の木にする。

use std::collections::BTreeMap;
use std::fmt;

use super::moby_default::{Action, ArgCond, ArgOp, DEFAULT_ERRNO, RULES, Rule};
use super::syscall_nr::Arch;

// 出典: `include/uapi/linux/bpf_common.h`・`filter.h`・`seccomp.h`。照合は試験の `libc_abi`。
const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_ALU: u16 = 0x04;
const BPF_AND: u16 = 0x50;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGT: u16 = 0x20;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;
const BPF_MAXINSNS: usize = 4096;
const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_DATA: u32 = 0x0000_ffff;
// `struct seccomp_data` の nr・arch・args[0] の位置。照合は試験の `libc_abi`。
const SECCOMP_DATA_NR: u32 = 0;
const SECCOMP_DATA_ARCH: u32 = 4;
const SECCOMP_DATA_ARGS: u32 = 16;
// 出典: `arch/x86/include/uapi/asm/unistd.h` の `__X32_SYSCALL_BIT`。Linux v7.3 で確認。libc 0.2.189 に無い。
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

/// cBPF の命令 1 個（`struct sock_filter` の 4 項目）。組み立てはこのモジュールだけが行う。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BpfInstruction {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

impl BpfInstruction {
    /// オペコード。
    pub const fn code(&self) -> u16 {
        self.code
    }

    /// 条件成立時のジャンプ量。
    pub const fn jt(&self) -> u8 {
        self.jt
    }

    /// 条件不成立時のジャンプ量。
    pub const fn jf(&self) -> u8 {
        self.jf
    }

    /// 即値・オフセット・戻り値。
    pub const fn k(&self) -> u32 {
        self.k
    }
}

/// 組み立てた命令列（1 以上 `BPF_MAXINSNS` 以下）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GpuSeccompProgram(Vec<BpfInstruction>);

impl GpuSeccompProgram {
    /// 命令列。
    pub fn instructions(&self) -> &[BpfInstruction] {
        &self.0
    }
}

/// 組み立ての失敗。どれも空や全許可のプログラムは返さない（fail-closed）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GpuSeccompError {
    /// 同じ syscall に動作の違う規則が選ばれた。
    ConflictingActions { name: &'static str },
    /// 1 つの syscall の判定が cBPF の条件ジャンプ（255 命令）に収まらない。
    JumpTooFar { name: &'static str },
    /// 命令数が `BPF_MAXINSNS` を超えた。
    TooManyInstructions { len: usize },
}

impl fmt::Display for GpuSeccompError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConflictingActions { name } => {
                write!(f, "conflicting seccomp actions for {name}")
            }
            Self::JumpTooFar { name } => {
                write!(f, "seccomp checks for {name} exceed the BPF jump range")
            }
            Self::TooManyInstructions { len } => write!(f, "seccomp filter has {len} instructions"),
        }
    }
}

impl std::error::Error for GpuSeccompError {}

/// moby 既定の規則から、`arch` 向けの seccomp フィルタを組む（GPU-3・TASK-128.3）。
///
/// - 前提: `caps` はコンテナの bounding set の capability 名（`CAP_*`）、`kernel` は動くカーネルの (major, minor)
/// - 戻り値: 適用前の命令列。どの規則にも当たらない syscall は `ERRNO(EPERM)`
pub fn moby_default_filter(
    arch: Arch,
    caps: &[&str],
    kernel: (u32, u32),
) -> Result<GpuSeccompProgram, GpuSeccompError> {
    build(RULES, arch, caps, kernel)
}

fn build(
    rules: &[Rule],
    arch: Arch,
    caps: &[&str],
    kernel: (u32, u32),
) -> Result<GpuSeccompProgram, GpuSeccompError> {
    let arch_name = match arch {
        Arch::X86_64 => "amd64",
        Arch::Aarch64 => "arm64",
    };
    let mut by_nr: BTreeMap<u32, (&'static str, Vec<&Rule>)> = BTreeMap::new();
    for rule in rules.iter().filter(|r| applies(r, arch_name, caps, kernel)) {
        for &name in rule.names {
            // 表に無い名前はこのアーキに無い syscall で、libseccomp と同じく読み飛ばす。
            let Some(nr) = arch.syscall_nr(name) else {
                continue;
            };
            let (_, alts) = by_nr.entry(nr).or_insert((name, Vec::new()));
            if alts.first().is_some_and(|f| f.action != rule.action) {
                return Err(GpuSeccompError::ConflictingActions { name });
            }
            alts.push(rule);
        }
    }

    let kill = ret(SECCOMP_RET_KILL_PROCESS);
    let mut out = vec![
        ld(SECCOMP_DATA_ARCH),
        jump(BPF_JEQ, arch.audit_arch(), 1, 0),
        kill,
        ld(SECCOMP_DATA_NR),
    ];
    if arch == Arch::X86_64 {
        out.extend([jump(BPF_JSET, X32_SYSCALL_BIT, 0, 1), kill]);
    }
    for (nr, (name, alts)) in by_nr {
        let block = syscall_block(&alts).ok_or(GpuSeccompError::JumpTooFar { name })?;
        let skip = u8::try_from(block.len()).map_err(|_| GpuSeccompError::JumpTooFar { name })?;
        out.push(jump(BPF_JEQ, nr, 0, skip));
        out.extend(block);
    }
    out.push(ret(errno(DEFAULT_ERRNO)));
    if out.len() > BPF_MAXINSNS {
        return Err(GpuSeccompError::TooManyInstructions { len: out.len() });
    }
    Ok(GpuSeccompProgram(out))
}

/// includes を満たし excludes に当たらないか（moby の `setupSeccomp` と同じ判定）。
fn applies(rule: &Rule, arch_name: &str, caps: &[&str], kernel: (u32, u32)) -> bool {
    let (inc, exc) = (&rule.includes, &rule.excludes);
    inc.caps.iter().all(|c| caps.contains(c))
        && (inc.arches.is_empty() || inc.arches.contains(&arch_name))
        && inc.min_kernel.is_none_or(|min| kernel >= min)
        && !exc.caps.iter().any(|c| caps.contains(c))
        && !exc.arches.contains(&arch_name)
}

/// 1 つの syscall の判定（番号の一致の後に置く）。規則ごとに引数を順に比べ、どれかが全部当たれば動作を返し、
/// どれにも当たらなければ既定を返す。ジャンプが 255 を超えるなら `None`。
fn syscall_block(alts: &[&Rule]) -> Option<Vec<BpfInstruction>> {
    let action = ret(match alts.first()?.action {
        Action::Allow => SECCOMP_RET_ALLOW,
        Action::Errno(e) => errno(e),
    });
    if alts.iter().any(|r| r.args.is_empty()) {
        return Some(vec![action]);
    }
    let mut out = Vec::new();
    for rule in alts {
        // 当たらない条件は、この規則の動作の次（次の規則か既定）へ飛ぶ。
        let mut after: usize = rule.args.iter().map(|c| cond_len(c.op)).sum::<usize>() + 1;
        for c in rule.args {
            after -= cond_len(c.op);
            push_cond(&mut out, c, after)?;
        }
        out.push(action);
    }
    out.push(ret(errno(DEFAULT_ERRNO)));
    Some(out)
}

fn cond_len(op: ArgOp) -> usize {
    match op {
        ArgOp::Eq => 4,
        ArgOp::Lt => 5,
        ArgOp::MaskedEq => 6,
    }
}

/// 引数 1 つの比較（`cond_len` 個）。当たらなければ、この比較の後に `after` 命令を飛ばした所へ進む。
fn push_cond(out: &mut Vec<BpfInstruction>, c: &ArgCond, after: usize) -> Option<()> {
    let lo = SECCOMP_DATA_ARGS + 8 * u32::from(c.index);
    let hi = lo + 4;
    let (vh, vl) = ((c.value >> 32) as u32, c.value as u32);
    // 比較の中で後ろに残る命令が `rest` 個のときの、外れの飛び先。
    let miss = |rest: usize| u8::try_from(rest + after).ok();
    match c.op {
        ArgOp::Eq => out.extend([
            ld(hi),
            jump(BPF_JEQ, vh, 0, miss(2)?),
            ld(lo),
            jump(BPF_JEQ, vl, 0, miss(0)?),
        ]),
        ArgOp::MaskedEq => out.extend([
            ld(hi),
            alu_and(vh),
            jump(BPF_JEQ, (c.value_two >> 32) as u32, 0, miss(3)?),
            ld(lo),
            alu_and(vl),
            jump(BPF_JEQ, c.value_two as u32, 0, miss(0)?),
        ]),
        // 符号なしの arg < value: 上位が大きければ外れ、小さければ当たり、等しければ下位で決める。
        ArgOp::Lt => out.extend([
            ld(hi),
            jump(BPF_JGT, vh, miss(3)?, 0),
            jump(BPF_JEQ, vh, 0, 2),
            ld(lo),
            jump(BPF_JGE, vl, miss(0)?, 0),
        ]),
    }
    Some(())
}

const fn ld(offset: u32) -> BpfInstruction {
    stmt(BPF_LD | BPF_W | BPF_ABS, offset)
}

const fn alu_and(k: u32) -> BpfInstruction {
    stmt(BPF_ALU | BPF_AND | BPF_K, k)
}

const fn ret(k: u32) -> BpfInstruction {
    stmt(BPF_RET | BPF_K, k)
}

const fn errno(e: u32) -> u32 {
    SECCOMP_RET_ERRNO | (e & SECCOMP_RET_DATA)
}

const fn stmt(code: u16, k: u32) -> BpfInstruction {
    BpfInstruction {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

const fn jump(op: u16, k: u32, jt: u8, jf: u8) -> BpfInstruction {
    BpfInstruction {
        code: BPF_JMP | op | BPF_K,
        jt,
        jf,
        k,
    }
}

#[cfg(test)]
mod tests {
    use super::super::moby_default::Filter;
    use super::*;

    const KERNEL: (u32, u32) = (6, 8);

    const fn rule(action: Action, args: &'static [ArgCond]) -> Rule {
        Rule {
            names: &["socket"],
            action,
            args,
            includes: Filter::NONE,
            excludes: Filter::NONE,
        }
    }

    const EQ_1: &[ArgCond] = &[ArgCond {
        index: 0,
        value: 1,
        value_two: 0,
        op: ArgOp::Eq,
    }];

    /// GPU-3: 同じ syscall に動作の違う規則が選ばれたら失敗する。
    #[test]
    fn gpu3_conflicting_actions_fail() {
        let rules = [rule(Action::Allow, &[]), rule(Action::Errno(38), &[])];
        assert_eq!(
            build(&rules, Arch::X86_64, &[], KERNEL),
            Err(GpuSeccompError::ConflictingActions { name: "socket" })
        );
    }

    /// GPU-3: 1 つの syscall の判定が条件ジャンプの範囲を超えたら失敗する（(4 + 1) 命令 × 60 > 255）。
    #[test]
    fn gpu3_jump_too_far_fails() {
        let rules = [rule(Action::Allow, EQ_1); 60];
        assert_eq!(
            build(&rules, Arch::X86_64, &[], KERNEL),
            Err(GpuSeccompError::JumpTooFar { name: "socket" })
        );
        // (4 + 1) × 50 + 1 = 251 は収まる
        let p = build(&rules[..50], Arch::X86_64, &[], KERNEL).unwrap();
        assert_eq!(p.instructions()[6].jf(), 251);
    }

    /// GPU-3: RULES の引数の位置は `seccomp_data.args`（6 個）に収まる。
    #[test]
    fn gpu3_rule_arg_indexes_fit_seccomp_data() {
        assert!(RULES.iter().flat_map(|r| r.args).all(|c| c.index < 6));
    }
}

/// uapi の値と `seccomp_data` の配置を libc と照合する（GPU-3。libc は dev-dependency で Linux のみ）。
#[cfg(all(test, target_os = "linux"))]
mod libc_abi {
    use super::*;

    #[test]
    fn gpu3_constants_match_libc() {
        assert_eq!(u32::from(BPF_LD), libc::BPF_LD);
        assert_eq!(u32::from(BPF_W), libc::BPF_W);
        assert_eq!(u32::from(BPF_ABS), libc::BPF_ABS);
        assert_eq!(u32::from(BPF_ALU), libc::BPF_ALU);
        assert_eq!(u32::from(BPF_AND), libc::BPF_AND);
        assert_eq!(u32::from(BPF_JMP), libc::BPF_JMP);
        assert_eq!(u32::from(BPF_JEQ), libc::BPF_JEQ);
        assert_eq!(u32::from(BPF_JGT), libc::BPF_JGT);
        assert_eq!(u32::from(BPF_JGE), libc::BPF_JGE);
        assert_eq!(u32::from(BPF_JSET), libc::BPF_JSET);
        assert_eq!(u32::from(BPF_K), libc::BPF_K);
        assert_eq!(u32::from(BPF_RET), libc::BPF_RET);
        assert_eq!(BPF_MAXINSNS, libc::BPF_MAXINSNS as usize);
        assert_eq!(SECCOMP_RET_KILL_PROCESS, libc::SECCOMP_RET_KILL_PROCESS);
        assert_eq!(SECCOMP_RET_ERRNO, libc::SECCOMP_RET_ERRNO);
        assert_eq!(SECCOMP_RET_ALLOW, libc::SECCOMP_RET_ALLOW);
        assert_eq!(SECCOMP_RET_DATA, libc::SECCOMP_RET_DATA);
        assert_eq!(DEFAULT_ERRNO, libc::EPERM as u32);
        assert_eq!(
            SECCOMP_DATA_NR as usize,
            std::mem::offset_of!(libc::seccomp_data, nr)
        );
        assert_eq!(
            SECCOMP_DATA_ARCH as usize,
            std::mem::offset_of!(libc::seccomp_data, arch)
        );
        assert_eq!(
            SECCOMP_DATA_ARGS as usize,
            std::mem::offset_of!(libc::seccomp_data, args)
        );
    }
}

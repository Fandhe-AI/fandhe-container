//! macOS ゲスト（aarch64 Linux・busybox なし）で動く試験用 rootfs と bundle の組み立て（MAC-4・PLUG-1・#5310）。
//!
//! ホストの試験バイナリは Mach-O でゲストで動かないため、`/pause` は固定の機械語から組む約 200 バイトの
//! aarch64 静的 ELF にする（ヘッダの並びは `scripts/build-microvm-test-initrd.sh` の `emit_elf_headers` と同じ）。
//! `/pause` は SIGTERM を待つだけで、受けたら終了コード 0 で終わる。
//!
//! # SIGTERM の扱い
//! コンテナの PID 1 は既定の処理（`SIG_DFL`）のシグナルを親 namespace から受けても無視する（カーネルの
//! `sig_task_ignored`）。ただしブロック中のシグナルは無視されず保留に入る（`sig_ignored` が先に見る）ため、
//! SIGTERM をブロックして `rt_sigtimedwait` で受け取り、`exit_group(0)` する。
//! stop の猶予（5 秒）や SIGKILL を待たずに終わるため、e2e の `OP_BUDGET`（9 秒）に収まる。
//!
//! # 実 VM で確かめていないこと
//! ゲストでの起動と stop での終了は未確認（実機の試験は PR #5306 の e2e.rs が担う）。確かめたのは aarch64 Linux の
//! コンテナでの実行（PID 1 として待ち続けること・外からの SIGTERM で 0 で終わること）だけ。

use std::path::{Path, PathBuf};

/// `/pause` の読み込み先（`build-microvm-test-initrd.sh` と同じ。64 KiB ページでも p_vaddr ≡ p_offset）。
pub const LOAD_ADDR: u64 = 0x40_0000;
/// コードの開始位置（ELF ヘッダ 64 + program header 56）。
pub const CODE_OFF: u64 = 120;
/// `rt_sigtimedwait` を呼び直す位置（命令の番号）。
pub const LOOP_INDEX: usize = 8;

/// `/pause` の命令列（リトルエンディアンで書く。syscall 番号は asm-generic）。
pub const PAUSE_CODE: [u32; 19] = [
    0xd288_0009, // movz x9, #0x4000         ; sigset = 1 << (SIGTERM - 1)
    0xf81f_0fe9, // str  x9, [sp, #-16]!     ; sigset をスタックへ置く
    0xd280_0000, // movz x0, #0              ; how = SIG_BLOCK
    0x9100_03e1, // mov  x1, sp              ; set
    0xd280_0002, // movz x2, #0              ; oldset = NULL
    0xd280_0103, // movz x3, #8              ; sigsetsize
    0xd280_10e8, // movz x8, #135            ; rt_sigprocmask
    0xd400_0001, // svc  #0
    0x9100_03e0, // loop: mov x0, sp         ; set
    0xd280_0001, // movz x1, #0              ; info = NULL
    0xd280_0002, // movz x2, #0              ; timeout = NULL（無期限）
    0xd280_0103, // movz x3, #8              ; sigsetsize
    0xd280_1128, // movz x8, #137            ; rt_sigtimedwait
    0xd400_0001, // svc  #0
    0xf100_3c1f, // cmp  x0, #15             ; SIGTERM を受けたか（-EINTR 等なら待ち直す）
    0x54ff_ff21, // b.ne loop                ; 7 命令戻る
    0xd280_0000, // movz x0, #0              ; 終了コード 0
    0xd280_0bc8, // movz x8, #94             ; exit_group
    0xd400_0001, // svc  #0
];

/// `/pause` の ELF のバイト列（PT_LOAD 1 個・R+X・PT_INTERP なし・section header なし）。
pub fn pause_elf() -> Vec<u8> {
    let code_len = PAUSE_CODE.len() as u64 * 4;
    let total = CODE_OFF + code_len;
    let mut b = Vec::with_capacity(total as usize);
    let mut le = |v: u64, n: usize| b.extend_from_slice(&v.to_le_bytes()[..n]);
    // ELF ヘッダ: ident（64-bit・LE・version 1・SysV）
    le(0x0000_0001_0102_464c_457f, 8);
    le(0, 8);
    le(2, 2); // e_type = ET_EXEC
    le(183, 2); // e_machine = EM_AARCH64
    le(1, 4); // e_version
    le(LOAD_ADDR + CODE_OFF, 8); // e_entry
    le(64, 8); // e_phoff
    le(0, 8); // e_shoff
    le(0, 4); // e_flags
    le(64, 2); // e_ehsize
    le(56, 2); // e_phentsize
    le(1, 2); // e_phnum
    le(64, 2); // e_shentsize
    le(0, 2); // e_shnum
    le(0, 2); // e_shstrndx
    // program header: PT_LOAD・PF_R | PF_X
    le(1, 4);
    le(5, 4);
    le(0, 8); // p_offset
    le(LOAD_ADDR, 8); // p_vaddr
    le(LOAD_ADDR, 8); // p_paddr
    le(total, 8); // p_filesz
    le(total, 8); // p_memsz
    le(4096, 8); // p_align
    for w in PAUSE_CODE {
        b.extend_from_slice(&w.to_le_bytes());
    }
    b
}

/// `rootfs` を指し `/pause` を PID 1 で動かす `config.json`（pid・mount namespace、`/proc` と `/dev` の tmpfs）。
pub fn pause_config_json(rootfs: &str) -> String {
    serde_json::json!({
        "ociVersion": "1.2.0",
        "root": {"path": rootfs, "readonly": true},
        "process": {
            "user": {"uid": 0, "gid": 0},
            "args": ["/pause"],
            "cwd": "/"
        },
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid"]}
        ],
        "linux": {"namespaces": [{"type": "pid"}, {"type": "mount"}]}
    })
    .to_string()
}

/// `dir/name/` に bundle を作る: `rootfs/pause`（0755）・`rootfs/proc`・`rootfs/dev`（0755）・`config.json`
/// （`root.path` は bundle からの相対 `rootfs`）。戻り値は bundle のディレクトリ。
/// - 前提: `dir/name` は未作成（既存なら `create_dir` が失敗する）
pub fn write_pause_bundle(dir: &Path, name: &str) -> std::io::Result<PathBuf> {
    let bundle = dir.join(name);
    let rootfs = bundle.join("rootfs");
    std::fs::create_dir(&bundle)?;
    std::fs::create_dir(&rootfs)?;
    for d in ["proc", "dev"] {
        std::fs::create_dir(rootfs.join(d))?;
        set_mode(&rootfs.join(d), 0o755)?;
    }
    set_mode(&rootfs, 0o755)?;
    let pause = rootfs.join("pause");
    std::fs::write(&pause, pause_elf())?;
    set_mode(&pause, 0o755)?;
    std::fs::write(bundle.join("config.json"), pause_config_json("rootfs"))?;
    Ok(bundle)
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode))
}

/// 非 unix のホストでは mode を持たない（ゲストへ渡すのは macOS ホストだけ）。
#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> std::io::Result<()> {
    Ok(())
}

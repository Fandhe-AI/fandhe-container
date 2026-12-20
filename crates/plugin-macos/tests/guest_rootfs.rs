//! ゲスト用の試験 rootfs の部品（`support/guest_rootfs.rs`）の単体試験（MAC-4・PLUG-1・#5310）。
//!
//! ELF のヘッダ・長さ・入口・命令列と、bundle のディレクトリ・mode・`config.json` を具体値で照合する。
//! ゲストでの実行は照合しない（部品の doc を参照）。

#[path = "support/guest_rootfs.rs"]
mod guest_rootfs;

use std::path::{Path, PathBuf};

use guest_rootfs::{
    CODE_OFF, LOAD_ADDR, LOOP_INDEX, PAUSE_CODE, pause_config_json, pause_elf, write_pause_bundle,
};

/// 排他作成した 0700 の一時ディレクトリ。Drop で自分が作ったものだけを削除する（`e2e.rs` の `TempDir` と同じ形。
/// この試験は Windows でも動くため、場所は `temp_dir()`、mode は unix だけ。#5314）。
struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(false); // 既にあれば失敗する（排他作成）
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        for n in 0..100u32 {
            let p =
                std::env::temp_dir().join(format!("fc-gr-{}-{nanos:x}-{n}", std::process::id()));
            match builder.create(&p) {
                Ok(()) => return Self(p),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create test dir: {e}"),
            }
        }
        panic!("could not create a unique test dir");
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(b[off..off + 2].try_into().expect("2 bytes"))
}
fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().expect("8 bytes"))
}

/// MAC-4: ELF ヘッダと program header が aarch64 の静的 ET_EXEC で、長さと入口がコードに合う。
#[test]
fn mac4_5310_pause_elf_header_and_length() {
    let b = pause_elf();
    assert_eq!(b.len(), 196);
    assert_eq!(&b[..16], b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
    assert_eq!(u16_at(&b, 16), 2, "ET_EXEC");
    assert_eq!(u16_at(&b, 18), 183, "EM_AARCH64");
    assert_eq!(u32_at(&b, 20), 1);
    assert_eq!(u64_at(&b, 24), 0x40_0078, "e_entry");
    assert_eq!(u64_at(&b, 32), 64, "e_phoff");
    assert_eq!(u64_at(&b, 40), 0, "e_shoff");
    assert_eq!(
        [u16_at(&b, 52), u16_at(&b, 54), u16_at(&b, 56)],
        [64, 56, 1]
    );
    assert_eq!([u16_at(&b, 58), u16_at(&b, 60), u16_at(&b, 62)], [64, 0, 0]);
    // PT_LOAD・PF_R|PF_X・offset 0 から全体を 0x400000 へ
    assert_eq!([u32_at(&b, 64), u32_at(&b, 68)], [1, 5]);
    assert_eq!(u64_at(&b, 72), 0);
    assert_eq!([u64_at(&b, 80), u64_at(&b, 88)], [LOAD_ADDR, LOAD_ADDR]);
    assert_eq!([u64_at(&b, 96), u64_at(&b, 104)], [196, 196]);
    assert_eq!(u64_at(&b, 112), 4096);
    assert_eq!(LOAD_ADDR % 0x1_0000, 0, "64 KiB pages");
    assert_eq!(CODE_OFF, 120);
    let words: Vec<u32> = (120..196).step_by(4).map(|o| u32_at(&b, o)).collect();
    assert_eq!(words, PAUSE_CODE);
}

/// MAC-4: 命令列を符号から読み直し、syscall 番号・引数・分岐先・終了コードが意図どおりかを照合する。
#[test]
fn mac4_5310_pause_code_decodes_to_sigtimedwait_loop() {
    // movz x<rd>, #imm（sf=1・hw=0）を (rd, imm) に読む
    let movz = |w: u32| {
        assert_eq!(
            w & 0xffe0_0000,
            0xd280_0000,
            "{w:#010x} is not movz xd, #imm"
        );
        (w & 0x1f, (w >> 5) & 0xffff)
    };
    let svc: Vec<usize> = (0..PAUSE_CODE.len())
        .filter(|&i| PAUSE_CODE[i] == 0xd400_0001)
        .collect();
    assert_eq!(svc, [7, 13, 18]);
    // 各 svc の直前の movz x8 が syscall 番号（asm-generic: rt_sigprocmask・rt_sigtimedwait・exit_group）
    let nr: Vec<(u32, u32)> = svc.iter().map(|&i| movz(PAUSE_CODE[i - 1])).collect();
    assert_eq!(nr, [(8, 135), (8, 137), (8, 94)]);
    // sigset は SIGTERM（15）のビットだけで、sp-16 へ書いてから set に sp を渡す
    assert_eq!(movz(PAUSE_CODE[0]), (9, 1 << (15 - 1)));
    assert_eq!(PAUSE_CODE[1], 0xf81f_0fe9, "str x9, [sp, #-16]!");
    assert_eq!(movz(PAUSE_CODE[2]), (0, 0), "SIG_BLOCK");
    assert_eq!(PAUSE_CODE[3], 0x9100_03e1, "mov x1, sp");
    assert_eq!(PAUSE_CODE[LOOP_INDEX], 0x9100_03e0, "mov x0, sp");
    assert_eq!(movz(PAUSE_CODE[10]), (2, 0), "timeout = NULL");
    assert_eq!(movz(PAUSE_CODE[5]), (3, 8));
    assert_eq!(movz(PAUSE_CODE[11]), (3, 8));
    // cmp x0, #15（subs xzr, x0, #15）と b.ne の分岐先
    assert_eq!(PAUSE_CODE[14], 0xf100_0000 | (15 << 10) | 0x1f);
    let bne = PAUSE_CODE[15];
    assert_eq!(bne & 0xff00_001f, 0x5400_0001, "b.ne");
    let imm19 = ((bne >> 5) & 0x7_ffff) as i32;
    let off = (imm19 << 13) >> 13;
    assert_eq!(15 + off, LOOP_INDEX as i32);
    assert_eq!(movz(PAUSE_CODE[16]), (0, 0), "exit code 0");
}

/// MAC-4・PLUG-1: `config.json` が rootfs と `/pause` を指し、ゲストの検証が要る項目を持つ。
#[test]
fn mac4_plug1_5310_pause_config_json() {
    let v: serde_json::Value = serde_json::from_str(&pause_config_json("rootfs")).expect("json");
    let want = serde_json::json!({
        "ociVersion": "1.2.0",
        "root": {"path": "rootfs", "readonly": true},
        "process": {"user": {"uid": 0, "gid": 0}, "args": ["/pause"], "cwd": "/"},
        "mounts": [
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid"]}
        ],
        "linux": {"namespaces": [{"type": "pid"}, {"type": "mount"}]}
    });
    assert_eq!(v, want);
}

/// MAC-4: bundle に `config.json`・`rootfs/pause`（0755・ELF と同じ中身）・`rootfs/proc`・`rootfs/dev` ができる。
#[test]
fn mac4_5310_write_pause_bundle_layout() {
    let dir = TempDir::new();
    let base = dir.path();
    let bundle = write_pause_bundle(base, "b").expect("bundle");
    assert_eq!(bundle, base.join("b"));
    let rootfs = bundle.join("rootfs");
    let mut names: Vec<String> = std::fs::read_dir(&rootfs)
        .expect("read_dir")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["dev", "pause", "proc"]);
    assert_eq!(
        std::fs::read(rootfs.join("pause")).expect("read"),
        pause_elf()
    );
    assert_eq!(
        std::fs::read_to_string(bundle.join("config.json")).expect("read"),
        pause_config_json("rootfs")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for p in ["", "pause", "proc", "dev"] {
            let md = std::fs::symlink_metadata(rootfs.join(p)).expect("lstat");
            assert_eq!(md.permissions().mode() & 0o7777, 0o755, "{p}");
        }
    }
    assert!(write_pause_bundle(base, "b").is_err(), "existing bundle");
}

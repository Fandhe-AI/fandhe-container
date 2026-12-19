//! CUDA ワークロードの実機試験の判定に使う純関数（GPU-2・TASK-127.6・#552・MS-10）。
//!
//! 入力の生成・CPU 参照値・相対誤差・mountinfo の解析・namespace の分離の判定だけを持つ。`crates/gpu/tests/cuda_workload.rs`
//! （単体試験）と `crates/supervisor/tests/supervisor_bin_real.rs`（実機の試行の判定）が `#[path]` で取り込む。

use std::collections::BTreeSet;

pub const MAX_REL_ERR: f64 = 1e-3;
const SAMPLE_ROWS: usize = 64;

/// 決定的な入力生成（xorshift32）。値は [0.5, 1.0)。参照値が 0 に近づかないようにする。
pub fn gen_matrix(seed: u32, count: usize) -> Vec<f32> {
    let mut x = seed.max(1);
    (0..count)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            // 23 ビットなら 0.5 + k / 2^24 が f32 で丸めなしに表せ、1.0 に届かない。
            0.5 + (x >> 9) as f32 / (1u32 << 24) as f32
        })
        .collect()
}

pub fn f32s_to_le(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|f| f.to_le_bytes()).collect()
}

/// 長さが `n * n * 4` ちょうどでなければ拒否する（無制限確保の防止も兼ね、呼び出し側が上限を先に検査する）。
pub fn le_to_f32s(bytes: &[u8], n: usize) -> Result<Vec<f32>, String> {
    let want = n
        .checked_mul(n)
        .and_then(|c| c.checked_mul(4))
        .ok_or("matrix size overflow")?;
    if bytes.len() != want {
        return Err(format!("output size {} != expected {want}", bytes.len()));
    }
    Ok(bytes
        .as_chunks::<4>()
        .0
        .iter()
        .copied()
        .map(f32::from_le_bytes)
        .collect())
}

/// 検査する行の添字（最大 `SAMPLE_ROWS` 行を等間隔に抜き出す）。
pub fn sample_rows(n: usize) -> Vec<usize> {
    let step = (n / SAMPLE_ROWS).max(1);
    (0..n).step_by(step).take(SAMPLE_ROWS).collect()
}

/// 抜き出した行の CPU 参照値（f64 累算）。`(行, 列, 値)` ではなく行ごとの配列で返す。
pub fn cpu_reference_rows(a: &[f32], b: &[f32], n: usize, rows: &[usize]) -> Vec<Vec<f64>> {
    rows.iter()
        .map(|&i| {
            (0..n)
                .map(|j| {
                    (0..n)
                        .map(|k| {
                            let av = a.get(i * n + k).copied().unwrap_or(f32::NAN);
                            let bv = b.get(k * n + j).copied().unwrap_or(f32::NAN);
                            f64::from(av) * f64::from(bv)
                        })
                        .sum()
                })
                .collect()
        })
        .collect()
}

/// `(最大相対誤差, 非有限値の件数)`。参照値が 0 のときは絶対誤差を使う。
pub fn max_rel_err(c: &[f32], reference: &[Vec<f64>], rows: &[usize], n: usize) -> (f64, usize) {
    let mut max = 0.0f64;
    let mut nonfinite = 0usize;
    for (row, &i) in reference.iter().zip(rows) {
        for (j, &r) in row.iter().enumerate() {
            let g = f64::from(c.get(i * n + j).copied().unwrap_or(f32::NAN));
            if !g.is_finite() {
                nonfinite += 1;
                continue;
            }
            let err = if r == 0.0 {
                g.abs()
            } else {
                ((g - r) / r).abs()
            };
            max = max.max(err);
        }
    }
    (max, nonfinite)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    pub id: u64,
    pub mountpoint: String,
    pub options: Vec<String>,
}

/// mountinfo の `\040` 等の 8 進エスケープを戻す。
fn unescape_mountinfo(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let oct = b
            .get(i + 1..i + 4)
            .filter(|d| c == b'\\' && d.iter().all(|c| (b'0'..=b'7').contains(c)))
            .and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        match oct {
            Some(v) => {
                out.push(v);
                i += 4;
            }
            None => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    text.lines()
        .filter_map(|line| {
            let mut f = line.split(' ');
            let id = f.next()?.parse().ok()?;
            let mountpoint = unescape_mountinfo(f.nth(3)?);
            let options = f.next()?.split(',').map(String::from).collect();
            Some(MountEntry {
                id,
                mountpoint,
                options,
            })
        })
        .collect()
}

/// 1 つのプロセスから見た namespace の証跡。コンテナの側は PID 1、ホストの側は試験プロセスのもの。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsIdent {
    /// `/proc/<pid>/ns/` の pid・mnt・uts・ipc。
    pub ns: [String; 4],
    pub hostname: String,
    /// 自分の pid namespace での pid（`NSpid` の末尾）。
    pub self_pid: u32,
    pub mount_ids: BTreeSet<u64>,
}

/// 4 種の namespace の分離（GPU-2）。1 つでも満たさなければ理由を返す。
pub fn check_isolation(host: &NsIdent, rep: &NsIdent, want_hostname: &str) -> Result<(), String> {
    for (i, name) in ["pid", "mnt", "uts", "ipc"].iter().enumerate() {
        if rep.ns.get(i) == host.ns.get(i) {
            return Err(format!("{name} namespace is shared with the host"));
        }
    }
    if rep.hostname != want_hostname || rep.hostname == host.hostname {
        return Err("hostname is not the container's own".into());
    }
    if rep.self_pid != 1 {
        return Err(format!("pid is {} (expected 1)", rep.self_pid));
    }
    if rep.mount_ids.is_empty() || !rep.mount_ids.is_disjoint(&host.mount_ids) {
        return Err("mountinfo is shared with the host".into());
    }
    Ok(())
}

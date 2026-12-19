//! CUDA ワークロードの実機試験の判定に使う純関数と、その単体試験（GPU-2・TASK-127.6・#552・MS-10）。
//!
//! - 入力の生成・CPU 参照値・相対誤差・mountinfo の解析・namespace の分離の判定だけを持ち、単体試験は既定の集合で回る
//! - 実機の起動は `crates/supervisor/tests/supervisor_bin_real.rs` が、本番と同じ core の create / start の経路で行い
//!   （`--cuda-workload`・シナリオ O）、本ファイルを `#[path]` で取り込んで結果を判定する。必要環境・環境変数・実行手順は
//!   `docs/verification/real-machine-tests.md`
#![cfg(target_os = "linux")]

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

#[cfg(test)]
mod tests {
    use super::*;

    fn rel(a: &[f32], b: &[f32], c: &[f32], n: usize) -> (f64, usize) {
        let rows = sample_rows(n);
        let r = cpu_reference_rows(a, b, n, &rows);
        max_rel_err(c, &r, &rows, n)
    }

    /// GPU-2: 参照値どおりなら誤差 0、2e-3 の相対ずれは 1e-3 を超え、NaN は非有限として数える。
    #[test]
    fn gpu2_rel_err_accepts_exact_and_rejects_perturbation() {
        let n = 2;
        let a = [1.0f32, 2.0, 3.0, 4.0];
        let b = [5.0f32, 6.0, 7.0, 8.0];
        let mut c = [19.0f32, 22.0, 43.0, 50.0];
        assert_eq!(rel(&a, &b, &c, n), (0.0, 0));
        c[1] = 22.0 * 1.002;
        let (err, nf) = rel(&a, &b, &c, n);
        assert!(err > MAX_REL_ERR && err < 2.1e-3 && nf == 0, "err={err}");
        c[1] = f32::NAN;
        assert_eq!(rel(&a, &b, &c, n).1, 1);
    }

    /// GPU-2: 既知の 2x2 の積の具体値。
    #[test]
    fn gpu2_cpu_reference_matches_known_2x2() {
        let r = cpu_reference_rows(&[1.0, 2.0, 3.0, 4.0], &[5.0, 6.0, 7.0, 8.0], 2, &[0, 1]);
        assert_eq!(r, vec![vec![19.0, 22.0], vec![43.0, 50.0]]);
        assert_eq!(sample_rows(1024).len(), 64);
        assert_eq!(sample_rows(1024)[1], 16);
    }

    /// GPU-2: 同じ seed で同じ列、値は [0.5, 1.0)。
    #[test]
    fn gpu2_input_generation_is_deterministic_and_bounded() {
        let a = gen_matrix(7, 100_000);
        assert_eq!(a, gen_matrix(7, 100_000));
        assert_ne!(a, gen_matrix(8, 100_000));
        assert!(a.iter().all(|v| (0.5..1.0).contains(v)));
    }

    /// GPU-2: 期待サイズと異なる出力は拒否し、一致すれば往復できる。
    #[test]
    fn gpu2_output_size_mismatch_is_rejected() {
        assert!(le_to_f32s(&[0u8; 15], 2).is_err());
        assert!(le_to_f32s(&[0u8; 17], 2).is_err());
        let v = [1.5f32, 2.5, 3.5, 4.5];
        assert_eq!(le_to_f32s(&f32s_to_le(&v), 2).unwrap(), v);
    }

    /// GPU-2: mountinfo から ID・マウントポイント・オプションを取り、`\040` を戻す。
    #[test]
    fn gpu2_mountinfo_parse_ids_options_and_unescape() {
        let line = "36 35 98:0 / /mnt/a\\040b ro,nosuid,nodev shared:1 - ext3 /dev/x rw\n";
        let m = parse_mountinfo(line);
        assert_eq!(
            m,
            vec![MountEntry {
                id: 36,
                mountpoint: "/mnt/a b".into(),
                options: vec!["ro".into(), "nosuid".into(), "nodev".into()],
            }]
        );
    }

    /// GPU-2: namespace・hostname・pid・mount ID のどれか 1 つでも分離されていなければ判定が失敗する。
    #[test]
    fn gpu2_isolation_check_rejects_shared_ns_or_mount_ids() {
        let rep = NsIdent {
            ns: ["pid:[1]", "mnt:[2]", "uts:[3]", "ipc:[4]"].map(String::from),
            hostname: "fc-gpu-cuda-1".into(),
            self_pid: 1,
            mount_ids: BTreeSet::from([100, 101]),
        };
        let host = NsIdent {
            ns: ["pid:[9]", "mnt:[9]", "uts:[9]", "ipc:[9]"].map(String::from),
            hostname: "host".into(),
            self_pid: 4242,
            mount_ids: BTreeSet::from([1, 2]),
        };
        assert_eq!(check_isolation(&host, &rep, "fc-gpu-cuda-1"), Ok(()));
        for i in 0..4 {
            let mut h = host.clone();
            h.ns[i] = rep.ns[i].clone();
            assert!(
                check_isolation(&h, &rep, "fc-gpu-cuda-1").is_err(),
                "ns {i}"
            );
        }
        let mut h = host.clone();
        h.hostname = rep.hostname.clone();
        assert!(check_isolation(&h, &rep, "fc-gpu-cuda-1").is_err());
        assert!(check_isolation(&host, &rep, "other").is_err());
        let mut r = rep.clone();
        r.self_pid = 2;
        assert!(check_isolation(&host, &r, "fc-gpu-cuda-1").is_err());
        let mut h = host.clone();
        h.mount_ids.insert(100);
        assert!(check_isolation(&h, &rep, "fc-gpu-cuda-1").is_err());
    }
}

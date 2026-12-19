//! CUDA ワークロードの実機試験の判定（`support/cuda_check.rs`）の単体試験（GPU-2・TASK-127.6・#552・MS-10）。
//!
//! 実機の起動は `crates/supervisor/tests/supervisor_bin_real.rs` が、本番と同じ core の create / start の経路で行い
//! （`--cuda-workload`・シナリオ O）、同じ判定を取り込む。必要環境・環境変数・実行手順は `docs/verification/real-machine-tests.md`
#![cfg(target_os = "linux")]

use std::collections::BTreeSet;

#[path = "support/cuda_check.rs"]
mod cuda_check;
use cuda_check::*;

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

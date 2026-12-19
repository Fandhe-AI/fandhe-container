//! CRI の設定から `config.json` への変換の試験（CRI-1・CRI-2・ERR-3・OCI-4・SEC-1・SEC-5・REPAIR-12。#2395）。
//!
//! 生成物を core の `oci_runtime::parse_config_bytes` で読み戻し、具体値で照合する。

use std::num::NonZeroU32;

use fandhe_container_core::oci_runtime::{self, NamespaceKind};
use fandhe_container_cri::adapter::{
    CRI_CDI_DEVICE_NAME_MAX, CRI_CDI_DEVICES_ANNOTATION, CRI_CDI_DEVICES_MAX,
    CRI_IMAGE_ID_ANNOTATION,
};
use fandhe_container_cri::bundle::spec::{
    MAX_ADDITIONAL_GIDS, MAX_ARGS, MAX_CONFIG_BYTES, MAX_ENV, MAX_HOSTNAME_BYTES, MAX_MOUNTS,
    MAX_PATH_BYTES, MAX_PROTECTED_PATHS, MAX_STRING_BYTES,
};
use fandhe_container_cri::bundle::{
    BundleFiles, ImageDefaults, PodNamespacePaths, build_runtime_config,
    build_runtime_config_with_files, build_runtime_config_with_pod_namespaces,
    build_runtime_config_with_pod_netns, resolve_log_path, validate_config,
    validate_config_with_pods,
};
use fandhe_container_cri::error::CriErrorCode;
use fandhe_container_cri::runtime::v1::{
    Capability, ContainerConfig, ContainerMetadata, DnsConfig, ImageSpec, Int64Value, KeyValue,
    LinuxContainerConfig, LinuxContainerResources, LinuxContainerSecurityContext,
    LinuxPodSandboxConfig, LinuxSandboxSecurityContext, Mount, MountPropagation, NamespaceMode,
    NamespaceOption, PodSandboxConfig, PodSandboxMetadata, SecurityProfile, UserNamespace,
    security_profile::ProfileType,
};
use fandhe_container_cri::runtime::v1::{CdiDevice, Device};
use serde_json::Value;

fn pod() -> PodSandboxConfig {
    PodSandboxConfig {
        metadata: Some(PodSandboxMetadata {
            name: "crictl-smoke-pod".into(),
            namespace: "crictl-smoke".into(),
            uid: "crictl-smoke-uid-0001".into(),
            attempt: 0,
        }),
        ..Default::default()
    }
}

fn ctr() -> ContainerConfig {
    ContainerConfig {
        metadata: Some(ContainerMetadata {
            name: "crictl-smoke-ctr".into(),
            attempt: 0,
        }),
        image: Some(ImageSpec {
            image: "docker.io/library/alpine:3.20".into(),
            ..Default::default()
        }),
        command: vec!["/bin/sh".into(), "-c".into(), "sleep 30".into()],
        ..Default::default()
    }
}

fn with_sc(f: impl FnOnce(&mut LinuxContainerSecurityContext)) -> ContainerConfig {
    let mut sc = LinuxContainerSecurityContext::default();
    f(&mut sc);
    let mut c = ctr();
    c.linux = Some(LinuxContainerConfig {
        security_context: Some(sc),
        ..Default::default()
    });
    c
}

fn build(p: &PodSandboxConfig, c: &ContainerConfig) -> Value {
    let json = build_runtime_config(p, c, &ImageDefaults::default()).expect("build");
    serde_json::from_slice(json.as_bytes()).expect("json")
}

fn code(p: &PodSandboxConfig, c: &ContainerConfig) -> CriErrorCode {
    build_runtime_config(p, c, &ImageDefaults::default())
        .expect_err("must be rejected")
        .code()
}

fn s(v: &Value) -> &str {
    v.as_str().expect("string")
}

/// CRI-2・CORE-5・SEC-1: readonly_rootfs=true は root.readonly=true へ写り、core が読み戻す（#2827）。
#[test]
fn cri2_core5_readonly_rootfs_maps_to_root_readonly() {
    let c = with_sc(|sc| sc.readonly_rootfs = true);
    let v = build(&pod(), &c);
    assert_eq!(
        v["root"],
        serde_json::json!({"path": "rootfs", "readonly": true})
    );
    let json = build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("build");
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).expect("core parses it");
    assert!(cfg.root().readonly());
    assert!(cfg.unapplied_fields().is_empty());
}

/// CRI-2・CRI-6・#4078: tty=true は `process.terminal: true` に写り、core の parser が読み戻せる。
#[test]
fn cri2_cri6_4078_tty_maps_to_process_terminal() {
    let mut c = ctr();
    c.tty = true;
    let v = build(&pod(), &c);
    assert_eq!(v["process"]["terminal"], serde_json::json!(true));
    let json = build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("build");
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).expect("core parses it");
    assert!(cfg.process().is_some_and(|p| p.terminal()));
    assert!(cfg.unapplied_fields().is_empty());
}

/// CRI-2・CRI-6・#4078: tty=false と stdin / stdin_once は config.json に何も出さず、既定の出力とバイト単位で同じ。
#[test]
fn cri2_cri6_4078_stdin_and_no_tty_keep_output_unchanged() {
    let base = build_runtime_config(&pod(), &ctr(), &ImageDefaults::default()).expect("build");
    let v: Value = serde_json::from_slice(base.as_bytes()).expect("json");
    assert!(v["process"].get("terminal").is_none());
    for (stdin, once) in [(true, false), (true, true), (false, true)] {
        let mut c = ctr();
        c.stdin = stdin;
        c.stdin_once = once;
        let b = build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("accepted");
        assert_eq!(b, base, "stdin={stdin} stdin_once={once}");
    }
}

/// readonly_rootfs=false・security context なしは従来の出力のまま（readonly キーなし）。
#[test]
fn cri2_readonly_rootfs_false_keeps_output_unchanged() {
    let a = build_runtime_config(&pod(), &ctr(), &ImageDefaults::default()).expect("build");
    let f = with_sc(|sc| sc.readonly_rootfs = false);
    let b = build_runtime_config(&pod(), &f, &ImageDefaults::default()).expect("build");
    assert_eq!(a, b);
    let v: Value = serde_json::from_slice(b.as_bytes()).expect("json");
    assert_eq!(v["root"], serde_json::json!({"path": "rootfs"}));
    let cfg = oci_runtime::parse_config_bytes(b.as_bytes()).expect("core parses it");
    assert!(!cfg.root().readonly());
}

/// CRI-1: crictl 疎通確認の fixture（scripts/testdata/cri/{pod,container}.json と同内容）が core の parser に通る。
#[test]
fn cri_1_crictl_smoke_fixture_round_trip() {
    let json = build_runtime_config(&pod(), &ctr(), &ImageDefaults::default()).expect("build");
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).expect("core parses it");
    assert!(
        cfg.unapplied_fields().is_empty(),
        "{:?}",
        cfg.unapplied_fields()
    );
    let proc = cfg.process().expect("process");
    assert_eq!(proc.args(), ["/bin/sh", "-c", "sleep 30"]);
    assert_eq!(proc.cwd().to_str(), Some("/"));
    assert_eq!((proc.user().uid(), proc.user().gid()), (0, 0));
    assert_eq!(cfg.root().path().to_str(), Some("rootfs"));
    assert!(cfg.mounts().is_empty());
    assert_eq!(cfg.hostname(), None);
    let kinds: Vec<NamespaceKind> = cfg.namespaces().iter().map(|n| n.kind()).collect();
    assert_eq!(
        kinds,
        [
            NamespaceKind::Pid,
            NamespaceKind::Ipc,
            NamespaceKind::Mount,
            NamespaceKind::Uts,
            NamespaceKind::User,
            NamespaceKind::Network,
        ]
    );
    assert!(cfg.namespaces().iter().all(|n| n.path().is_none()));
}

/// 本モジュールが持つ上限は core の `CONFIG_MAX_*` と同値（cri が core の config 型へ依存しないための複製の照合）。
#[test]
fn limits_match_core_constants() {
    assert_eq!(MAX_CONFIG_BYTES, oci_runtime::CONFIG_MAX_BYTES);
    assert_eq!(MAX_ARGS, oci_runtime::CONFIG_MAX_ARGS);
    assert_eq!(MAX_ENV, oci_runtime::CONFIG_MAX_ENV);
    assert_eq!(MAX_STRING_BYTES, oci_runtime::CONFIG_MAX_STRING_BYTES);
    assert_eq!(MAX_PATH_BYTES, oci_runtime::CONFIG_MAX_PATH_BYTES);
    assert_eq!(MAX_MOUNTS, oci_runtime::CONFIG_MAX_MOUNTS);
    assert_eq!(MAX_PROTECTED_PATHS, oci_runtime::CONFIG_MAX_MASKED_PATHS);
    assert_eq!(MAX_PROTECTED_PATHS, oci_runtime::CONFIG_MAX_READONLY_PATHS);
    assert_eq!(MAX_HOSTNAME_BYTES, oci_runtime::CONFIG_MAX_HOSTNAME_BYTES);
    // pod の sysctls の件数上限は CRI の集合の上限と core の `linux.sysctl` の上限が同値（#2670）。
    assert_eq!(
        fandhe_container_cri::runtime_service::MAX_CONFIG_COLLECTION_ENTRIES,
        fandhe_container_core::sysctl::SYSCTL_MAX_ENTRIES
    );
    assert_eq!(MAX_ADDITIONAL_GIDS, oci_runtime::CONFIG_MAX_ADDITIONAL_GIDS);
}

#[test]
fn args_resolution_follows_kubernetes_rules() {
    let img = ImageDefaults {
        entrypoint: vec!["/ep".into()],
        cmd: vec!["cmd1".into()],
        ..Default::default()
    };
    let run = |command: &[&str], args: &[&str]| {
        let mut c = ctr();
        c.command = command.iter().map(|s| s.to_string()).collect();
        c.args = args.iter().map(|s| s.to_string()).collect();
        build_runtime_config(&pod(), &c, &img).map(|j| {
            let v: Value = serde_json::from_slice(j.as_bytes()).unwrap();
            v["process"]["args"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| a.as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        })
    };
    assert_eq!(run(&["/c"], &[]).unwrap(), ["/c"]);
    assert_eq!(run(&["/c"], &["a"]).unwrap(), ["/c", "a"]);
    assert_eq!(run(&[], &["a"]).unwrap(), ["/ep", "a"]);
    assert_eq!(run(&[], &[]).unwrap(), ["/ep", "cmd1"]);
    let mut c = ctr();
    c.command.clear();
    let e = build_runtime_config(&pod(), &c, &ImageDefaults::default()).unwrap_err();
    assert_eq!(e.code(), CriErrorCode::InvalidArgument);
    assert_eq!(e.message(), "no command to run");
}

#[test]
fn env_merge_is_deterministic_and_container_overrides_image() {
    let img = ImageDefaults {
        env: vec!["A=img".into(), "B=img".into()],
        ..Default::default()
    };
    let mut c = ctr();
    c.envs = vec![
        KeyValue {
            key: "B".into(),
            value: b"ctr".to_vec(),
        },
        KeyValue {
            key: "C".into(),
            value: b"x=y".to_vec(),
        },
    ];
    let json = build_runtime_config(&pod(), &c, &img).unwrap();
    let v: Value = serde_json::from_slice(json.as_bytes()).unwrap();
    assert_eq!(
        v["process"]["env"],
        serde_json::json!(["A=img", "B=ctr", "C=x=y"])
    );
}

/// CRI-2・CORE-4（#2672）: `linux.cgroup_parent` は判断が出るまで `UNIMPLEMENTED`。固定文言で、値を message に含めない。
/// 空文字列（未指定）は拒否しない。
#[test]
fn cri2_core4_cgroup_parent_is_rejected_with_fixed_message() {
    let long = "a".repeat(4097);
    let cases: [(&str, &str); 5] = [
        ("kubepods", "kubepods"),
        ("/kubepods/burstable/pod-abc", "pod-abc"),
        ("kubepods-burstable-pod_abc.slice", "pod_abc"),
        ("../escape", "escape"),
        (long.as_str(), "aaaa"),
    ];
    for (value, leak) in cases {
        let mut p = pod();
        p.linux = Some(LinuxPodSandboxConfig {
            cgroup_parent: value.into(),
            ..Default::default()
        });
        let e = build_runtime_config(&p, &ctr(), &ImageDefaults::default()).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::Unimplemented, "{value}");
        assert_eq!(e.message(), "linux.cgroup_parent is not supported");
        assert!(!e.message().contains(leak), "{}", e.message());
        let e = validate_config(&p, &ctr()).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::Unimplemented, "{value}");
        assert_eq!(e.message(), "linux.cgroup_parent is not supported");
    }
    let mut p = pod();
    p.linux = Some(LinuxPodSandboxConfig::default());
    build_runtime_config(&p, &ctr(), &ImageDefaults::default())
        .expect("empty cgroup_parent is accepted");
}

/// CRI-2・GPU-1（#2673）: `devices` は判断が出るまで `UNIMPLEMENTED`（GPU-9 が検討中）。固定文言で、値を message に含めない。
/// `cdi_devices` と両方指定なら `devices` の文言。空は拒否しない。
#[test]
fn cri2_gpu1_devices_are_rejected_with_fixed_message() {
    let long = "a".repeat(4097);
    let dev = |path: &str, perms: &str| Device {
        container_path: path.into(),
        host_path: path.into(),
        permissions: perms.into(),
    };
    let cases = [
        (dev("/dev/nvidia0", "rwm"), "nvidia0"),
        (dev("/dev/../etc/shadow", "rwm"), "shadow"),
        (dev(long.as_str(), "rwm"), "aaaa"),
        (dev("/dev/x\u{1}y", "r\u{7}"), "/dev/x"),
    ];
    for (d, leak) in cases {
        let mut c = ctr();
        c.devices = vec![d];
        let p = pod();
        let e = build_runtime_config(&p, &c, &ImageDefaults::default()).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::Unimplemented);
        assert_eq!(e.message(), "devices is not supported");
        assert!(!e.message().contains(leak), "{}", e.message());
        let e = validate_config(&p, &c).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::Unimplemented);
        assert_eq!(e.message(), "devices is not supported");
    }
    let mut c = ctr();
    c.devices = vec![dev("/dev/nvidia0", "rwm")];
    c.cdi_devices = vec![cdi("nvidia.com/gpu=all")];
    let e = build_runtime_config(&pod(), &c, &ImageDefaults::default()).unwrap_err();
    assert_eq!(e.message(), "devices is not supported");
    build_runtime_config(&pod(), &ctr(), &ImageDefaults::default())
        .expect("empty devices and cdi_devices are accepted");
}

fn cdi(name: &str) -> CdiDevice {
    CdiDevice { name: name.into() }
}

/// GPU-2・CRI-2・SEC-1（#2774）: `cdi_devices` は supervisor の文書と同じ上限（128 件・1 件 256 バイト）で検証して受け入れる。
/// 違反（件数・長さ・形・`,`・重複）は値を含めない `INVALID_ARGUMENT`。config.json には何も足さない。
#[test]
fn gpu2_cri2_cdi_devices_are_validated_at_the_entry() {
    let p = pod();
    let accept = |names: Vec<CdiDevice>| {
        let mut c = ctr();
        c.cdi_devices = names;
        let with = build_runtime_config(&p, &c, &ImageDefaults::default()).expect("accepted");
        validate_config(&p, &c).expect("accepted");
        let plain = build_runtime_config(&p, &ctr(), &ImageDefaults::default()).unwrap();
        assert_eq!(with.as_bytes(), plain.as_bytes());
    };
    accept(vec![
        cdi("nvidia.com/gpu=all"),
        cdi("vendor.example/class=dev0"),
    ]);
    let max_name = format!("v/c={}", "d".repeat(CRI_CDI_DEVICE_NAME_MAX - 4));
    accept(vec![cdi(&max_name)]);
    accept(
        (0..CRI_CDI_DEVICES_MAX)
            .map(|i| cdi(&format!("v/c=d{i}")))
            .collect(),
    );

    let too_long = format!("v/c={}", "d".repeat(CRI_CDI_DEVICE_NAME_MAX - 3));
    let rejected = [
        vec![cdi("no-slash=x")],
        vec![cdi("v/no-equals")],
        vec![cdi("/c=d")],
        vec![cdi("v/=d")],
        vec![cdi("v/c=")],
        vec![cdi("v/c=a,v/c=b")],
        vec![cdi("v/c=d e")],
        vec![cdi("v/c=d\u{1}")],
        vec![cdi("v/c=\u{e9}")],
        vec![cdi(&too_long)],
        vec![cdi("v/c=d"), cdi("v/c=d")],
        (0..=CRI_CDI_DEVICES_MAX)
            .map(|i| cdi(&format!("v/c=d{i}")))
            .collect(),
    ];
    for names in rejected {
        let mut c = ctr();
        c.cdi_devices = names;
        let e = build_runtime_config(&p, &c, &ImageDefaults::default()).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::InvalidArgument);
        assert_eq!(e.message(), "cdi_devices is invalid");
        let e = validate_config(&p, &c).unwrap_err();
        assert_eq!(e.message(), "cdi_devices is invalid");
    }
}

/// GPU-2・SEC-1（#2774）: 利用者の annotations が実行層への予約キーを持てば `INVALID_ARGUMENT`（値を含めない）。
#[test]
fn gpu2_sec1_reserved_annotation_keys_are_rejected() {
    for key in [CRI_CDI_DEVICES_ANNOTATION, CRI_IMAGE_ID_ANNOTATION] {
        let mut c = ctr();
        c.annotations
            .insert(key.into(), "vendor.example/gpu=0".into());
        for e in [
            build_runtime_config(&pod(), &c, &ImageDefaults::default()).unwrap_err(),
            validate_config(&pod(), &c).unwrap_err(),
        ] {
            assert_eq!(e.code(), CriErrorCode::InvalidArgument, "{key}");
            assert_eq!(e.message(), "annotations is invalid");
        }
    }
    // 対照: 隣のキーと普通の注釈は通る。
    for key in ["io.fandhe.container.cri.cdi-devices2", "example.com/note"] {
        let mut c = ctr();
        c.annotations.insert(key.into(), "x".into());
        build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect(key);
        validate_config(&pod(), &c).expect(key);
    }
}

#[test]
fn invalid_env_is_rejected_without_leaking_values() {
    let secret = "SUPER-SECRET-VALUE-123";
    for (k, v) in [
        ("", secret.to_owned()),
        ("A=B", secret.to_owned()),
        ("A\0B", secret.to_owned()),
        ("K", format!("{secret}\0")),
    ] {
        let mut c = ctr();
        c.envs = vec![KeyValue {
            key: k.into(),
            value: v.into_bytes(),
        }];
        let e = build_runtime_config(&pod(), &c, &ImageDefaults::default()).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::InvalidArgument);
        assert!(!e.message().contains(secret), "{}", e.message());
    }
    let mut c = ctr();
    c.envs = vec![KeyValue {
        key: "K".into(),
        value: vec![0xff, 0xfe],
    }];
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
}

#[test]
fn user_mapping() {
    let u = |v: i64| Some(Int64Value { value: v });
    let img = ImageDefaults {
        user: Some((1000, 2000)),
        ..Default::default()
    };
    let ids = |c: &ContainerConfig, img: &ImageDefaults| {
        build_runtime_config(&pod(), c, img).map(|j| {
            let v: Value = serde_json::from_slice(j.as_bytes()).unwrap();
            (
                v["process"]["user"]["uid"].as_u64().unwrap(),
                v["process"]["user"]["gid"].as_u64().unwrap(),
            )
        })
    };
    assert_eq!(ids(&ctr(), &img).unwrap(), (1000, 2000));
    assert_eq!(ids(&ctr(), &ImageDefaults::default()).unwrap(), (0, 0));
    let c = with_sc(|sc| sc.run_as_user = u(33));
    assert_eq!(ids(&c, &img).unwrap(), (33, 0));
    let c = with_sc(|sc| {
        sc.run_as_user = u(33);
        sc.run_as_group = u(44);
    });
    assert_eq!(ids(&c, &img).unwrap(), (33, 44));
    for bad in [-1, i64::from(u32::MAX) + 1] {
        let c = with_sc(|sc| sc.run_as_user = u(bad));
        assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
    }
    let c = with_sc(|sc| sc.run_as_group = u(44));
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
}

/// CRI-2・SEC-1（#2666）: drop_capabilities は OCI 既定集合から除いた集合を 3 集合へ書き、core で読み戻せる。
#[test]
fn cri2_drop_capabilities_acceptance() {
    let caps = |names: &[&str]| {
        let names: Vec<String> = names.iter().map(|n| (*n).to_owned()).collect();
        with_sc(|sc| {
            sc.capabilities = Some(Capability {
                drop_capabilities: names,
                ..Default::default()
            });
        })
    };
    let read_back = |c: &ContainerConfig| {
        let json = build_runtime_config(&pod(), c, &ImageDefaults::default()).expect("build");
        let v: Value = serde_json::from_slice(json.as_bytes()).unwrap();
        let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).expect("core parses it");
        assert!(
            cfg.unapplied_fields().is_empty(),
            "{:?}",
            cfg.unapplied_fields()
        );
        let core: Vec<&str> = cfg.capabilities().iter().map(|c| c.as_str()).collect();
        (v, core)
    };
    let names_of = |v: &Value, key: &str| -> Vec<String> {
        v["process"]["capabilities"][key]
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_str().unwrap().to_owned())
            .collect()
    };
    // 指定なしは capabilities を書かない（core の既定の 14 個）。
    assert!(
        build(&pod(), &ctr())["process"]
            .get("capabilities")
            .is_none()
    );

    // NET_RAW だけ drop: 既定 14 個から 13 個。
    let (v, core) = read_back(&caps(&["NET_RAW"]));
    let want = [
        "CAP_CHOWN",
        "CAP_DAC_OVERRIDE",
        "CAP_FOWNER",
        "CAP_FSETID",
        "CAP_KILL",
        "CAP_SETGID",
        "CAP_SETUID",
        "CAP_SETPCAP",
        "CAP_NET_BIND_SERVICE",
        "CAP_SYS_CHROOT",
        "CAP_MKNOD",
        "CAP_AUDIT_WRITE",
        "CAP_SETFCAP",
    ];
    for key in ["bounding", "effective", "permitted"] {
        assert_eq!(names_of(&v, key), want, "{key}");
    }
    assert!(v["process"]["capabilities"].get("ambient").is_none());
    assert!(v["process"]["capabilities"].get("inheritable").is_none());
    assert_eq!(core, want);

    // 小文字・CAP_ 接頭辞つき・重複は同じ扱い。MKNOD も落ちて 12 個。
    // containerd では `CAP_MKNOD` は no-op になる（既知の差。#2812）。
    let (_, core) = read_back(&caps(&["cap_net_raw", "CAP_MKNOD", "net_raw"]));
    assert_eq!(core.len(), 12);
    assert!(!core.contains(&"CAP_NET_RAW") && !core.contains(&"CAP_MKNOD"));

    // ALL は全 drop（3 集合とも空）。
    let (v, core) = read_back(&caps(&["ALL"]));
    assert!(names_of(&v, "bounding").is_empty() && names_of(&v, "permitted").is_empty());
    assert!(core.is_empty());

    // 既定に無い capability の drop は no-op（14 個のまま）。
    let (_, core) = read_back(&caps(&["SYS_ADMIN"]));
    assert_eq!(core.len(), 14);

    // 未知名・空・長すぎる名前・非 ASCII は INVALID_ARGUMENT で、名前をエラーに載せない。
    for bad in ["NOPE", "", "CAP_", "A".repeat(33).as_str(), "ＫＩＬＬ"] {
        let e = build_runtime_config(&pod(), &caps(&[bad]), &ImageDefaults::default())
            .expect_err("must be rejected");
        assert_eq!(e.code(), CriErrorCode::InvalidArgument, "{bad:?}");
        if !bad.is_empty() {
            assert!(!e.to_string().contains(bad), "{bad:?}");
        }
    }
    // 検証段（validate_config）でも同じく拒否する。
    assert!(validate_config(&pod(), &caps(&["NOPE"])).is_err());
    assert!(validate_config(&pod(), &caps(&["NET_RAW"])).is_ok());
}

/// CRI-2・SEC-1（#4793）: add_capabilities は「既定 − drop + add」で 3 集合へ書き、既定外と ALL は
/// PERMISSION_DENIED、同名・未知名は INVALID_ARGUMENT、ambient は UNIMPLEMENTED のまま。
#[test]
fn cri2_sec1_4793_add_capabilities_acceptance() {
    let caps = |add: &[&str], drop: &[&str], ambient: &[&str]| {
        let v = |n: &[&str]| n.iter().map(|x| (*x).to_owned()).collect::<Vec<String>>();
        let (add, drop, ambient) = (v(add), v(drop), v(ambient));
        with_sc(move |sc| {
            sc.capabilities = Some(Capability {
                add_capabilities: add,
                drop_capabilities: drop,
                add_ambient_capabilities: ambient,
            });
        })
    };
    let json = build_runtime_config(
        &pod(),
        &caps(&["NET_BIND_SERVICE"], &["ALL"], &[]),
        &ImageDefaults::default(),
    )
    .expect("build");
    let v: Value = serde_json::from_slice(json.as_bytes()).unwrap();
    for key in ["bounding", "effective", "permitted"] {
        assert_eq!(
            v["process"]["capabilities"][key],
            serde_json::json!(["CAP_NET_BIND_SERVICE"]),
            "{key}"
        );
    }
    assert!(v["process"]["capabilities"].get("ambient").is_none());
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).expect("core parses it");
    assert!(cfg.unapplied_fields().is_empty());
    let core: Vec<&str> = cfg.capabilities().iter().map(|c| c.as_str()).collect();
    assert_eq!(core, ["CAP_NET_BIND_SERVICE"]);

    // 既定内の add は既定 14 個のまま（capabilities は書く）。
    let v = build(&pod(), &caps(&["chown"], &[], &[]));
    assert_eq!(
        v["process"]["capabilities"]["bounding"]
            .as_array()
            .unwrap()
            .len(),
        14
    );

    for (add, drop, want, msg) in [
        (
            "SYS_ADMIN",
            "",
            CriErrorCode::PermissionDenied,
            "adding capabilities outside the OCI default set is not allowed",
        ),
        (
            "ALL",
            "",
            CriErrorCode::PermissionDenied,
            "adding capabilities outside the OCI default set is not allowed",
        ),
        (
            "CHOWN",
            "cap_chown",
            CriErrorCode::InvalidArgument,
            "a capability is both added and dropped; remove it from one of the lists",
        ),
        (
            "CAP_BOGUS",
            "",
            CriErrorCode::InvalidArgument,
            "capability add or drop list is invalid",
        ),
    ] {
        let drop: &[&str] = if drop.is_empty() { &[] } else { &[drop] };
        let e = build_runtime_config(&pod(), &caps(&[add], drop, &[]), &ImageDefaults::default())
            .expect_err("must be rejected");
        assert_eq!(e.code(), want, "{add}");
        assert_eq!(e.message(), msg, "{add}");
        // 検証段（validate_config）でも同じく拒否する。
        assert_eq!(
            validate_config(&pod(), &caps(&[add], drop, &[]))
                .unwrap_err()
                .code(),
            want
        );
    }
    assert_eq!(
        code(&pod(), &caps(&[], &[], &["NET_BIND_SERVICE"])),
        CriErrorCode::Unimplemented
    );
    // add が正しくても ambient があれば UNIMPLEMENTED。
    assert_eq!(
        code(&pod(), &caps(&["KILL"], &["ALL"], &["KILL"])),
        CriErrorCode::Unimplemented
    );
}

/// CRI-2・SEC-5（#2664）: run_as_username は解決済みの (uid, gid) を採り、形式・相互排他・未解決を拒否する。
#[test]
fn run_as_username_acceptance() {
    let u = |v: i64| Some(Int64Value { value: v });
    let resolved = ImageDefaults {
        resolved_run_as_username: Some((1000, 1001)),
        ..Default::default()
    };
    let ids = |c: &ContainerConfig, img: &ImageDefaults| {
        build_runtime_config(&pod(), c, img).map(|j| {
            let v: Value = serde_json::from_slice(j.as_bytes()).unwrap();
            (
                v["process"]["user"]["uid"].as_u64().unwrap(),
                v["process"]["user"]["gid"].as_u64().unwrap(),
            )
        })
    };
    let named = with_sc(|sc| sc.run_as_username = "app".into());
    assert_eq!(ids(&named, &resolved).unwrap(), (1000, 1001));
    let with_group = with_sc(|sc| {
        sc.run_as_username = "app".into();
        sc.run_as_group = u(44);
    });
    assert_eq!(ids(&with_group, &resolved).unwrap(), (1000, 44));
    // イメージの User より username が勝つ。
    let img = ImageDefaults {
        user: Some((7, 8)),
        ..resolved.clone()
    };
    assert_eq!(ids(&named, &img).unwrap(), (1000, 1001));
    // イメージの User が未解決でも username が解決済みなら成功する。
    let img = ImageDefaults {
        user_unresolved: true,
        ..resolved.clone()
    };
    assert_eq!(ids(&named, &img).unwrap(), (1000, 1001));
    // 解決結果が無い（解決要求を無視する実装）ときは build が UNIMPLEMENTED。validate は通る。
    assert_eq!(code(&pod(), &named), CriErrorCode::Unimplemented);
    validate_config(&pod(), &named).expect("validate does not need the resolution");
    // run_as_user との同時指定は両段で INVALID_ARGUMENT。
    let both = with_sc(|sc| {
        sc.run_as_user = u(33);
        sc.run_as_username = "app".into();
    });
    assert_eq!(code(&pod(), &both), CriErrorCode::InvalidArgument);
    assert_eq!(
        validate_config(&pod(), &both).unwrap_err().code(),
        CriErrorCode::InvalidArgument
    );
    // 形式不正は両段で INVALID_ARGUMENT。
    for bad in ["1000", "a:b", "a/b", "a\0b", "a\nb", &"a".repeat(257)] {
        let c = with_sc(|sc| sc.run_as_username = bad.into());
        assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument, "{bad:?}");
        assert_eq!(
            validate_config(&pod(), &c).unwrap_err().code(),
            CriErrorCode::InvalidArgument,
            "{bad:?}"
        );
    }
    // 256 バイトちょうどは形式として受ける。
    let c = with_sc(|sc| sc.run_as_username = "a".repeat(256));
    validate_config(&pod(), &c).expect("256 bytes");
    // run_as_group 単独は従来どおり INVALID_ARGUMENT。
    let c = with_sc(|sc| sc.run_as_group = u(44));
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
}

/// CRI-2・SEC-5（#2771）: `process_user()` は config.json の `process.user` と一致する（Strict と Merge の両方）。
#[test]
fn cri2_process_user_matches_the_written_config() {
    use fandhe_container_cri::runtime::v1::SupplementalGroupsPolicy;
    let check = |policy: SupplementalGroupsPolicy, image_groups: Vec<u32>, want: Vec<u32>| {
        let c = with_sc(|sc| {
            sc.run_as_user = Some(Int64Value { value: 1000 });
            sc.run_as_group = Some(Int64Value { value: 2000 });
            sc.supplemental_groups = vec![10, 20, 10];
            sc.supplemental_groups_policy = policy as i32;
        });
        let image = ImageDefaults {
            supplementary_gids: image_groups,
            ..Default::default()
        };
        let json = build_runtime_config(&pod(), &c, &image).expect("build");
        let user = json.process_user();
        assert_eq!((user.uid(), user.gid()), (1000, 2000));
        assert_eq!(user.additional_gids(), want.as_slice());
        let v: Value = serde_json::from_slice(json.as_bytes()).unwrap();
        assert_eq!(v["process"]["user"]["uid"], 1000);
        assert_eq!(v["process"]["user"]["gid"], 2000);
        assert_eq!(
            v["process"]["user"]["additionalGids"],
            serde_json::json!(want)
        );
    };
    check(SupplementalGroupsPolicy::Strict, vec![50], vec![10, 20]);
    check(
        SupplementalGroupsPolicy::Merge,
        vec![50, 10],
        vec![50, 10, 20],
    );
    // 指定なしは root で補助グループなし（config.json と同じ値をそのまま報告する）。
    let json = build_runtime_config(&pod(), &ctr(), &ImageDefaults::default()).expect("build");
    assert_eq!(json.process_user().uid(), 0);
    assert!(json.process_user().additional_gids().is_empty());
}

/// CRI-2・SEC-5（#2667）: supplemental_groups とポリシー、イメージ由来のグループの合成を具体値で確かめる。
#[test]
fn cri2_supplemental_groups_acceptance() {
    use fandhe_container_cri::runtime::v1::SupplementalGroupsPolicy;
    let gids = |c: &ContainerConfig, img: &ImageDefaults| -> Option<Vec<u64>> {
        let json = build_runtime_config(&pod(), c, img).expect("build");
        let v: Value = serde_json::from_slice(json.as_bytes()).unwrap();
        v["process"]["user"].get("additionalGids").map(|a| {
            a.as_array()
                .unwrap()
                .iter()
                .map(|g| g.as_u64().unwrap())
                .collect()
        })
    };
    let image = |uid: u32, groups: Vec<u32>| ImageDefaults {
        user: Some((uid, uid)),
        supplementary_gids: groups,
        ..Default::default()
    };
    // 指定なしは additionalGids を出さない。
    assert_eq!(gids(&ctr(), &ImageDefaults::default()), None);
    // CRI の一覧は重複を除いて順序を保つ。
    let c = with_sc(|sc| sc.supplemental_groups = vec![10, 20, 10]);
    assert_eq!(gids(&c, &ImageDefaults::default()), Some(vec![10, 20]));
    // Merge（既定）: イメージ由来 → CRI の順で、重複は最初のものを残す。
    let c = with_sc(|sc| sc.supplemental_groups = vec![60, 70]);
    assert_eq!(gids(&c, &image(1000, vec![50, 60])), Some(vec![50, 60, 70]));
    // Strict: CRI の一覧だけ。
    let c = with_sc(|sc| {
        sc.supplemental_groups = vec![60, 70];
        sc.supplemental_groups_policy = SupplementalGroupsPolicy::Strict as i32;
    });
    assert_eq!(gids(&c, &image(1000, vec![50, 60])), Some(vec![60, 70]));
    // 実効 uid 0 にはイメージ由来を付けない。CRI の明示した一覧は付ける。
    assert_eq!(gids(&ctr(), &image(0, vec![1, 10])), None);
    let c = with_sc(|sc| sc.supplemental_groups = vec![5]);
    assert_eq!(gids(&c, &image(0, vec![1, 10])), Some(vec![5]));
    // 値域: 0 と u32::MAX - 1 は受け、負の値・u32::MAX・範囲外は INVALID_ARGUMENT（両段）。
    let c = with_sc(|sc| sc.supplemental_groups = vec![0, 4_294_967_294]);
    assert_eq!(
        gids(&c, &ImageDefaults::default()),
        Some(vec![0, 4_294_967_294])
    );
    for bad in [-1, 4_294_967_295, 4_294_967_296] {
        let c = with_sc(|sc| sc.supplemental_groups = vec![bad]);
        assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument, "{bad}");
        assert_eq!(
            validate_config(&pod(), &c).unwrap_err().code(),
            CriErrorCode::InvalidArgument,
            "{bad}"
        );
    }
    let c = with_sc(|sc| sc.supplemental_groups_policy = 7);
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
    assert_eq!(
        validate_config(&pod(), &c).unwrap_err().code(),
        CriErrorCode::InvalidArgument
    );
    // sandbox 側: 受け入れて、出力には現れない。不正な値は INVALID_ARGUMENT。
    let sandbox = |g: Vec<i64>| {
        let mut p = pod();
        p.linux = Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                supplemental_groups: g,
                ..Default::default()
            }),
            ..Default::default()
        });
        p
    };
    let v = build(&sandbox(vec![1000]), &ctr());
    assert!(v["process"]["user"].get("additionalGids").is_none());
    assert_eq!(
        validate_config(&sandbox(vec![-1]), &ctr())
            .unwrap_err()
            .code(),
        CriErrorCode::InvalidArgument
    );
    // 合計の上限: ちょうどは受け、超えると FAILED_PRECONDITION。
    let many: Vec<u32> = (0..u32::try_from(MAX_ADDITIONAL_GIDS).unwrap()).collect();
    assert_eq!(
        gids(&ctr(), &image(1000, many.clone())).map(|v| v.len()),
        Some(MAX_ADDITIONAL_GIDS)
    );
    let c = with_sc(|sc| sc.supplemental_groups = vec![i64::from(u32::MAX) - 1]);
    assert_eq!(
        build_runtime_config(&pod(), &c, &image(1000, many))
            .unwrap_err()
            .code(),
        CriErrorCode::FailedPrecondition
    );
    // 入力件数の上限: 重複で畳めても、件数が上限を超える要求は確保の前に拒否する（コンテナ側・sandbox 側とも）。
    let dup = vec![1000_i64; MAX_ADDITIONAL_GIDS + 1];
    let c = with_sc(|sc| sc.supplemental_groups = dup.clone());
    assert_eq!(
        build_runtime_config(&pod(), &c, &ImageDefaults::default())
            .unwrap_err()
            .code(),
        CriErrorCode::FailedPrecondition
    );
    assert_eq!(
        validate_config(&sandbox(dup), &ctr()).unwrap_err().code(),
        CriErrorCode::FailedPrecondition
    );
    // 上限ちょうどの重複は受け、1 件に畳まれる。
    let c = with_sc(|sc| sc.supplemental_groups = vec![1000_i64; MAX_ADDITIONAL_GIDS]);
    assert_eq!(gids(&c, &ImageDefaults::default()), Some(vec![1000]));
    // core で読み戻せる（additionalGids が launch の入力になる）。
    let c = with_sc(|sc| sc.supplemental_groups = vec![3000, 2000]);
    let json = build_runtime_config(&pod(), &c, &ImageDefaults::default()).unwrap();
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).expect("core parses");
    assert_eq!(
        cfg.process().unwrap().user().additional_gids(),
        [3000, 2000]
    );
}

#[test]
fn working_dir_and_hostname() {
    let mut c = ctr();
    c.working_dir = "/srv/app".into();
    let mut p = pod();
    p.hostname = "pod-1".into();
    let v = build(&p, &c);
    assert_eq!(s(&v["process"]["cwd"]), "/srv/app");
    assert_eq!(s(&v["hostname"]), "pod-1");
    let img = ImageDefaults {
        working_dir: Some("/img".into()),
        ..Default::default()
    };
    let j = build_runtime_config(&pod(), &ctr(), &img).unwrap();
    let v: Value = serde_json::from_slice(j.as_bytes()).unwrap();
    assert_eq!(s(&v["process"]["cwd"]), "/img");
    for bad in ["rel", "/a/../b", "/a\0b", "/a//b", "/a/"] {
        let mut c = ctr();
        c.working_dir = bad.into();
        assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument, "{bad:?}");
    }
    for bad in ["a/b", "a\nb", &"h".repeat(MAX_HOSTNAME_BYTES + 1)] {
        let mut p = pod();
        p.hostname = bad.into();
        assert_eq!(code(&p, &ctr()), CriErrorCode::InvalidArgument);
    }
}

/// CRI-2・SUP-4（#2671）: log_directory と log_path は結合され、config.json は変わらない。
#[test]
fn log_path_and_directory_are_joined_cri_2() {
    let mut p = pod();
    p.log_directory = "/var/log/pods/default_p_1234".into();
    let mut c = ctr();
    c.log_path = "c/0.log".into();
    let joined = resolve_log_path(&p, &c).unwrap().unwrap();
    assert_eq!(joined.as_str(), "/var/log/pods/default_p_1234/c/0.log");
    assert_eq!(build(&p, &c), build(&pod(), &ctr()));
    validate_config(&p, &c).unwrap();
}

/// CRI-2・SUP-4（#2671）: log_directory だけなら受け入れ、そのコンテナは CRI ログなし。
#[test]
fn log_directory_only_is_accepted_without_log() {
    let mut p = pod();
    p.log_directory = "/var/log/pods/x".into();
    assert_eq!(resolve_log_path(&p, &ctr()).unwrap(), None);
    validate_config(&p, &ctr()).unwrap();
    assert_eq!(resolve_log_path(&pod(), &ctr()).unwrap(), None);
}

/// CRI-2・SUP-4（#2671）: 基点の無い log_path は黙って落とさず INVALID_ARGUMENT。
#[test]
fn log_path_without_directory_is_invalid_argument() {
    let mut c = ctr();
    c.log_path = "c/0.log".into();
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
}

/// CRI-2・SUP-4・SEC-1（#2671）: トラバーサル・相対 log_directory・制御文字・長さ超過を拒否する。
#[test]
fn log_paths_reject_traversal() {
    let cases: Vec<(String, String)> = vec![
        ("/var/log/pods/x".into(), "../x.log".into()),
        ("/var/log/pods/x".into(), "c/../../x".into()),
        ("/var/log/pods/x".into(), "/abs.log".into()),
        ("/var/log/pods/x".into(), "c/./0.log".into()),
        ("/var/log/pods/x".into(), "c//0.log".into()),
        ("/var/log/pods/x".into(), "c/".into()),
        ("var/log".into(), "c/0.log".into()),
        ("/var/log/../x".into(), "c/0.log".into()),
        ("/var/log/".into(), "c/0.log".into()),
        ("/var/log/pods/x".into(), "c\0/0.log".into()),
        ("/var/log/pods/x".into(), "c\n/0.log".into()),
        ("/var/\0log".into(), "c/0.log".into()),
        (
            format!("/{}", "d".repeat(MAX_PATH_BYTES - 2)),
            "c/0.log".into(),
        ),
    ];
    for (d, l) in cases {
        let mut p = pod();
        p.log_directory = d.clone();
        let mut c = ctr();
        c.log_path = l.clone();
        assert_eq!(code(&p, &c), CriErrorCode::InvalidArgument, "{d:?} + {l:?}");
    }
    // 結合結果がちょうど 4096 バイトなら受理される。
    let mut p = pod();
    p.log_directory = format!("/{}", "d".repeat(4091));
    let mut c = ctr();
    c.log_path = "x".into();
    // log_directory 4092 バイト + "/x" の 2 バイトで上限内。
    assert!(resolve_log_path(&p, &c).unwrap().is_some());
}

type MountTweak = Box<dyn Fn(&mut Mount)>;
type ScTweak = Box<dyn Fn(&mut LinuxContainerSecurityContext)>;

fn mount(host: &str, ctr_path: &str, ro: bool) -> Mount {
    Mount {
        container_path: ctr_path.into(),
        host_path: host.into(),
        readonly: ro,
        ..Default::default()
    }
}

#[test]
fn mounts_map_to_bind_with_ro_rw_options() {
    let mut c = ctr();
    c.mounts = vec![
        mount("/srv/a", "/data", true),
        mount("/srv/b", "/work", false),
    ];
    let v = build(&pod(), &c);
    assert_eq!(
        v["mounts"],
        serde_json::json!([
            {"destination": "/data", "type": "bind", "source": "/srv/a",
             "options": ["rbind", "rprivate", "nosuid", "nodev", "ro"]},
            {"destination": "/work", "type": "bind", "source": "/srv/b",
             "options": ["rbind", "rprivate", "nosuid", "nodev", "rw"]},
        ])
    );
    let json = build_runtime_config(&pod(), &c, &ImageDefaults::default()).unwrap();
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).unwrap();
    assert_eq!(cfg.mounts().len(), 2);
}

/// CRI-2・OCI-4・SEC-1（#4888）: kubelet の既定形（`/dev/termination-log` の rw ファイル bind・
/// emptyDir（Memory）の `/dev/shm` ディレクトリ bind）が bind として往復し、core も受ける。
#[test]
fn kubelet_dev_mounts_round_trip_as_bind() {
    let mut c = ctr();
    let mut tl = mount(
        "/var/lib/kubelet/pods/p/containers/c/1",
        "/dev/termination-log",
        false,
    );
    tl.propagation = MountPropagation::PropagationPrivate as i32;
    c.mounts = vec![
        tl,
        mount("/var/lib/kubelet/pods/p/volumes/shm", "/dev/shm", false),
    ];
    let v = build(&pod(), &c);
    assert_eq!(
        v["mounts"],
        serde_json::json!([
            {"destination": "/dev/termination-log", "type": "bind",
             "source": "/var/lib/kubelet/pods/p/containers/c/1",
             "options": ["rbind", "rprivate", "nosuid", "nodev", "rw"]},
            {"destination": "/dev/shm", "type": "bind",
             "source": "/var/lib/kubelet/pods/p/volumes/shm",
             "options": ["rbind", "rprivate", "nosuid", "nodev", "rw"]},
        ])
    );
    let json = build_runtime_config(&pod(), &c, &ImageDefaults::default()).unwrap();
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).unwrap();
    let set = oci_runtime::BindMountSet::from_mounts(cfg.mounts()).expect("core accepts allowlist");
    assert_eq!(set.len(), 2);
}

/// CRI-2・OCI-4・SEC-1（#4895・案 a）: SELinux 有効ノードは非対応。`selinux_relabel` と `selinux_options` は
/// 固定の code と文言で `UNIMPLEMENTED` にする（黙って落とさない）。
#[test]
fn cri2_sec1_4895_selinux_is_rejected_with_fixed_message() {
    let err = |p: &PodSandboxConfig, c: &ContainerConfig| {
        let e = build_runtime_config(p, c, &ImageDefaults::default()).expect_err("rejected");
        (e.code(), e.message().to_owned())
    };
    let want = |m: &str| (CriErrorCode::Unimplemented, m.to_owned());
    let relabel = "mounts.selinux_relabel is not supported";
    let options = "selinux_options is not supported";

    // kubelet 既定形の /dev/termination-log（readonly false）。false は通り、true だけ拒否される。
    let tl = |relabel: bool| {
        let mut m = mount(
            "/var/lib/kubelet/pods/p/containers/c/1",
            "/dev/termination-log",
            false,
        );
        m.propagation = MountPropagation::PropagationPrivate as i32;
        m.selinux_relabel = relabel;
        let mut c = ctr();
        c.mounts = vec![m];
        c
    };
    build_runtime_config(&pod(), &tl(false), &ImageDefaults::default()).expect("control");
    assert_eq!(err(&pod(), &tl(true)), want(relabel));

    // 通常の volume の bind。
    let mut m = mount("/srv/a", "/data", false);
    m.selinux_relabel = true;
    let mut c = ctr();
    c.mounts = vec![m];
    assert_eq!(err(&pod(), &c), want(relabel));

    // コンテナの security_context。
    let c = with_sc(|sc| sc.selinux_options = Some(Default::default()));
    assert_eq!(err(&pod(), &c), want(options));

    // sandbox の security_context（CreateContainer の bundle 生成で拒否する現状の挙動）。
    let mut p = pod();
    p.linux = Some(LinuxPodSandboxConfig {
        security_context: Some(LinuxSandboxSecurityContext {
            selinux_options: Some(Default::default()),
            ..Default::default()
        }),
        ..Default::default()
    });
    assert_eq!(err(&p, &ctr()), want(options));
}

/// CRI-2・OCI-4（#2669）: HOST_TO_CONTAINER は `rslave` で書く。`rootfsPropagation` は出さず、core が受ける。
#[test]
fn mount_host_to_container_maps_to_rslave() {
    let mut c = ctr();
    let mut ro = mount("/srv/a", "/data", true);
    ro.propagation = MountPropagation::PropagationHostToContainer as i32;
    let mut rw = mount("/srv/b", "/work", false);
    rw.propagation = MountPropagation::PropagationHostToContainer as i32;
    c.mounts = vec![ro, rw];
    let v = build(&pod(), &c);
    assert_eq!(
        v["mounts"],
        serde_json::json!([
            {"destination": "/data", "type": "bind", "source": "/srv/a",
             "options": ["rbind", "rslave", "nosuid", "nodev", "ro"]},
            {"destination": "/work", "type": "bind", "source": "/srv/b",
             "options": ["rbind", "rslave", "nosuid", "nodev", "rw"]},
        ])
    );
    assert!(
        v["linux"].get("rootfsPropagation").is_none(),
        "{}",
        v["linux"]
    );
    let json = build_runtime_config(&pod(), &c, &ImageDefaults::default()).unwrap();
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).unwrap();
    let set = oci_runtime::BindMountSet::from_mounts(cfg.mounts()).expect("core accepts rslave");
    assert!(set.has_host_slave());
    assert_eq!(set.len(), 2);
}

#[test]
fn mount_rejections() {
    let bad_paths = [
        ("rel", "/d"),
        ("/h", "rel"),
        ("/a/../b", "/d"),
        ("/h", "/a\0b"),
        ("/", "/d"),
        ("/h", "/"),
        ("", "/d"),
        // core の BindMountSet / normalize_container_path が拒否する形（OCI-4）。
        ("/h", "/data//x"),
        ("/h", "/a/./b"),
        ("/h", "/a/"),
        ("/h", "/a\\b"),
        ("/a/./h", "/d"),
        ("/h//x", "/d"),
        ("/h\\x", "/d"),
        ("/h", "/proc/x"),
        ("/h", "/sys"),
        // 許可リスト（/dev/termination-log・/dev/shm の完全一致）の否定表（#4888・SEC-1）。
        ("/h", "/dev/shm/x"),
        ("/h", "/dev/termination-log/x"),
        ("/h", "/dev/shmx"),
        ("/h", "/dev/console"),
        ("/h", "/dev/pts"),
        ("/h", "/dev/null"),
        ("/h", "/dev/fd"),
        ("/h", "/dev/mqueue"),
        ("/h", "/dev"),
        ("/h", "/dev/shm/"),
        ("/h", "/dev//shm"),
        ("/h", "/proc"),
        ("/h", "/sys/fs/cgroup"),
    ];
    for (h, d) in bad_paths {
        let mut c = ctr();
        c.mounts = vec![mount(h, d, false)];
        assert_eq!(
            code(&pod(), &c),
            CriErrorCode::InvalidArgument,
            "{h:?} {d:?}"
        );
    }
    let tweaks: Vec<MountTweak> = vec![
        Box::new(|m| m.propagation = MountPropagation::PropagationBidirectional as i32),
        Box::new(|m| m.propagation = 7),
        Box::new(|m| m.selinux_relabel = true),
        Box::new(|m| m.recursive_read_only = true),
        Box::new(|m| m.image = Some(ImageSpec::default())),
        Box::new(|m| m.mount_options = vec!["noexec".into()]),
        Box::new(|m| {
            m.uid_mappings = vec![fandhe_container_cri::runtime::v1::IdMapping::default()];
        }),
    ];
    for t in tweaks {
        let mut m = mount("/h", "/d", false);
        t(&mut m);
        let mut c = ctr();
        c.mounts = vec![m];
        assert_eq!(code(&pod(), &c), CriErrorCode::Unimplemented);
    }
}

#[test]
fn resources_map_to_linux_resources() {
    let mut c = ctr();
    c.linux = Some(LinuxContainerConfig {
        resources: Some(LinuxContainerResources {
            memory_limit_in_bytes: 268_435_456,
            memory_swap_limit_in_bytes: 536_870_912,
            cpu_period: 100_000,
            cpu_quota: 50_000,
            ..Default::default()
        }),
        ..Default::default()
    });
    let v = build(&pod(), &c);
    assert_eq!(
        v["linux"]["resources"],
        serde_json::json!({
            "memory": {"limit": 268_435_456_i64, "swap": 536_870_912_i64},
            "cpu": {"period": 100_000, "quota": 50_000}
        })
    );
    let json = build_runtime_config(&pod(), &c, &ImageDefaults::default()).unwrap();
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).unwrap();
    assert!(cfg.linux_resources().is_some());
    assert!(cfg.unapplied_fields().is_empty());
}

#[test]
fn resources_rejections() {
    let mut cases: Vec<(LinuxContainerResources, CriErrorCode)> = vec![
        (
            LinuxContainerResources {
                memory_limit_in_bytes: -1,
                ..Default::default()
            },
            CriErrorCode::InvalidArgument,
        ),
        (
            LinuxContainerResources {
                cpu_period: -5,
                ..Default::default()
            },
            CriErrorCode::InvalidArgument,
        ),
        (
            LinuxContainerResources {
                cpu_shares: 2,
                ..Default::default()
            },
            CriErrorCode::Unimplemented,
        ),
        (
            LinuxContainerResources {
                oom_score_adj: 1,
                ..Default::default()
            },
            CriErrorCode::Unimplemented,
        ),
        (
            LinuxContainerResources {
                cpuset_cpus: "0".into(),
                ..Default::default()
            },
            CriErrorCode::Unimplemented,
        ),
    ];
    let mut with_unified = LinuxContainerResources::default();
    with_unified.unified.insert("k".into(), "v".into());
    cases.push((with_unified, CriErrorCode::Unimplemented));
    for (r, want) in cases {
        let mut c = ctr();
        c.linux = Some(LinuxContainerConfig {
            resources: Some(r),
            ..Default::default()
        });
        assert_eq!(code(&pod(), &c), want);
    }
}

#[test]
fn protected_paths_pass_through_and_are_bounded() {
    let c = with_sc(|sc| {
        sc.masked_paths = vec!["/proc/kcore".into()];
        sc.readonly_paths = vec!["/proc/sys".into(), "/proc/bus".into()];
    });
    let v = build(&pod(), &c);
    assert_eq!(
        v["linux"]["maskedPaths"],
        serde_json::json!(["/proc/kcore"])
    );
    assert_eq!(
        v["linux"]["readonlyPaths"],
        serde_json::json!(["/proc/sys", "/proc/bus"])
    );
    let c = with_sc(|sc| sc.masked_paths = vec!["rel".into()]);
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
    let c = with_sc(|sc| sc.readonly_paths = vec!["/a".into(); MAX_PROTECTED_PATHS]);
    build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("at the limit");
    let c = with_sc(|sc| sc.readonly_paths = vec!["/a".into(); MAX_PROTECTED_PATHS + 1]);
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
}

fn ns(network: NamespaceMode, pid: NamespaceMode, ipc: NamespaceMode) -> NamespaceOption {
    NamespaceOption {
        network: network as i32,
        pid: pid as i32,
        ipc: ipc as i32,
        ..Default::default()
    }
}

fn kinds(v: &Value) -> Vec<String> {
    v["linux"]["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| s(&n["type"]).to_owned())
        .collect()
}

#[test]
fn namespace_mapping() {
    // container 側の指定が sandbox 側より優先される。
    let c = with_sc(|sc| {
        sc.namespace_options = Some(ns(
            NamespaceMode::Node,
            NamespaceMode::Container,
            NamespaceMode::Pod,
        ));
    });
    assert_eq!(
        kinds(&build(&pod(), &c)),
        ["pid", "ipc", "mount", "uts", "user"]
    );
    // container の指定が無ければ sandbox 側を使う。
    let mut p = pod();
    p.linux = Some(LinuxPodSandboxConfig {
        security_context: Some(LinuxSandboxSecurityContext {
            namespace_options: Some(ns(
                NamespaceMode::Node,
                NamespaceMode::Pod,
                NamespaceMode::Pod,
            )),
            ..Default::default()
        }),
        ..Default::default()
    });
    assert_eq!(
        kinds(&build(&p, &ctr())),
        ["pid", "ipc", "mount", "uts", "user"]
    );
    // network が POD / CONTAINER なら network namespace を出す。
    assert_eq!(
        kinds(&build(&pod(), &ctr())),
        ["pid", "ipc", "mount", "uts", "user", "network"]
    );
    // pid・ipc の NODE / TARGET は必須 namespace を外す・join 未対応のため拒否する（SEC-1）。
    for bad in [NamespaceMode::Node, NamespaceMode::Target] {
        let c = with_sc(|sc| {
            sc.namespace_options = Some(ns(NamespaceMode::Pod, bad, NamespaceMode::Pod));
        });
        assert_eq!(code(&pod(), &c), CriErrorCode::Unimplemented);
        let c = with_sc(|sc| {
            sc.namespace_options = Some(ns(NamespaceMode::Pod, NamespaceMode::Pod, bad));
        });
        assert_eq!(code(&pod(), &c), CriErrorCode::Unimplemented);
    }
    let c = with_sc(|sc| {
        sc.namespace_options = Some(ns(
            NamespaceMode::Target,
            NamespaceMode::Pod,
            NamespaceMode::Pod,
        ));
    });
    assert_eq!(code(&pod(), &c), CriErrorCode::Unimplemented);
    // 未知の enum 値は不正な引数。
    let c = with_sc(|sc| {
        sc.namespace_options = Some(NamespaceOption {
            pid: 99,
            ..Default::default()
        });
    });
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
}

#[test]
fn userns_mappings_are_rejected_but_node_mode_still_gets_a_user_namespace() {
    let mut o = NamespaceOption {
        userns_options: Some(UserNamespace {
            mode: NamespaceMode::Node as i32,
            ..Default::default()
        }),
        ..Default::default()
    };
    let c = with_sc(|sc| sc.namespace_options = Some(o.clone()));
    assert!(kinds(&build(&pod(), &c)).contains(&"user".to_owned()));
    o.userns_options = Some(UserNamespace {
        mode: NamespaceMode::Pod as i32,
        uids: vec![fandhe_container_cri::runtime::v1::IdMapping::default()],
        ..Default::default()
    });
    let c = with_sc(|sc| sc.namespace_options = Some(o));
    assert_eq!(code(&pod(), &c), CriErrorCode::Unimplemented);
}

fn pod_paths() -> PodNamespacePaths {
    PodNamespacePaths::for_holder_pid(NonZeroU32::new(4242).expect("nonzero")).expect("paths")
}

fn build_with_pod(c: &ContainerConfig, paths: &PodNamespacePaths) -> Value {
    let json =
        build_runtime_config_with_pod_namespaces(&pod(), c, &ImageDefaults::default(), Some(paths))
            .expect("build");
    serde_json::from_slice(json.as_bytes()).expect("json")
}

/// CRI-2・CORE-3（#2674）: 供給元があり ipc が POD のとき、ipc と user だけが path つきの join になる。
#[test]
fn pod_ipc_is_joined_when_paths_are_supplied() {
    let v = build_with_pod(&ctr(), &pod_paths());
    assert_eq!(
        v["linux"]["namespaces"],
        serde_json::json!([
            {"type": "pid"},
            {"type": "ipc", "path": "/proc/4242/ns/ipc"},
            {"type": "mount"},
            {"type": "uts"},
            {"type": "user", "path": "/proc/4242/ns/user"},
            {"type": "network", "path": "/proc/4242/ns/net"},
        ])
    );
}

#[test]
fn container_ipc_and_pid_never_join() {
    // ipc CONTAINER は供給元があっても新しい namespace（network は join しないので CONTAINER にして切り離す）。
    let c = with_sc(|sc| {
        sc.namespace_options = Some(ns(
            NamespaceMode::Container,
            NamespaceMode::Pod,
            NamespaceMode::Container,
        ));
    });
    let v = build_with_pod(&c, &pod_paths());
    assert_eq!(
        v["linux"]["namespaces"],
        serde_json::json!([
            {"type": "pid"}, {"type": "ipc"}, {"type": "mount"}, {"type": "uts"},
            {"type": "user"}, {"type": "network"},
        ])
    );
    // pid POD も新しい namespace のまま（path なし）。
    let v = build_with_pod(&ctr(), &pod_paths());
    assert_eq!(
        v["linux"]["namespaces"][0],
        serde_json::json!({"type": "pid"})
    );
}

/// CRI-2・CORE-3・SEC-5・#4817: sandbox とコンテナの pid の組ごとの pid の path とエラー。sandbox の pid は保持役が
/// pod の pid ns を持つか（`with_pid_namespace`）で表す（provider は sandbox が `POD` のときだけ pid ns を作る。#4816）。
#[test]
fn cri2_4817_pid_path_per_sandbox_and_container_mode() {
    use NamespaceMode::{Container, Node, Pod};
    let shared = pod_paths().with_pid_namespace().expect("pid");
    assert_eq!(shared.pid(), Some("/proc/4242/ns/pid_for_children"));
    assert_eq!(pod_paths().pid(), None);
    let pid_entry = |paths: &PodNamespacePaths, pid: NamespaceMode| {
        let c = with_sc(|sc| sc.namespace_options = Some(ns(Pod, pid, Pod)));
        build_with_pod(&c, paths)["linux"]["namespaces"][0].clone()
    };
    let joined = serde_json::json!({"type": "pid", "path": "/proc/4242/ns/pid_for_children"});
    let fresh = serde_json::json!({"type": "pid"});
    // POD/POD: 保持役の pid ns へ join。
    assert_eq!(pid_entry(&shared, Pod), joined);
    // POD/CONTAINER: コンテナごとの新しい pid ns。
    assert_eq!(pid_entry(&shared, Container), fresh);
    // CONTAINER/POD（O3 の食い違い）・CONTAINER/CONTAINER: 新しい pid ns。
    assert_eq!(pid_entry(&pod_paths(), Pod), fresh);
    assert_eq!(pid_entry(&pod_paths(), Container), fresh);
    // 未指定のコンテナ（既定値 POD）も POD と同じ。
    assert_eq!(
        build_with_pod(&ctr(), &shared)["linux"]["namespaces"][0],
        joined
    );
    // NODE は保持役の pid ns の有無によらず UNIMPLEMENTED。
    for paths in [&shared, &pod_paths()] {
        let c = with_sc(|sc| sc.namespace_options = Some(ns(Pod, Node, Pod)));
        let err = build_runtime_config_with_pod_namespaces(
            &pod(),
            &c,
            &ImageDefaults::default(),
            Some(paths),
        )
        .unwrap_err();
        assert_eq!(err.code(), CriErrorCode::Unimplemented);
        assert_eq!(err.message(), "namespace_options.pid is not supported");
    }
    // pid を共有するのに ipc を join しない構成は、共有を黙って落とさず UNIMPLEMENTED（core は user＋ipc の組に足す形だけ）。
    let c = with_sc(|sc| sc.namespace_options = Some(ns(Container, Pod, Container)));
    let err = build_runtime_config_with_pod_namespaces(
        &pod(),
        &c,
        &ImageDefaults::default(),
        Some(&shared),
    )
    .unwrap_err();
    assert_eq!(err.code(), CriErrorCode::Unimplemented);
    assert_eq!(err.message(), "namespace_options.pid is not supported");
}

/// CRI-2・CORE-3・SEC-5・#4612: 保持役が pod の uts を持ち ipc を join するときだけ uts が保持役へ join し、`hostname` を
/// 出さない（保持役が設定済み）。network の `NODE` でも同じ。それ以外はコンテナごとの uts で `hostname` を出す。
#[test]
fn cri2_4612_uts_path_and_hostname_per_mode() {
    use NamespaceMode::{Container, Node, Pod};
    let shared = pod_paths().with_uts_namespace().expect("uts");
    assert_eq!(shared.uts(), Some("/proc/4242/ns/uts"));
    assert_eq!(pod_paths().uts(), None);
    // pid と併せても同じ保持役の pid から導く。
    let both = pod_paths()
        .with_pid_namespace()
        .and_then(PodNamespacePaths::with_uts_namespace)
        .expect("both");
    assert_eq!(both.pid(), Some("/proc/4242/ns/pid_for_children"));
    assert_eq!(both.uts(), Some("/proc/4242/ns/uts"));
    let mut sb = pod();
    sb.hostname = "pod-1".into();
    let build_ns = |o: Option<NamespaceOption>, paths: Option<&PodNamespacePaths>| -> Value {
        let c = match o {
            Some(o) => with_sc(|sc| sc.namespace_options = Some(o)),
            None => ctr(),
        };
        let json =
            build_runtime_config_with_pod_namespaces(&sb, &c, &ImageDefaults::default(), paths)
                .expect("build");
        serde_json::from_slice(json.as_bytes()).expect("json")
    };
    let uts_of = |v: &Value| {
        v["linux"]["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["type"] == "uts")
            .cloned()
            .unwrap()
    };
    let joined = serde_json::json!({"type": "uts", "path": "/proc/4242/ns/uts"});
    let fresh = serde_json::json!({"type": "uts"});
    // POD/POD（既定）: 保持役の uts へ join し hostname なし。
    let v = build_ns(None, Some(&shared));
    assert_eq!(uts_of(&v), joined);
    assert_eq!(v.get("hostname"), None);
    // network NODE・ipc POD: ホストではなく保持役の uts（containerd との差。rootless でホストの uts へ入れない）。
    let v = build_ns(Some(ns(Node, Container, Pod)), Some(&shared));
    assert_eq!(uts_of(&v), joined);
    assert_eq!(v.get("hostname"), None);
    assert!(!kinds(&v).contains(&"network".to_owned()));
    // pid と uts を両方持つ保持役でも uts は join し hostname なし。
    let v = build_ns(None, Some(&both));
    assert_eq!(uts_of(&v), joined);
    assert_eq!(v.get("hostname"), None);
    // ipc を join しない（CONTAINER）: コンテナごとの uts で hostname を出す。
    let v = build_ns(Some(ns(Container, Container, Container)), Some(&shared));
    assert_eq!(uts_of(&v), fresh);
    assert_eq!(s(&v["hostname"]), "pod-1");
    // 保持役が uts を持たない・供給元が無い: コンテナごとの uts で hostname を出す。
    for paths in [Some(&pod_paths()), None] {
        let v = build_ns(None, paths);
        assert_eq!(uts_of(&v), fresh);
        assert_eq!(s(&v["hostname"]), "pod-1");
    }
    // hostname の値の検査は join のときも効く（不正な値は INVALID_ARGUMENT）。
    let mut bad = pod();
    bad.hostname = "a/b".into();
    let err = build_runtime_config_with_pod_namespaces(
        &bad,
        &ctr(),
        &ImageDefaults::default(),
        Some(&shared),
    )
    .unwrap_err();
    assert_eq!(err.code(), CriErrorCode::InvalidArgument);
}

#[test]
fn without_supplier_output_is_unchanged() {
    let plain = build(&pod(), &ctr());
    let none = serde_json::from_slice::<Value>(
        build_runtime_config_with_pod_namespaces(&pod(), &ctr(), &ImageDefaults::default(), None)
            .expect("build")
            .as_bytes(),
    )
    .expect("json");
    assert_eq!(plain, none);
    assert_eq!(
        plain["linux"]["namespaces"],
        serde_json::json!([
            {"type": "pid"}, {"type": "ipc"}, {"type": "mount"}, {"type": "uts"},
            {"type": "user"}, {"type": "network"},
        ])
    );
}

#[test]
fn pod_ipc_join_conflicts_with_container_userns() {
    let c = with_sc(|sc| {
        sc.namespace_options = Some(NamespaceOption {
            userns_options: Some(UserNamespace {
                mode: NamespaceMode::Container as i32,
                ..Default::default()
            }),
            ..Default::default()
        });
    });
    let err = build_runtime_config_with_pod_namespaces(
        &pod(),
        &c,
        &ImageDefaults::default(),
        Some(&pod_paths()),
    )
    .expect_err("must be rejected");
    assert_eq!(err.code(), CriErrorCode::Unimplemented);
    // 供給元が無ければ従来どおり受ける。
    build(&pod(), &c);
}

fn build_pods_json(
    p: &PodSandboxConfig,
    c: &ContainerConfig,
    pod_paths: Option<&PodNamespacePaths>,
    pod_netns: Option<&str>,
) -> Result<Value, fandhe_container_cri::error::CriError> {
    let json = fandhe_container_cri::bundle::build_runtime_config_with_files_and_pods(
        p,
        c,
        &ImageDefaults::default(),
        &BundleFiles::none(),
        pod_paths,
        pod_netns,
    )?;
    Ok(serde_json::from_slice(json.as_bytes()).expect("json"))
}

/// CRI-2・NET-3・SEC-5（#2878）: ipc × network × 保持役の行列。保持役の netns は ipc を join する構成の
/// network `POD` にだけ出る。ipc を join しない network `POD` は fail-closed で `UNIMPLEMENTED`。
#[test]
fn net3_holder_netns_matrix() {
    let paths = pod_paths();
    let c = |net, ipc| with_sc(|sc| sc.namespace_options = Some(ns(net, NamespaceMode::Pod, ipc)));
    let netw = |v: &Value| network_entry(v).cloned();
    // (POD, POD, あり) → 保持役の net の path。
    let v = build_pods_json(
        &pod(),
        &c(NamespaceMode::Pod, NamespaceMode::Pod),
        Some(&paths),
        None,
    )
    .expect("pod/pod");
    assert_eq!(
        netw(&v),
        Some(serde_json::json!({"type": "network", "path": "/proc/4242/ns/net"}))
    );
    // network CONTAINER → path 無しの network。
    let v = build_pods_json(
        &pod(),
        &c(NamespaceMode::Container, NamespaceMode::Pod),
        Some(&paths),
        None,
    )
    .expect("container");
    assert_eq!(netw(&v), Some(serde_json::json!({"type": "network"})));
    // network NODE → network エントリ無し。
    let v = build_pods_json(
        &pod(),
        &c(NamespaceMode::Node, NamespaceMode::Pod),
        Some(&paths),
        None,
    )
    .expect("node");
    assert_eq!(netw(&v), None);
    // ipc CONTAINER・network POD・保持役あり → UNIMPLEMENTED（net 単独の join は core が受けない）。
    let e = build_pods_json(
        &pod(),
        &c(NamespaceMode::Pod, NamespaceMode::Container),
        Some(&paths),
        None,
    )
    .expect_err("ipc not joined");
    assert_eq!(e.code(), CriErrorCode::Unimplemented);
    // 保持役なし → 従来の出力（path 無し）。
    let v = build_pods_json(&pod(), &ctr(), None, None).expect("none");
    assert_eq!(netw(&v), Some(serde_json::json!({"type": "network"})));
}

/// CRI-2・NET-3（#2878）: provider のパスが保持役の net と一致なら 1 件だけ出し、食い違えば `INTERNAL`。
#[test]
fn net3_holder_netns_and_provider_path_must_agree() {
    let paths = pod_paths();
    let v = build_pods_json(&pod(), &ctr(), Some(&paths), Some("/proc/4242/ns/net")).expect("same");
    let n: Vec<_> = v["linux"]["namespaces"]
        .as_array()
        .expect("arr")
        .iter()
        .filter(|e| e["type"] == "network")
        .collect();
    assert_eq!(
        n,
        vec![&serde_json::json!({"type": "network", "path": "/proc/4242/ns/net"})]
    );
    let e = build_pods_json(&pod(), &ctr(), Some(&paths), Some(POD_NETNS)).expect_err("mismatch");
    assert_eq!(e.code(), CriErrorCode::Internal);
}

/// CRI-2・NET-3（#2878）: 保持役の netns では公開できない。provider の netns が無ければ `port_mappings` は
/// `UNIMPLEMENTED` のまま。
#[test]
fn net3_holder_netns_does_not_satisfy_port_mappings() {
    let mut p = pod();
    p.port_mappings = vec![port_mapping(0, 8080, 80, "192.0.2.10")];
    let e = build_pods_json(&p, &ctr(), Some(&pod_paths()), None).expect_err("no provider");
    assert_eq!(e.code(), CriErrorCode::Unimplemented);
}

/// SEC-5（#2878）: pid が別の 2 つのパスは互いの pid を含まない。
#[test]
fn net3_paths_of_two_holders_do_not_mix() {
    let a = PodNamespacePaths::for_holder_pid(NonZeroU32::new(4242).expect("nz")).expect("a");
    let b = PodNamespacePaths::for_holder_pid(NonZeroU32::new(4343).expect("nz")).expect("b");
    let va = build_pods_json(&pod(), &ctr(), Some(&a), None).expect("a");
    let vb = build_pods_json(&pod(), &ctr(), Some(&b), None).expect("b");
    assert!(!va.to_string().contains("4343"));
    assert!(!vb.to_string().contains("4242"));
    assert_eq!(
        network_entry(&vb),
        Some(&serde_json::json!({"type": "network", "path": "/proc/4343/ns/net"}))
    );
}

/// 公開の構築口は保持役の pid だけ（#2776）。文字列形式の拒否の照合は spec.rs の単体試験にある。
#[test]
fn pod_namespace_paths_only_from_holder_pid() {
    let max = i32::MAX as u32;
    for pid in [1, 4242, max] {
        let p = PodNamespacePaths::for_holder_pid(NonZeroU32::new(pid).expect("nonzero"))
            .expect("in range");
        assert_eq!(p.user(), format!("/proc/{pid}/ns/user"));
        assert_eq!(p.ipc(), format!("/proc/{pid}/ns/ipc"));
        assert_eq!(p.net(), format!("/proc/{pid}/ns/net"));
    }
    let e = PodNamespacePaths::for_holder_pid(NonZeroU32::new(max + 1).expect("nonzero"))
        .expect_err("over pid_t");
    assert_eq!(e.code(), CriErrorCode::Internal);
}

fn profile(t: ProfileType) -> Option<SecurityProfile> {
    Some(SecurityProfile {
        profile_type: t as i32,
        localhost_ref: String::new(),
    })
}

/// 拒否表（モジュール doc）の 1 行ごとに 1 ケース。
#[test]
fn rejection_table_is_unimplemented() {
    let mut cases: Vec<(&str, PodSandboxConfig, ContainerConfig)> = Vec::new();
    let mut add = |name, f: &dyn Fn(&mut PodSandboxConfig, &mut ContainerConfig)| {
        let (mut p, mut c) = (pod(), ctr());
        f(&mut p, &mut c);
        cases.push((name, p, c));
    };
    add("devices", &|_, c| {
        c.devices = vec![fandhe_container_cri::runtime::v1::Device::default()];
    });
    add("windows ctr", &|_, c| {
        c.windows = Some(Default::default());
    });
    add("windows pod", &|p, _| {
        p.windows = Some(Default::default());
    });
    add("ports", &|p, _| {
        p.port_mappings = vec![port_mapping(0, 8080, 80, "192.0.2.10")];
    });
    add("cgroup_parent", &|p, _| {
        p.linux = Some(LinuxPodSandboxConfig {
            cgroup_parent: "kubepods".into(),
            ..Default::default()
        });
    });
    add("pod sysctls", &|p, _| {
        let mut l = LinuxPodSandboxConfig::default();
        l.sysctls.insert("net.x".into(), "1".into());
        p.linux = Some(l);
    });
    add("pod resources", &|p, _| {
        p.linux = Some(LinuxPodSandboxConfig {
            resources: Some(Default::default()),
            ..Default::default()
        });
    });
    add("pod privileged", &|p, _| {
        p.linux = Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                privileged: true,
                ..Default::default()
            }),
            ..Default::default()
        });
    });
    add("pod seccomp unconfined", &|p, _| {
        p.linux = Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                seccomp: profile(ProfileType::Unconfined),
                ..Default::default()
            }),
            ..Default::default()
        });
    });
    for (name, p, c) in cases {
        assert_eq!(code(&p, &c), CriErrorCode::Unimplemented, "{name}");
    }

    let sc_cases: Vec<(&str, ScTweak)> = vec![
        ("privileged", Box::new(|sc| sc.privileged = true)),
        (
            "ambient caps",
            Box::new(|sc| {
                sc.capabilities = Some(Capability {
                    add_ambient_capabilities: vec!["NET_BIND_SERVICE".into()],
                    ..Default::default()
                });
            }),
        ),
        (
            "selinux",
            Box::new(|sc| sc.selinux_options = Some(Default::default())),
        ),
        (
            "seccomp unconfined",
            Box::new(|sc| sc.seccomp = profile(ProfileType::Unconfined)),
        ),
        (
            "seccomp localhost",
            Box::new(|sc| sc.seccomp = profile(ProfileType::Localhost)),
        ),
        (
            "apparmor unconfined",
            Box::new(|sc| sc.apparmor = profile(ProfileType::Unconfined)),
        ),
        (
            "legacy seccomp path",
            Box::new(|sc| {
                #[allow(deprecated)]
                {
                    sc.seccomp_profile_path = "unconfined".into();
                }
            }),
        ),
    ];
    for (name, f) in sc_cases {
        assert_eq!(
            code(&pod(), &with_sc(f)),
            CriErrorCode::Unimplemented,
            "{name}"
        );
    }
    // seccomp の RuntimeDefault は受ける（core の既定 seccomp が常に適用される）。
    let c = with_sc(|sc| sc.seccomp = profile(ProfileType::RuntimeDefault));
    build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("runtime default");
    // AppArmor は適用処理が無いため RuntimeDefault も拒否する（SEC-1・fail-closed）。
    let c = with_sc(|sc| sc.apparmor = profile(ProfileType::RuntimeDefault));
    assert_eq!(code(&pod(), &c), CriErrorCode::Unimplemented);
}

#[test]
fn limits_are_inclusive_at_the_boundary() {
    // env 件数
    let mut c = ctr();
    c.envs = (0..MAX_ENV)
        .map(|i| KeyValue {
            key: format!("K{i}"),
            value: b"v".to_vec(),
        })
        .collect();
    build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("MAX_ENV");
    c.envs.push(KeyValue {
        key: "EXTRA".into(),
        value: b"v".to_vec(),
    });
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
    // args 件数
    let mut c = ctr();
    c.command = vec!["/a".into()];
    c.args = vec!["x".into(); MAX_ARGS - 1];
    build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("MAX_ARGS");
    c.args.push("x".into());
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
    // 1 要素の長さ
    let mut c = ctr();
    c.command = vec!["/".to_owned() + &"a".repeat(MAX_STRING_BYTES - 1)];
    // 4 MiB の総量上限には収まる。
    build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("MAX_STRING_BYTES");
    c.command = vec!["/".to_owned() + &"a".repeat(MAX_STRING_BYTES)];
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
    // mounts 件数
    let mut c = ctr();
    c.mounts = (0..=MAX_MOUNTS)
        .map(|i| mount("/h", &format!("/d{i}"), false))
        .collect();
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
    // パスの長さ
    let mut c = ctr();
    c.working_dir = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
    build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("MAX_PATH_BYTES");
    c.working_dir = format!("/{}", "a".repeat(MAX_PATH_BYTES));
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
}

#[test]
fn total_size_is_bounded() {
    // 1 要素は上限以下でも、合計が 4 MiB を超える入力は拒否する。
    let mut c = ctr();
    c.command = vec!["/a".into()];
    c.args = vec!["x".repeat(MAX_STRING_BYTES); 33];
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
}

#[test]
fn validate_config_does_not_require_a_command() {
    let mut c = ctr();
    c.command.clear();
    validate_config(&pod(), &c).expect("image may supply the command");
    // tty・stdin・stdin_once は受理する（#4078。tty は process.terminal、stdin 系は記録と StartContainer が運ぶ）。
    c.tty = true;
    c.stdin = true;
    c.stdin_once = true;
    validate_config(&pod(), &c).expect("tty and stdin are accepted");
    c.devices = vec![fandhe_container_cri::runtime::v1::Device::default()];
    assert_eq!(
        validate_config(&pod(), &c).unwrap_err().code(),
        CriErrorCode::Unimplemented
    );
}
#[test]
fn issue_2554_review_rejections() {
    // sandbox の supplemental_groups・cpu_quota の不正な負値・swap の不整合・保護パスの `/`（CRI-1・SEC-1）。
    let mut p = pod();
    // （#2667 で sandbox 側の supplemental_groups は受け入れに変わった。値の不正だけを拒否する。）
    p.linux = Some(LinuxPodSandboxConfig {
        security_context: Some(LinuxSandboxSecurityContext {
            supplemental_groups: vec![-1],
            ..Default::default()
        }),
        ..Default::default()
    });
    assert_eq!(
        validate_config(&p, &ctr()).unwrap_err().code(),
        CriErrorCode::InvalidArgument
    );
    let res = |f: fn(&mut LinuxContainerResources)| {
        let mut r = LinuxContainerResources::default();
        f(&mut r);
        let mut c = ctr();
        c.linux = Some(LinuxContainerConfig {
            resources: Some(r),
            ..Default::default()
        });
        validate_config(&pod(), &c)
    };
    assert_eq!(
        res(|r| r.cpu_quota = -5).unwrap_err().code(),
        CriErrorCode::InvalidArgument
    );
    assert!(res(|r| r.cpu_quota = -1).is_ok());
    assert_eq!(
        res(|r| r.memory_swap_limit_in_bytes = 100)
            .unwrap_err()
            .code(),
        CriErrorCode::InvalidArgument
    );
    assert_eq!(
        res(|r| {
            r.memory_limit_in_bytes = 200;
            r.memory_swap_limit_in_bytes = 100;
        })
        .unwrap_err()
        .code(),
        CriErrorCode::InvalidArgument
    );
    let c = with_sc(|s| s.masked_paths = vec!["/".into()]);
    assert_eq!(
        validate_config(&pod(), &c).unwrap_err().code(),
        CriErrorCode::InvalidArgument
    );
    let c = with_sc(|s| s.readonly_paths = vec!["/".into()]);
    assert_eq!(
        validate_config(&pod(), &c).unwrap_err().code(),
        CriErrorCode::InvalidArgument
    );
}

#[test]
fn nested_duplicate_and_protected_overlapping_mounts_are_rejected() {
    // 入れ子・重複するマウント先（OCI-4）。
    for dests in [["/a", "/a/b"], ["/a/b", "/a"], ["/a", "/a"]] {
        let mut c = ctr();
        c.mounts = vec![mount("/h1", dests[0], false), mount("/h2", dests[1], false)];
        assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument, "{dests:?}");
    }
    // 兄弟（接頭辞だけ共通）は受ける。
    let mut c = ctr();
    c.mounts = vec![mount("/h1", "/a/b", false), mount("/h2", "/a/bc", false)];
    build_runtime_config(&pod(), &c, &ImageDefaults::default()).expect("siblings");
    // 保護パスと重なるマウント先。
    let mut c = ctr();
    c.mounts = vec![mount("/h", "/secret/x", false)];
    c.linux = Some(LinuxContainerConfig {
        security_context: Some(LinuxContainerSecurityContext {
            masked_paths: vec!["/secret".into()],
            ..Default::default()
        }),
        ..Default::default()
    });
    assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
    // 保護パスの非正規形（core の ProtectedPath が拒否する）。
    for bad in ["/.", "/a//b", "/a\\b", "/a/"] {
        let mut c = ctr();
        c.linux = Some(LinuxContainerConfig {
            security_context: Some(LinuxContainerSecurityContext {
                masked_paths: vec![bad.into()],
                ..Default::default()
            }),
            ..Default::default()
        });
        assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument, "{bad:?}");
    }
}

fn pod_with_sysctls(entries: &[(&str, &str)]) -> PodSandboxConfig {
    let mut l = LinuxPodSandboxConfig::default();
    for (k, v) in entries {
        l.sysctls.insert((*k).into(), (*v).into());
    }
    let mut p = pod();
    p.linux = Some(l);
    p
}

/// CRI-2・CORE-3（#2670）: IPC 系の pod sysctls は `linux.sysctl` へキー順で写り、core の parser が解釈済みとして読む。
#[test]
fn cri2_pod_ipc_sysctls_are_accepted() {
    let p = pod_with_sysctls(&[
        ("kernel.shmmax", "68719476736"),
        ("kernel.sem", "250 32000 32 128"),
        ("fs.mqueue.msg_max", "20"),
    ]);
    let json = build_runtime_config(&p, &ctr(), &ImageDefaults::default()).expect("build");
    assert!(
        std::str::from_utf8(json.as_bytes())
            .expect("utf8")
            .contains(
                r#""sysctl":{"fs.mqueue.msg_max":"20","kernel.sem":"250 32000 32 128","kernel.shmmax":"68719476736"}"#
            )
    );
    let v: Value = serde_json::from_slice(json.as_bytes()).expect("json");
    assert_eq!(s(&v["linux"]["sysctl"]["kernel.shmmax"]), "68719476736");
    assert_eq!(s(&v["linux"]["sysctl"]["kernel.sem"]), "250 32000 32 128");
    let cfg = oci_runtime::parse_config_bytes(json.as_bytes()).expect("core parses it");
    assert!(cfg.unapplied_fields().is_empty());
    let got: Vec<(&str, &str)> = cfg
        .sysctls()
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(
        got,
        [
            ("fs.mqueue.msg_max", "20"),
            ("kernel.sem", "250 32000 32 128"),
            ("kernel.shmmax", "68719476736"),
        ]
    );
    validate_config(&p, &ctr()).expect("validate accepts it too");
    // 指定が無ければ出力に `sysctl` を含めない。
    let v = build(&pod(), &ctr());
    assert!(v["linux"].get("sysctl").is_none());
}

/// CRI-2（#2670）: 保持役なしの `net.*` と UTS 系は `UNIMPLEMENTED`、名前空間を持たないキー・文法違反・不正な値は
/// `INVALID_ARGUMENT`（SEC-1。ホストの値を書き換える経路を作らない）。
#[test]
fn cri2_pod_sysctls_rejections() {
    for (k, v) in [
        ("net.ipv4.ping_group_range", "0 0"),
        ("net.ipv4.ip_unprivileged_port_start", "0"),
        ("kernel.hostname", "x"),
        ("kernel.domainname", "x"),
    ] {
        let p = pod_with_sysctls(&[(k, v)]);
        assert_eq!(code(&p, &ctr()), CriErrorCode::Unimplemented, "{k}");
    }
    for (k, v) in [
        ("kernel.panic", "1"),
        ("vm.swappiness", "1"),
        ("kernel/shmmax", "1"),
        ("kernel..shmmax", "1"),
        ("", "1"),
        ("kernel.shmmax", ""),
        ("kernel.shmmax", "1\n"),
    ] {
        let p = pod_with_sysctls(&[(k, v)]);
        assert_eq!(
            code(&p, &ctr()),
            CriErrorCode::InvalidArgument,
            "{k:?}={v:?}"
        );
    }
    // エラーメッセージにキー・値を含めない。
    let err = build_runtime_config(
        &pod_with_sysctls(&[("kernel.panic", "secret-value")]),
        &ctr(),
        &ImageDefaults::default(),
    )
    .expect_err("rejected");
    assert!(!err.to_string().contains("secret-value"), "{err}");
    assert!(!err.to_string().contains("kernel.panic"), "{err}");
    // 件数の上限を超えたら拒否する。
    let many: Vec<(String, String)> = (0..=fandhe_container_core::sysctl::SYSCTL_MAX_ENTRIES)
        .map(|i| (format!("fs.mqueue.k{i}"), "1".to_owned()))
        .collect();
    let refs: Vec<(&str, &str)> = many.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!(
        code(&pod_with_sysctls(&refs), &ctr()),
        CriErrorCode::InvalidArgument
    );
}

fn dns_pod(servers: &[&str]) -> PodSandboxConfig {
    let mut p = pod();
    p.dns_config = Some(DnsConfig {
        servers: servers.iter().map(|s| (*s).to_owned()).collect(),
        searches: vec!["svc.cluster.local".into()],
        options: vec!["ndots:5".into()],
    });
    p
}

fn build_with_resolv(p: &PodSandboxConfig, c: &ContainerConfig) -> Result<Value, CriErrorCode> {
    let files = BundleFiles::with_resolv_conf("/b/ctr/resolv.conf");
    build_runtime_config_with_files(p, c, &ImageDefaults::default(), &files)
        .map(|j| serde_json::from_slice(j.as_bytes()).expect("json"))
        .map_err(|e| e.code())
}

/// CRI-2・NET-5（#2665）: dns_config は /etc/resolv.conf への ro の bind として出る。
#[test]
fn cri2_dns_config_emits_a_readonly_resolv_conf_bind() {
    let v = build_with_resolv(&dns_pod(&["10.0.0.10"]), &ctr()).expect("build");
    assert_eq!(
        v["mounts"],
        serde_json::json!([{
            "destination": "/etc/resolv.conf",
            "type": "bind",
            "source": "/b/ctr/resolv.conf",
            "options": ["bind", "private", "nosuid", "nodev", "noexec", "ro"]
        }])
    );
    // core の字句規則で読み戻せ、ro の非再帰 bind として受理される。
    let json = build_runtime_config_with_files(
        &dns_pod(&["10.0.0.10"]),
        &ctr(),
        &ImageDefaults::default(),
        &BundleFiles::with_resolv_conf("/b/ctr/resolv.conf"),
    )
    .unwrap();
    let parsed = oci_runtime::parse_config_bytes(json.as_bytes()).expect("core parses");
    assert!(parsed.unapplied_fields().is_empty());
}

/// 利用者の mount の後ろに足される。
#[test]
fn cri2_dns_bind_follows_user_mounts() {
    let mut c = ctr();
    c.mounts = vec![Mount {
        container_path: "/data".into(),
        host_path: "/srv/data".into(),
        propagation: MountPropagation::PropagationPrivate as i32,
        ..Default::default()
    }];
    let v = build_with_resolv(&dns_pod(&["10.0.0.10"]), &c).expect("build");
    assert_eq!(v["mounts"][0]["destination"], "/data");
    assert_eq!(v["mounts"][1]["destination"], "/etc/resolv.conf");
}

fn n_mounts(n: usize) -> ContainerConfig {
    let mut c = ctr();
    c.mounts = (0..n)
        .map(|i| Mount {
            container_path: format!("/m{i}"),
            host_path: format!("/srv/{i}"),
            propagation: MountPropagation::PropagationPrivate as i32,
            ..Default::default()
        })
        .collect();
    c
}

/// CRI-2・NET-5（#2665）: 生成する resolv.conf の bind を含む総件数が 1024 を超えると両段で INVALID_ARGUMENT。
#[test]
fn cri2_dns_bind_counts_toward_the_mount_limit() {
    let p = dns_pod(&["10.0.0.10"]);
    let over = n_mounts(1024);
    assert_eq!(
        validate_config(&p, &over).unwrap_err().code(),
        CriErrorCode::InvalidArgument
    );
    assert_eq!(
        build_with_resolv(&p, &over).unwrap_err(),
        CriErrorCode::InvalidArgument
    );
    let ok = n_mounts(1023);
    validate_config(&p, &ok).expect("1023 + dns = 1024");
    let v = build_with_resolv(&p, &ok).expect("build");
    assert_eq!(v["mounts"].as_array().unwrap().len(), 1024);
    // dns_config なしなら 1024 件ちょうどは受理される。
    validate_config(&pod(), &over).expect("1024 without dns");
}

/// ファイルのパスを渡さない入口では、要求を黙って落とさず UNIMPLEMENTED。
#[test]
fn cri2_dns_config_without_generated_file_is_unimplemented() {
    let e = build_runtime_config(&dns_pod(&["10.0.0.10"]), &ctr(), &ImageDefaults::default())
        .unwrap_err();
    assert_eq!(e.code(), CriErrorCode::Unimplemented);
}

/// 3 リストがすべて空の dns_config は指定なしと同じ（mount を出さない）。
#[test]
fn cri2_empty_dns_config_emits_no_mount() {
    let mut p = pod();
    p.dns_config = Some(DnsConfig::default());
    let v = build_with_resolv(&p, &ctr()).expect("build");
    assert!(v.get("mounts").is_none());
}

#[test]
fn cri2_invalid_dns_values_are_invalid_argument_in_both_stages() {
    let p = dns_pod(&["not-an-ip"]);
    assert_eq!(
        validate_config(&p, &ctr()).unwrap_err().code(),
        CriErrorCode::InvalidArgument
    );
    assert_eq!(
        build_with_resolv(&p, &ctr()).unwrap_err(),
        CriErrorCode::InvalidArgument
    );
}

/// 利用者の mount が /etc/resolv.conf またはその祖先を指すと、両段で INVALID_ARGUMENT（fail-closed）。
#[test]
fn cri2_dns_bind_conflicting_with_user_mount_is_rejected() {
    for dest in ["/etc/resolv.conf", "/etc"] {
        let mut c = ctr();
        c.mounts = vec![Mount {
            container_path: dest.into(),
            host_path: "/srv/x".into(),
            propagation: MountPropagation::PropagationPrivate as i32,
            ..Default::default()
        }];
        let p = dns_pod(&["10.0.0.10"]);
        assert_eq!(
            validate_config(&p, &c).unwrap_err().code(),
            CriErrorCode::InvalidArgument,
            "{dest}"
        );
        assert_eq!(
            build_with_resolv(&p, &c).unwrap_err(),
            CriErrorCode::InvalidArgument,
            "{dest}"
        );
    }
}

#[test]
fn cri2_dns_bind_conflicting_with_readonly_paths_is_rejected() {
    let c = with_sc(|sc| sc.readonly_paths = vec!["/etc/resolv.conf".into()]);
    assert_eq!(
        build_with_resolv(&dns_pod(&["10.0.0.10"]), &c).unwrap_err(),
        CriErrorCode::InvalidArgument
    );
}

/// CRI-2（#2668）: stop_signal は受け入れる（config.json には出さず、停止時に StopRequest で運ぶ）。
#[test]
fn cri2_stop_signal_is_accepted() {
    use fandhe_container_cri::runtime::v1::Signal;
    for sig in [Signal::Sigint, Signal::Sigkill, Signal::RuntimeDefault] {
        let mut c = ctr();
        c.stop_signal = sig as i32;
        build(&pod(), &c);
    }
}

/// CRI-2（#2668）: 未知の stop_signal は `INVALID_ARGUMENT`。
#[test]
fn cri2_stop_signal_unknown_value_is_invalid_argument() {
    for v in [66, -1] {
        let mut c = ctr();
        c.stop_signal = v;
        assert_eq!(code(&pod(), &c), CriErrorCode::InvalidArgument);
    }
}
fn port_mapping(
    protocol: i32,
    host_port: i32,
    container_port: i32,
    host_ip: &str,
) -> fandhe_container_cri::runtime::v1::PortMapping {
    fandhe_container_cri::runtime::v1::PortMapping {
        protocol,
        container_port,
        host_port,
        host_ip: host_ip.into(),
    }
}

const POD_NETNS: &str =
    "/state/.netns/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn build_with_netns(p: &PodSandboxConfig, c: &ContainerConfig, netns: Option<&str>) -> Value {
    let json =
        build_runtime_config_with_pod_netns(p, c, &ImageDefaults::default(), netns).expect("build");
    serde_json::from_slice(json.as_bytes()).expect("json")
}

fn network_entry(v: &Value) -> Option<&Value> {
    v["linux"]["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["type"] == "network")
}

/// CRI-2・NET-1（#2675）: POD でパスを受けたときだけ network に `path` を出す。
#[test]
fn pod_netns_path_is_emitted_for_pod_mode() {
    let v = build_with_netns(&pod(), &ctr(), Some(POD_NETNS));
    assert_eq!(
        network_entry(&v).unwrap(),
        &serde_json::json!({"type": "network", "path": POD_NETNS})
    );
    // 他の種別には path を付けない。
    for n in v["linux"]["namespaces"].as_array().unwrap() {
        if n["type"] != "network" {
            assert!(n.get("path").is_none(), "{n}");
        }
    }
}

/// パスが無ければ従来どおり path なし（core の start が `UNIMPLEMENTED` で拒否する）。
#[test]
fn pod_mode_without_netns_path_keeps_pathless_network_entry() {
    let v = build_with_netns(&pod(), &ctr(), None);
    assert_eq!(
        network_entry(&v).unwrap(),
        &serde_json::json!({"type": "network"})
    );
}

/// NODE ではパスを渡されても network を出さない。CONTAINER は path なしのまま。TARGET は拒否のまま。
#[test]
fn pod_netns_path_is_ignored_for_other_modes() {
    let mode = |m| {
        with_sc(|sc| {
            sc.namespace_options = Some(ns(m, NamespaceMode::Pod, NamespaceMode::Pod));
        })
    };
    let v = build_with_netns(&pod(), &mode(NamespaceMode::Node), Some(POD_NETNS));
    assert!(network_entry(&v).is_none());
    let v = build_with_netns(&pod(), &mode(NamespaceMode::Container), Some(POD_NETNS));
    assert_eq!(
        network_entry(&v).unwrap(),
        &serde_json::json!({"type": "network"})
    );
    let e = build_runtime_config_with_pod_netns(
        &pod(),
        &mode(NamespaceMode::Target),
        &ImageDefaults::default(),
        Some(POD_NETNS),
    )
    .unwrap_err();
    assert_eq!(e.code(), CriErrorCode::Unimplemented);
}

/// 壊れたパス（相対・`..`・空要素）は bundle へ流さない。
#[test]
fn malformed_pod_netns_path_is_rejected() {
    for bad in ["relative/ns", "/a/../b", "/a//b", "/", "/a/./b", "/a\\b"] {
        let e = build_runtime_config_with_pod_netns(
            &pod(),
            &ctr(),
            &ImageDefaults::default(),
            Some(bad),
        )
        .unwrap_err();
        assert_eq!(e.code(), CriErrorCode::InvalidArgument, "{bad}");
    }
}

/// CRI-2・NET-3（#2676）: 事前検証も生成時と同じく pod の netns で `port_mappings` を判定する
/// （provider 注入の POD で RunPodSandbox の後の CreateContainer が失敗しない）。
#[test]
fn validate_with_pod_netns_accepts_port_mappings_like_build() {
    let mut p = pod();
    p.port_mappings = vec![port_mapping(0, 8080, 80, "192.0.2.10")];
    let e = validate_config_with_pods(&p, &ctr(), None, None).unwrap_err();
    assert_eq!(e.code(), CriErrorCode::Unimplemented);
    validate_config_with_pods(&p, &ctr(), None, Some(POD_NETNS)).expect("validate");
}

/// CRI-2・NET-3（#2676）: 公開する port_mappings は pod の netns がある構成だけ受け、config.json には出さない。
#[test]
fn port_mappings_are_accepted_only_with_pod_netns() {
    let mut p = pod();
    p.port_mappings = vec![port_mapping(0, 8080, 80, "192.0.2.10")];
    // pod の netns が無ければ UNIMPLEMENTED のまま。
    assert_eq!(code(&p, &ctr()), CriErrorCode::Unimplemented);
    // pod の netns があれば受け入れ、network namespace の path が出る。
    let v = build_with_netns(&p, &ctr(), Some(POD_NETNS));
    assert_eq!(
        network_entry(&v).unwrap(),
        &serde_json::json!({"type": "network", "path": POD_NETNS})
    );
    // コンテナ側の network が POD 以外だと DNAT の宛先と netns が食い違うため UNIMPLEMENTED。
    p.port_mappings = vec![port_mapping(0, 8080, 80, "192.0.2.10")];
    for bad in [NamespaceMode::Node, NamespaceMode::Container] {
        let c = with_sc(|sc| {
            sc.namespace_options = Some(ns(bad, NamespaceMode::Pod, NamespaceMode::Pod));
        });
        let e =
            build_runtime_config_with_pod_netns(&p, &c, &ImageDefaults::default(), Some(POD_NETNS))
                .unwrap_err();
        assert_eq!(e.code(), CriErrorCode::Unimplemented);
    }
    // host_port 0（公開しない）は netns が無くても受ける。
    p.port_mappings = vec![port_mapping(0, 0, 80, "")];
    assert!(build_runtime_config(&p, &ctr(), &ImageDefaults::default()).is_ok());
    // 値の不正は INVALID_ARGUMENT。
    p.port_mappings = vec![port_mapping(0, 8080, 0, "192.0.2.10")];
    assert_eq!(code(&p, &ctr()), CriErrorCode::InvalidArgument);
}
/// CRI-2・CORE-3・NET-3・SEC-1（#4406）: 保持役があり ipc と network が POD なら `net.*` を `linux.sysctl` へ写す。
#[test]
fn cri2_net3_4406_holder_pod_net_sysctl_is_accepted() {
    let key = "net.ipv4.ip_unprivileged_port_start";
    let paths = pod_paths();
    let p = pod_with_sysctls(&[(key, "0"), ("kernel.shmmax", "1024")]);
    let v = build_pods_json(&p, &ctr(), Some(&paths), None).expect("build");
    assert_eq!(v["linux"]["sysctl"][key], "0");
    assert_eq!(v["linux"]["sysctl"]["kernel.shmmax"], "1024");
    assert_eq!(
        network_entry(&v).cloned().expect("network"),
        serde_json::json!({"type": "network", "path": "/proc/4242/ns/net"})
    );
    validate_config_with_pods(&p, &ctr(), Some(&paths), None).expect("validate");
}

/// CRI-2・NET-3・SEC-1（#4406）: 受けない構成の拒否コード。
#[test]
fn cri2_net3_4406_net_sysctl_rejections_keep_codes() {
    let key = "net.ipv4.ip_unprivileged_port_start";
    let paths = pod_paths();
    let c = |net, ipc| with_sc(|sc| sc.namespace_options = Some(ns(net, NamespaceMode::Pod, ipc)));
    let (pod_m, node, cont, target) = (
        NamespaceMode::Pod,
        NamespaceMode::Node,
        NamespaceMode::Container,
        NamespaceMode::Target,
    );
    let un = CriErrorCode::Unimplemented;
    let inv = CriErrorCode::InvalidArgument;
    let cases: Vec<(
        ContainerConfig,
        Option<&PodNamespacePaths>,
        Option<&str>,
        CriErrorCode,
    )> = vec![
        (ctr(), None, None, un),
        (ctr(), None, Some(POD_NETNS), un),
        (c(pod_m, cont), Some(&paths), None, un),
        (c(cont, pod_m), Some(&paths), None, un),
        (c(target, pod_m), Some(&paths), None, un),
        (c(node, pod_m), Some(&paths), None, inv),
        (c(node, pod_m), None, None, inv),
    ];
    let p = pod_with_sysctls(&[(key, "0")]);
    for (i, (cfg, pp, nn, want)) in cases.iter().enumerate() {
        let e = build_pods_json(&p, cfg, *pp, *nn).expect_err("rejected");
        assert_eq!(e.code(), *want, "build case {i}");
        let e = validate_config_with_pods(&p, cfg, *pp, *nn).expect_err("rejected");
        assert_eq!(e.code(), *want, "validate case {i}");
    }
    // 優先順位: 保持役なしの不正な値は従来どおり UNIMPLEMENTED、保持役ありなら INVALID_ARGUMENT。
    let bad = pod_with_sysctls(&[("net.x", "")]);
    assert_eq!(code(&bad, &ctr()), un);
    let bad = pod_with_sysctls(&[(key, "0\n")]);
    let e = build_pods_json(&bad, &ctr(), Some(&paths), None).expect_err("bad value");
    assert_eq!(e.code(), inv);
    // UTS 系は保持役ありでも UNIMPLEMENTED。
    let uts = pod_with_sysctls(&[("kernel.hostname", "x")]);
    let e = build_pods_json(&uts, &ctr(), Some(&paths), None).expect_err("uts");
    assert_eq!(e.code(), un);
    // NODE の拒否メッセージにキー・値を含めない。
    let secret = pod_with_sysctls(&[(key, "secret-value")]);
    let e = build_pods_json(&secret, &c(node, pod_m), Some(&paths), None).expect_err("node");
    assert!(!e.to_string().contains("secret-value"), "{e}");
    assert!(!e.to_string().contains(key), "{e}");
    // コンテナ側の namespace_options が sandbox 側より優先される（sandbox は POD、コンテナは NODE）。
    let mut sb = pod_with_sysctls(&[(key, "0")]);
    sb.linux
        .as_mut()
        .expect("linux")
        .security_context
        .get_or_insert_with(Default::default)
        .namespace_options = Some(ns(pod_m, pod_m, pod_m));
    let e = build_pods_json(&sb, &c(node, pod_m), Some(&paths), None).expect_err("node wins");
    assert_eq!(e.code(), inv);
}

/// CRI-2・CORE-3・SEC-1・#4820: pid の TARGET は、保持役の user＋ipc を join する構成では pid が path なし（新しい pid ns。
/// 参加は supervisor の `--pid-target`）で通り、join しない構成は固定の拒否。ipc・network・userns の TARGET は拒否のまま。
#[test]
fn cri2_4820_pid_target_joins_only_with_holder_and_others_stay_unimplemented() {
    let paths = pod_paths();
    let (pod_m, target) = (NamespaceMode::Pod, NamespaceMode::Target);
    let c = |net, pid, ipc| with_sc(|sc| sc.namespace_options = Some(ns(net, pid, ipc)));
    let v = build_with_pod(&c(pod_m, target, pod_m), &paths);
    let entry = |kind: &str| {
        v["linux"]["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["type"] == kind)
            .cloned()
            .unwrap()
    };
    assert_eq!(entry("pid"), serde_json::json!({"type": "pid"}));
    assert_eq!(
        entry("user"),
        serde_json::json!({"type": "user", "path": "/proc/4242/ns/user"})
    );
    assert_eq!(
        entry("ipc"),
        serde_json::json!({"type": "ipc", "path": "/proc/4242/ns/ipc"})
    );
    // join なし（保持役なし）は拒否。
    let e = build_runtime_config(&pod(), &c(pod_m, target, pod_m), &ImageDefaults::default())
        .expect_err("no holder");
    assert_eq!(e.code(), CriErrorCode::Unimplemented);
    assert_eq!(e.message(), "namespace_options.pid is not supported");
    // ipc を join しない（CONTAINER）構成の pid TARGET も拒否。
    let e = build_runtime_config_with_pod_namespaces(
        &pod(),
        &c(NamespaceMode::Container, target, NamespaceMode::Container),
        &ImageDefaults::default(),
        Some(&paths),
    )
    .expect_err("no ipc join");
    assert_eq!(e.code(), CriErrorCode::Unimplemented);
    // ipc・network の TARGET は不変。
    for bad in [c(pod_m, pod_m, target), c(target, pod_m, pod_m)] {
        let e = build_runtime_config_with_pod_namespaces(
            &pod(),
            &bad,
            &ImageDefaults::default(),
            Some(&paths),
        )
        .expect_err("target");
        assert_eq!(e.code(), CriErrorCode::Unimplemented);
    }
    // userns の TARGET も不変。
    let mut o = ns(pod_m, pod_m, pod_m);
    o.userns_options = Some(UserNamespace {
        mode: target as i32,
        ..Default::default()
    });
    let bad = with_sc(|sc| sc.namespace_options = Some(o));
    let e = build_runtime_config_with_pod_namespaces(
        &pod(),
        &bad,
        &ImageDefaults::default(),
        Some(&paths),
    )
    .expect_err("userns target");
    assert_eq!(e.code(), CriErrorCode::Unimplemented);
}

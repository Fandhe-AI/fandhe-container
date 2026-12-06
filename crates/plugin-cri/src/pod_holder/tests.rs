//! `ProductionPodHolder` の単体試験（既定の集合。偽の保持役は `/bin/sh -c` の短いスクリプトで、root・userns・supervisor の
//! bin は要らない。本物の bin での照合は実機前提の `tests/pod_holder_provider_real.rs`）。CRI-2・REPAIR-5・SEC-5・#2877。

use std::os::unix::fs::PermissionsExt as _;
use std::process::{Command, Stdio};

use fandhe_container_core::traits::types::ErrorCode;
use fandhe_container_cri::error::CriErrorCode;
use fandhe_container_supervisor::pod_holder::{NsId, PodHolderFrame};

use super::*;

fn sh(script: &str, limit: usize) -> ProductionPodHolder {
    ProductionPodHolder::with_fixed_program(
        PathBuf::from("/bin/sh"),
        vec!["-c".into(), script.into(), "sh".into()],
        false,
        limit,
    )
}

/// 偽の保持役の READY に載せる `/dev/shm` の tmpfs の素性（nsfs と別の dev。#4821）。
const SHM: NsId = NsId { dev: 48, ino: 2 };

fn octal(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{b:03o}")).collect()
}

fn ready_frame(pid: u32) -> String {
    let ns = |i| NsId { dev: 4, ino: i };
    let r = PodHolderReady::new(pid, ns(10), ns(11), ns(12), ns(13), None, SHM).unwrap();
    format!("printf '{}'", octal(PodHolderFrame::ready(&r).as_bytes()))
}

/// 既定の試験の設定は pid が `CONTAINER`（保持役に pid ns を作らせない。偽の READY は pid ns を載せない）。
fn config() -> fandhe_container_cri::runtime::v1::PodSandboxConfig {
    config_with_pid(fandhe_container_cri::runtime::v1::NamespaceMode::Container)
}

fn config_with_pid(
    mode: fandhe_container_cri::runtime::v1::NamespaceMode,
) -> fandhe_container_cri::runtime::v1::PodSandboxConfig {
    use fandhe_container_cri::runtime::v1::{
        LinuxPodSandboxConfig, LinuxSandboxSecurityContext, NamespaceOption, PodSandboxConfig,
    };
    PodSandboxConfig {
        linux: Some(LinuxPodSandboxConfig {
            security_context: Some(LinuxSandboxSecurityContext {
                namespace_options: Some(NamespaceOption {
                    pid: mode as i32,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// 自分の pid を READY に入れ（`$$` を欄 A に出す）、`pid_ns` を載せた偽の保持役のスクリプト。
fn ready_script_with_pid_ns(pid_ns: Option<NsId>, tail: &str) -> String {
    ready_script_with(pid_ns, None, tail)
}

/// `ready_script_with_pid_ns` に uts の有無を足した形（#4611）。
fn ready_script_with(pid_ns: Option<NsId>, uts: Option<NsId>, tail: &str) -> String {
    let ns = |i| NsId { dev: 4, ino: i };
    let mut r = PodHolderReady::new(1, ns(10), ns(11), ns(12), ns(13), pid_ns, SHM).unwrap();
    if let Some(u) = uts {
        r = r.with_uts(u).unwrap();
    }
    let f = PodHolderFrame::ready(&r);
    let b = f.as_bytes();
    let (head, rest) = (octal(&b[..8]), octal(&b[16..]));
    format!(
        "printf '{head}'; p=$$; i=0; while [ $i -lt 8 ]; do printf \"\\\\$(printf '%03o' $(( (p >> (i*8)) & 255 )))\"; i=$((i+1)); done; printf '{rest}'; {tail}"
    )
}

/// CRI-2・#4816: 保持役に `--share-pid` を渡すのは sandbox の pid が `POD`（未指定を含む）のときだけ。`CONTAINER` では
/// 渡さない（pid ns を作らない）。
#[test]
fn cri2_4816_share_pid_argument_follows_sandbox_pid_mode() {
    use fandhe_container_cri::runtime::v1::{NamespaceMode, PodSandboxConfig};
    let cases = [
        (
            "pod",
            config_with_pid(NamespaceMode::Pod),
            "pod-holder --share-pid",
        ),
        (
            "unset",
            PodSandboxConfig::default(),
            "pod-holder --share-pid",
        ),
        (
            "container",
            config_with_pid(NamespaceMode::Container),
            "pod-holder",
        ),
        ("node", config_with_pid(NamespaceMode::Node), "pod-holder"),
    ];
    for (name, cfg, want) in cases {
        let argv = scratch(&format!("argv-{name}"));
        let p = sh(&format!("echo \"$*\" >{}; exit 3", argv.display()), 8);
        let e = p.spawn(&req(name, &cfg, 5000)).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::FailedPrecondition, "{name}");
        assert_eq!(
            std::fs::read_to_string(&argv).unwrap().trim(),
            want,
            "{name}"
        );
        let _ = std::fs::remove_file(&argv);
    }
}

/// CRI-2・SEC-5・#4816: READY の pid ns の有無は、求めた共有と一致しなければならない。求めたのに無い・求めないのにある
/// ときは、sandbox の作成が固定の文言で失敗し、子は回収される。
#[test]
fn cri2_sec5_4816_ready_pid_ns_must_match_requested_sharing() {
    use fandhe_container_cri::runtime::v1::NamespaceMode;
    let cases = [
        (NamespaceMode::Pod, None),
        (NamespaceMode::Container, Some(NsId { dev: 4, ino: 14 })),
    ];
    for (mode, pid_ns) in cases {
        let pidfile = scratch("pidns-mismatch");
        let script = format!(
            "echo $$ >{}; {}",
            pidfile.display(),
            ready_script_with_pid_ns(pid_ns, "exec cat >/dev/null")
        );
        let cfg = config_with_pid(mode);
        let e = sh(&script, 8).spawn(&req("pidns", &cfg, 5000)).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::FailedPrecondition, "{mode:?}");
        assert_eq!(e.message(), MSG_PID_NS_MISMATCH, "{mode:?}");
        assert!(proc_gone(read_pid(&pidfile)), "{mode:?}");
        let _ = std::fs::remove_file(&pidfile);
    }
}

/// CRI-2・SEC-5・#4611: sandbox の hostname は `--share-pid` の後に `--hostname <名前>` で渡す。空なら渡さない。
#[test]
fn cri2_sec5_4611_hostname_argument_follows_sandbox_hostname() {
    use fandhe_container_cri::runtime::v1::NamespaceMode;
    let cases = [
        (
            "container",
            NamespaceMode::Container,
            "fandhe-pod-4611",
            "pod-holder --hostname fandhe-pod-4611",
        ),
        (
            "pod",
            NamespaceMode::Pod,
            "fandhe-pod-4611",
            "pod-holder --share-pid --hostname fandhe-pod-4611",
        ),
        ("empty", NamespaceMode::Container, "", "pod-holder"),
    ];
    for (name, mode, hostname, want) in cases {
        let argv = scratch(&format!("argv-host-{name}"));
        let p = sh(&format!("echo \"$*\" >{}; exit 3", argv.display()), 8);
        let mut cfg = config_with_pid(mode);
        cfg.hostname = hostname.to_owned();
        let e = p.spawn(&req(name, &cfg, 5000)).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::FailedPrecondition, "{name}");
        assert_eq!(
            std::fs::read_to_string(&argv).unwrap().trim(),
            want,
            "{name}"
        );
        let _ = std::fs::remove_file(&argv);
    }
}

/// CRI-2・SEC-5・#4611: core の `Hostname` が受けない hostname は保持役を起動する前に固定の文言で拒否する。
#[test]
fn cri2_sec5_4611_invalid_hostname_is_rejected_before_spawn() {
    for (i, hostname) in ["pod_a", "a b", "-a", &"a".repeat(65)]
        .into_iter()
        .enumerate()
    {
        let argv = scratch(&format!("argv-badhost-{i}"));
        let p = sh(&format!("echo \"$*\" >{}; exit 3", argv.display()), 8);
        let mut cfg = config();
        cfg.hostname = hostname.to_owned();
        let e = p.spawn(&req("badhost", &cfg, 5000)).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::InvalidArgument, "{hostname}");
        assert_eq!(e.message(), MSG_INVALID_HOSTNAME, "{hostname}");
        assert!(!argv.exists(), "{hostname}");
    }
}

/// CRI-2・SEC-5・#4611: `pod_hostname` は空を `None`、受ける名前をそのまま、受けない名前を `INVALID_ARGUMENT` にする。
#[test]
fn cri2_sec5_4611_pod_hostname_maps_empty_to_none() {
    assert!(pod_hostname("").unwrap().is_none());
    assert_eq!(
        pod_hostname("fandhe-pod-4611").unwrap().unwrap().as_str(),
        "fandhe-pod-4611"
    );
    let e = pod_hostname("pod_a").unwrap_err();
    assert_eq!(e.code(), ErrorCode::InvalidArgument);
    assert_eq!(e.message(), MSG_INVALID_HOSTNAME);
}

/// CRI-2・SEC-5・#4611: READY の uts の有無は hostname の有無と一致しなければならない。食い違えば固定の文言で失敗し、
/// 子は回収される。
#[test]
fn cri2_sec5_4611_ready_uts_must_match_requested_hostname() {
    let cases = [
        ("fandhe-pod-4611", None),
        ("", Some(NsId { dev: 4, ino: 15 })),
    ];
    for (hostname, uts) in cases {
        let pidfile = scratch("uts-mismatch");
        let script = format!(
            "echo $$ >{}; {}",
            pidfile.display(),
            ready_script_with(None, uts, "exec cat >/dev/null")
        );
        let mut cfg = config();
        cfg.hostname = hostname.to_owned();
        let e = sh(&script, 8).spawn(&req("uts", &cfg, 5000)).unwrap_err();
        assert_eq!(e.code(), CriErrorCode::FailedPrecondition, "{hostname:?}");
        assert_eq!(e.message(), MSG_UTS_MISMATCH, "{hostname:?}");
        assert!(proc_gone(read_pid(&pidfile)), "{hostname:?}");
        let _ = std::fs::remove_file(&pidfile);
    }
}

/// CRI-2・SEC-5・#4611: READY の uts は `/proc/<pid>/ns/uts` の (dev, ino) と一致したときだけ受ける。
#[test]
fn cri2_sec5_4611_uts_identity_must_match_proc() {
    let uts = NsId { dev: 4, ino: 15 };
    check_uts_identity(uts, Some(uts)).unwrap();
    for observed in [
        Some(NsId { dev: 4, ino: 16 }),
        Some(NsId { dev: 5, ino: 15 }),
        None,
    ] {
        let e = check_uts_identity(uts, observed).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.message(), MSG_UTS_MISMATCH);
    }
}

/// CRI-2・SEC-5・#4611: READY の uts は素性にそのまま載り、無ければ載らない。
#[test]
fn cri2_sec5_4611_holder_from_ready_carries_uts() {
    let ns = |i| NsId { dev: 4, ino: i };
    let base = PodHolderReady::new(4242, ns(10), ns(11), ns(12), ns(13), None, SHM).unwrap();
    let none = holder_from_ready(&base, 1).unwrap();
    assert!(none.identity().unwrap().uts().is_none());
    let with = holder_from_ready(&base.with_uts(ns(15)).unwrap(), 1).unwrap();
    let uts = with.identity().unwrap().uts().unwrap();
    assert_eq!((uts.dev, uts.ino), (4, 15));
}

fn req<'a>(
    id: &'a str,
    cfg: &'a fandhe_container_cri::runtime::v1::PodSandboxConfig,
    ready_ms: u64,
) -> PodHolderRequest<'a> {
    PodHolderRequest::new(id, cfg, Duration::from_millis(ready_ms))
}

fn scratch(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("fc-podholder-{}-{name}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn proc_gone(pid: u32) -> bool {
    !Path::new(&format!("/proc/{pid}")).exists()
}

fn read_pid(path: &Path) -> u32 {
    std::fs::read_to_string(path)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// stdin をパイプにした子を表へ入れる。
fn insert_child(p: &ProductionPodHolder, id: &str, script: &str) -> u32 {
    let mut c = Command::new("sh")
        .args(["-c", script])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = c.id();
    let stdin = c.stdin.take();
    let ns = |i| NsId { dev: 4, ino: i };
    let ready = PodHolderReady::new(pid, ns(10), ns(11), ns(12), ns(13), None, SHM).unwrap();
    p.insert_for_test(id, c, stdin, ready);
    pid
}

/// 何も書かない偽: 期限で `Timeout`、子は回収され、表は空に戻る。
#[test]
fn cri2_repair5_silent_holder_times_out_and_is_reaped() {
    let pidfile = scratch("silent");
    let p = sh(&format!("echo $$ >{}; exec cat", pidfile.display()), 8);
    let cfg = config();
    let t = Instant::now();
    let e = p.spawn(&req("s1", &cfg, 1000)).unwrap_err();
    assert_eq!(e.code(), CriErrorCode::Timeout);
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    assert!(proc_gone(read_pid(&pidfile)));
    let table = p.table.lock().unwrap();
    assert_eq!(
        (
            table.entries.len(),
            table.spawning.len(),
            table.orphans.len()
        ),
        (0, 0, 0)
    );
    let _ = std::fs::remove_file(&pidfile);
}

/// READY の前に終わる偽は `FAILED_PRECONDITION`。ERROR フレームはそのコードで失敗する。
#[test]
fn cri2_early_exit_and_error_frame_map_to_codes() {
    let cfg = config();
    let e = sh("exit 3", 8).spawn(&req("s2", &cfg, 5000)).unwrap_err();
    assert_eq!(e.code(), CriErrorCode::FailedPrecondition);

    let frame = octal(PodHolderFrame::error(ErrorCode::PermissionDenied).as_bytes());
    let e = sh(&format!("printf '{frame}'; exec cat >/dev/null"), 8)
        .spawn(&req("s3", &cfg, 5000))
        .unwrap_err();
    assert_eq!(e.code(), CriErrorCode::PermissionDenied);
}

/// READY の pid が子の pid と違えば拒否し、子を SIGKILL して回収する。
#[test]
fn cri2_sec5_ready_pid_mismatch_is_rejected_and_child_reaped() {
    let pidfile = scratch("mismatch");
    let script = format!(
        "echo $$ >{}; {}; exec cat >/dev/null",
        pidfile.display(),
        ready_frame(4242)
    );
    let p = sh(&script, 8);
    let cfg = config();
    let e = p.spawn(&req("s4", &cfg, 5000)).unwrap_err();
    assert_eq!(e.code(), CriErrorCode::FailedPrecondition);
    assert_eq!(e.message(), MSG_PID_MISMATCH);
    assert!(proc_gone(read_pid(&pidfile)));
    assert!(p.table.lock().unwrap().entries.is_empty());
    let _ = std::fs::remove_file(&pidfile);
}

/// bin の検査: 開いた fd に対し、通常ファイルで自分（か root）所有・group/other 書き込み不可・読み取り可だけを通す。
#[test]
fn cri2_plug11_executable_trust_checks() {
    let euid = current_euid().unwrap();
    let path = scratch("trust");
    std::fs::write(&path, b"#!/bin/sh\n").unwrap();
    let set =
        |mode: u32| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    set(0o755);
    assert!(open_trusted_executable(&path, euid).is_ok());
    set(0o775);
    assert_eq!(
        open_trusted_executable(&path, euid).unwrap_err().message(),
        MSG_UNTRUSTED_EXE
    );
    set(0o757);
    assert!(open_trusted_executable(&path, euid).is_err());
    // root は読み取り権限を無視できるため、読めない場合の拒否は非 root のときだけ確かめる。
    set(0o300);
    if euid != 0 {
        assert!(open_trusted_executable(&path, euid).is_err());
    }
    set(0o755);
    assert!(open_trusted_executable(Path::new("/nonexistent/fc-holder"), euid).is_err());
    assert!(open_trusted_executable(Path::new("/"), euid).is_err());
    let _ = std::fs::remove_file(&path);
}

/// bin が FIFO でも open がブロックせず拒否される（writer が居ない FIFO の blocking open は無期限。REPAIR-5）。
#[test]
fn cri2_repair5_fifo_executable_is_rejected_without_blocking() {
    let euid = current_euid().unwrap();
    let path = scratch("fifo");
    let _ = std::fs::remove_file(&path);
    let ok = Command::new("mkfifo")
        .arg(&path)
        .status()
        .unwrap()
        .success();
    assert!(ok);
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let p2 = path.clone();
    std::thread::spawn(move || {
        let _ = tx.send(open_trusted_executable(&p2, euid).map(|_| ()));
    });
    let r = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("open must not block on a FIFO");
    let err = r.unwrap_err();
    assert_eq!(err.code(), ErrorCode::FailedPrecondition);
    assert_eq!(err.message(), MSG_UNTRUSTED_EXE);
    let _ = std::fs::remove_file(&path);
}

/// `sys::O_NONBLOCK` が `None` の組では、FIFO でも通常ファイルでも open より前に固定文言で拒否される
/// （CRI-2・REPAIR-5・MVM-4・#4441）。`Some` の対照として通常ファイルは通る。
#[test]
fn cri2_repair5_mvm4_missing_o_nonblock_is_rejected_before_open() {
    let euid = current_euid().unwrap();
    let fifo = scratch("nonblock-fifo");
    let reg = scratch("nonblock-reg");
    let _ = std::fs::remove_file(&fifo);
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    std::fs::set_permissions(&fifo, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(&reg, b"x").unwrap();
    std::fs::set_permissions(&reg, std::fs::Permissions::from_mode(0o755)).unwrap();
    for path in [fifo.clone(), reg.clone()] {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(open_trusted_executable_with(&path, euid, None).map(|_| ()));
        });
        let err = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("rejection must not block")
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(err.message(), MSG_NONBLOCK_UNSUPPORTED);
    }
    if let Some(flag) = crate::sys::O_NONBLOCK {
        assert!(open_trusted_executable_with(&reg, euid, Some(flag)).is_ok());
    }
    let _ = std::fs::remove_file(&fifo);
    let _ = std::fs::remove_file(&reg);
}

/// 祖先ディレクトリの検査: 全祖先が自分（か root）所有で group/other 書き込み不可のときだけ通す（PLUG-11）。
#[test]
fn cri2_plug11_ancestor_directories_must_not_be_writable_by_others() {
    let euid = current_euid().unwrap();
    let mut dir = std::env::temp_dir();
    dir.push(format!("fc-podholder-anc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let exe = dir.join("sub").join("holder");
    std::fs::write(&exe, b"x").unwrap();
    let set = |p: &Path, mode: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    set(&dir, 0o755);
    set(&dir.join("sub"), 0o755);
    // /tmp 自体が他者書き込み可（sticky）の環境では祖先全体は通らないため、検査対象を自作の部分に限って確かめる。
    let tmp_ok = check_ancestors_trust(&exe, euid).is_ok();
    set(&dir, 0o775);
    assert_eq!(
        check_ancestors_trust(&exe, euid).unwrap_err().message(),
        MSG_UNTRUSTED_EXE
    );
    set(&dir, 0o755);
    set(&dir.join("sub"), 0o757);
    assert!(check_ancestors_trust(&exe, euid).is_err());
    set(&dir.join("sub"), 0o755);
    assert_eq!(check_ancestors_trust(&exe, euid).is_ok(), tmp_ok);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 検証した fd は、パスが差し替わった後でも元の実体を指す（`/proc/self/fd/N` で exec する前提。PLUG-11）。
#[test]
fn cri2_plug11_verified_fd_survives_path_replacement() {
    let euid = current_euid().unwrap();
    let path = scratch("swap");
    std::fs::write(&path, b"original").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    let file = open_trusted_executable(&path, euid).unwrap();
    std::fs::remove_file(&path).unwrap();
    std::fs::write(&path, b"replaced").unwrap();
    let via_fd = std::fs::read(format!("/proc/self/fd/{}", file.as_raw_fd())).unwrap();
    assert_eq!(via_fd, b"original");
    let _ = std::fs::remove_file(&path);
}

/// 回収できなかった子は sandbox ID 付きで保持され、`release` が SIGKILL と回収を再試行して追跡から外す（REPAIR-5・SEC-5）。
#[test]
fn cri2_repair5_orphan_is_kept_by_id_and_reaped_by_release() {
    let p = sh("exit 0", 8);
    let c = Command::new("sleep")
        .arg("30")
        .stdin(Stdio::null())
        .spawn()
        .unwrap();
    let pid = c.id();
    p.table.lock().unwrap().orphans.insert("o1".to_owned(), c);
    // 同じ ID の起動は拒否される（残存する子を見失わない）。
    let cfg = config();
    assert_eq!(
        p.spawn(&req("o1", &cfg, 1000)).unwrap_err().code(),
        CriErrorCode::AlreadyExists
    );
    p.release("o1", Duration::from_secs(2)).unwrap();
    assert!(p.table.lock().unwrap().orphans.is_empty());
    assert!(proc_gone(pid));
    // 冪等。
    p.release("o1", Duration::from_secs(1)).unwrap();
}

/// 起動失敗の `Err` が資源残存の印を運ぶ（回収できなかった子があるときだけ）。
#[test]
fn cri2_repair5_retained_flag_follows_orphan_presence() {
    let p = sh("exit 3", 8);
    let cfg = config();
    let e = p.spawn(&req("r1", &cfg, 1000)).unwrap_err();
    assert!(!e.resource_retained());
}

/// 上限と重複: 上限に達した追跡があれば `RESOURCE_EXHAUSTED`、同じ ID は `ALREADY_EXISTS`。解放後は上限を外れる。
#[test]
fn cri2_repair5_limit_and_duplicate() {
    let p = sh("exit 3", 1);
    insert_child(&p, "a", "cat >/dev/null");
    let cfg = config();
    let e = p.spawn(&req("b", &cfg, 1000)).unwrap_err();
    assert_eq!(e.code(), CriErrorCode::ResourceExhausted);
    assert_eq!(e.message(), MSG_TOO_MANY);
    let e = p.spawn(&req("a", &cfg, 1000)).unwrap_err();
    assert_eq!(e.code(), CriErrorCode::AlreadyExists);
    p.release("a", Duration::from_secs(5)).unwrap();
    // 上限の外れた後は、上限ではなく偽の保持役の失敗（exit 3）で落ちる。
    let e = p.spawn(&req("b", &cfg, 5000)).unwrap_err();
    assert_eq!(e.code(), CriErrorCode::FailedPrecondition);
}

/// 解放: stdin の EOF で終わる子は `Ok` で回収される。stdin を読まない子は期限で SIGKILL されて `Ok`。
#[test]
fn cri2_repair5_release_eof_then_kill() {
    let p = sh("exit 3", 8);
    let eof_pid = insert_child(&p, "eof", "cat >/dev/null");
    let t = Instant::now();
    p.release("eof", Duration::from_secs(5)).unwrap();
    assert!(t.elapsed() < Duration::from_secs(3));
    assert!(proc_gone(eof_pid));

    let deaf_pid = insert_child(&p, "deaf", "exec sleep 600");
    let t = Instant::now();
    p.release("deaf", Duration::from_secs(2)).unwrap();
    assert!(t.elapsed() < Duration::from_secs(4), "{:?}", t.elapsed());
    assert!(proc_gone(deaf_pid));
    assert!(p.liveness("deaf").is_err());

    // 未知の ID の解放は冪等で `Ok`。
    p.release("unknown", Duration::from_millis(100)).unwrap();
}

/// 生存の判定は回収しない: 終了済みの子は `Exited` で、その後も `/proc/<pid>` が残る。未知の ID は `NOT_FOUND`。
#[test]
fn cri2_sec5_liveness_does_not_reap() {
    let p = sh("exit 3", 8);
    let pid = insert_child(&p, "done", "exit 0");
    let mut seen = false;
    for _ in 0..500 {
        if p.liveness("done").unwrap() == PodHolderLiveness::Exited {
            seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(seen);
    assert_eq!(p.liveness("done").unwrap(), PodHolderLiveness::Exited);
    assert!(!proc_gone(pid));
    p.release("done", Duration::from_secs(2)).unwrap();
    assert!(proc_gone(pid));

    insert_child(&p, "live", "cat >/dev/null");
    assert_eq!(p.liveness("live").unwrap(), PodHolderLiveness::Alive);
    assert_eq!(
        p.liveness("nope").unwrap_err().code(),
        CriErrorCode::NotFound
    );
    p.release("live", Duration::from_secs(2)).unwrap();
}

/// REPAIR-5: cri が渡す期限（`PLUGIN_RUNTIME_TIMEOUT`）から回収分を引いても、保持役の READY の契約上の上限に足りる。
#[test]
fn repair5_pod_holder_ready_budget_covers_holder_waits() {
    assert!(crate::adapter::PLUGIN_RUNTIME_TIMEOUT - POD_HOLDER_KILL_REAP_WAIT >= READY_TIMEOUT);
}

/// SEC-5・CRI-2・#5206: uid（real・effective・saved・fs）のどの位置が単独で 0 でも、`rootful_guard` は start の判定
/// （`privilege_for_status`）と同じ `PERMISSION_DENIED`・`ROOTFUL_REFUSED_MESSAGE` を返し、保持役の注入も止める。
#[test]
fn sec5_5206_rootful_guard_refuses_any_uid_zero_like_start() {
    let status = |uid: &str| {
        format!(
            "Name:\tx\nUid:\t{uid}\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\nNoNewPrivs:\t0\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
        )
    };
    let p = ProductionPodHolder::production();
    for uid in [
        "0\t1000\t1000\t1000",
        "1000\t0\t1000\t1000",
        "1000\t1000\t0\t1000",
        "1000\t1000\t1000\t0",
    ] {
        let text = status(uid);
        let e = p
            .rootful_guard_with(|| euid_from_status(&text))
            .expect_err(uid);
        assert_eq!(e.code(), ErrorCode::PermissionDenied, "{uid}");
        assert_eq!(
            e.message(),
            fandhe_container_core::oci_runtime::ROOTFUL_REFUSED_MESSAGE,
            "{uid}"
        );
        assert!(!should_inject_pod_holder(euid_from_status(&text)), "{uid}");
    }
    let text = status("1000\t1000\t1000\t1000");
    assert_eq!(euid_from_status(&text), Ok(1000));
    assert_eq!(p.rootful_guard_with(|| euid_from_status(&text)), Ok(()));
}

/// CRI-2: 注入は実効 uid が 0 と確定したときだけ止める。
#[test]
fn cri2_inject_decision() {
    assert!(!should_inject_pod_holder::<()>(Ok(0)));
    assert!(should_inject_pod_holder::<()>(Ok(1000)));
    assert!(should_inject_pod_holder(Err(())));
}
// ---- #4483: READY の保存と ns の fd を開く口（SEC-5・SEC-1・REPAIR-5・PLUG-11） ----

/// 偽の proc root の 1 pod 分の素材。`stage` の通常ファイルの (dev, ino) を READY の NsId にし、spawn 後に
/// `<root>/<pid>/ns/` へ rename（inode は保たれる）で置く。
struct Staged {
    stage: PathBuf,
    user: NsId,
    ipc: NsId,
    net: NsId,
    mnt: NsId,
}

fn nsid_of(path: &Path) -> NsId {
    let m = std::fs::metadata(path).unwrap();
    NsId {
        dev: m.dev(),
        ino: m.ino(),
    }
}

impl Staged {
    fn new(dir: &Path, tag: &str) -> Self {
        let stage = dir.join(format!("stage-{tag}"));
        std::fs::create_dir_all(&stage).unwrap();
        for n in ["user", "ipc", "net", "mnt"] {
            std::fs::write(stage.join(n), tag).unwrap();
        }
        Self {
            user: nsid_of(&stage.join("user")),
            ipc: nsid_of(&stage.join("ipc")),
            net: nsid_of(&stage.join("net")),
            mnt: nsid_of(&stage.join("mnt")),
            stage,
        }
    }

    /// 自分の pid を READY に入れる偽の保持役（`$$` を欄 A に出し、`tail` の後に stdin の EOF まで生きる）。
    fn script(&self, tail: &str) -> String {
        let f = PodHolderFrame::ready(
            &PodHolderReady::new(1, self.user, self.ipc, self.net, self.mnt, None, SHM).unwrap(),
        );
        let b = f.as_bytes();
        let (head, rest) = (octal(&b[..8]), octal(&b[16..]));
        format!(
            "printf '{head}'; p=$$; i=0; while [ $i -lt 8 ]; do printf \"\\\\$(printf '%03o' $(( (p >> (i*8)) & 255 )))\"; i=$((i+1)); done; printf '{rest}'; {tail}"
        )
    }

    fn provider(&self, tail: &str) -> ProductionPodHolder {
        sh(&self.script(tail), 8)
    }

    /// spawn 後の pid の ns ディレクトリへ stage を置く。
    fn place(&self, root: &Path, pid: u32) {
        let ns = root.join(pid.to_string()).join("ns");
        std::fs::create_dir_all(&ns).unwrap();
        for n in ["user", "ipc", "net", "mnt"] {
            std::fs::rename(self.stage.join(n), ns.join(n)).unwrap();
        }
    }
}

fn spawn_at(p: &ProductionPodHolder, id: &str) -> u32 {
    let cfg = config();
    p.spawn(&req(id, &cfg, 5000)).unwrap().pid().get()
}

fn fd_id(fd: BorrowedFd<'_>) -> NsId {
    let f = File::from(fd.try_clone_to_owned().unwrap());
    let m = f.metadata().unwrap();
    NsId {
        dev: m.dev(),
        ino: m.ino(),
    }
}

fn unavail(e: &TraitError, msg: &str) {
    assert_eq!(e.code(), ErrorCode::Unavailable);
    assert_eq!(e.message(), msg);
}

/// 固定プログラムの保持役 2 つで、pod A と pod B の fd を取り違えない（受け入れ基準。SEC-5・SEC-1・#4483）。
#[test]
fn sec5_sec1_4483_two_fixed_holders_open_their_own_namespaces() {
    let root = scratch("4483-two");
    std::fs::create_dir_all(&root).unwrap();
    let (a, b) = (Staged::new(&root, "a"), Staged::new(&root, "b"));
    let (pa, pb) = (
        a.provider("exec cat >/dev/null"),
        b.provider("exec cat >/dev/null"),
    );
    let (ida, idb) = (spawn_at(&pa, "a"), spawn_at(&pb, "b"));
    a.place(&root, ida);
    b.place(&root, idb);
    assert_ne!(a.net, b.net);
    let fa = pa.open_pod_namespaces_at("a", &root).unwrap();
    assert_eq!((fa.user_id(), fa.net_id()), (a.user, a.net));
    assert_eq!((fd_id(fa.user()), fd_id(fa.net())), (a.user, a.net));
    let fb = pb.open_pod_namespaces_at("b", &root).unwrap();
    assert_eq!((fd_id(fb.user()), fd_id(fb.net())), (b.user, b.net));
    let (u, n) = fb.into_fds();
    assert_eq!(fd_id(u.as_fd()), b.user);
    assert_eq!(fd_id(n.as_fd()), b.net);
    pa.release("a", Duration::from_secs(2)).unwrap();
    pb.release("b", Duration::from_secs(2)).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

/// 別 pod の実体へ差し替えられた ns は (dev, ino) の不一致で拒否する。
#[test]
fn sec5_sec1_4483_swapped_namespace_is_rejected() {
    let root = scratch("4483-swap");
    std::fs::create_dir_all(&root).unwrap();
    let (a, b) = (Staged::new(&root, "a"), Staged::new(&root, "b"));
    let p = a.provider("exec cat >/dev/null");
    let pid = spawn_at(&p, "a");
    a.place(&root, pid);
    let ns = root.join(pid.to_string()).join("ns");
    std::fs::rename(b.stage.join("net"), ns.join("net")).unwrap();
    unavail(
        &p.open_pod_namespaces_at("a", &root).unwrap_err(),
        MSG_NS_IDENTITY_MISMATCH,
    );
    std::fs::rename(b.stage.join("user"), ns.join("user")).unwrap();
    unavail(
        &p.open_pod_namespaces_at("a", &root).unwrap_err(),
        MSG_NS_IDENTITY_MISMATCH,
    );
    p.release("a", Duration::from_secs(2)).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

/// ns のファイルが無ければ open の失敗で fail-closed。
#[test]
fn sec5_4483_missing_namespace_file_fails_closed() {
    let root = scratch("4483-missing");
    std::fs::create_dir_all(&root).unwrap();
    let a = Staged::new(&root, "a");
    let p = a.provider("exec cat >/dev/null");
    let pid = spawn_at(&p, "a");
    a.place(&root, pid);
    std::fs::remove_file(root.join(pid.to_string()).join("ns").join("net")).unwrap();
    unavail(
        &p.open_pod_namespaces_at("a", &root).unwrap_err(),
        MSG_NS_OPEN_FAILED,
    );
    p.release("a", Duration::from_secs(2)).unwrap();
    let _ = std::fs::remove_dir_all(&root);
}

/// 終了済みの保持役は、ファイルが残っていても拒否し、回収はしない（REPAIR-5・SEC-5）。
#[test]
fn sec5_repair5_4483_exited_holder_is_rejected_without_reaping() {
    let root = scratch("4483-exited");
    std::fs::create_dir_all(&root).unwrap();
    let a = Staged::new(&root, "a");
    let p = a.provider("exit 0");
    let pid = spawn_at(&p, "a");
    a.place(&root, pid);
    let mut seen = false;
    for _ in 0..500 {
        if p.liveness("a").unwrap() == PodHolderLiveness::Exited {
            seen = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(seen);
    unavail(
        &p.open_pod_namespaces_at("a", &root).unwrap_err(),
        MSG_NS_HOLDER_UNAVAILABLE,
    );
    assert!(!proc_gone(pid));
    p.release("a", Duration::from_secs(2)).unwrap();
    assert!(proc_gone(pid));
    let _ = std::fs::remove_dir_all(&root);
}

/// 未知・release 済み・解放中・orphans だけにある ID は不在扱い。
#[test]
fn sec5_4483_unknown_released_and_releasing_ids_fail_closed() {
    let root = scratch("4483-absent");
    std::fs::create_dir_all(&root).unwrap();
    let a = Staged::new(&root, "a");
    let p = a.provider("exec cat >/dev/null");
    unavail(
        &p.open_pod_namespaces_at("nope", &root).unwrap_err(),
        MSG_NS_HOLDER_UNAVAILABLE,
    );
    let pid = spawn_at(&p, "a");
    a.place(&root, pid);
    assert!(p.open_pod_namespaces_at("a", &root).is_ok());
    // 解放中（stdin を take 済み）を再現する。
    let taken = p
        .table
        .lock()
        .unwrap()
        .entries
        .get_mut("a")
        .unwrap()
        .stdin
        .take();
    drop(taken);
    unavail(
        &p.open_pod_namespaces_at("a", &root).unwrap_err(),
        MSG_NS_HOLDER_UNAVAILABLE,
    );
    p.release("a", Duration::from_secs(2)).unwrap();
    unavail(
        &p.open_pod_namespaces_at("a", &root).unwrap_err(),
        MSG_NS_HOLDER_UNAVAILABLE,
    );
    let orphan = Command::new("sh")
        .args(["-c", "exec sleep 600"])
        .spawn()
        .unwrap();
    p.table.lock().unwrap().orphans.insert("o".into(), orphan);
    unavail(
        &p.open_pod_namespaces_at("o", &root).unwrap_err(),
        MSG_NS_HOLDER_UNAVAILABLE,
    );
    let _ = p.release("o", Duration::from_secs(2));
    let _ = std::fs::remove_dir_all(&root);
}

/// 実 `/proc` の公開口: 自プロセスの ns の素性を READY に入れた偽の保持役（unshare しない子）で成功し、
/// 偽の NsId では不一致になる。
#[test]
fn sec5_4483_real_proc_open_matches_recorded_identity() {
    let own = |n: &str| nsid_of(Path::new(&format!("/proc/self/ns/{n}")));
    let (user, ipc, net, mnt) = (own("user"), own("ipc"), own("net"), own("mnt"));
    let st = Staged {
        stage: PathBuf::new(),
        user,
        ipc,
        net,
        mnt,
    };
    let p = st.provider("exec cat >/dev/null");
    spawn_at(&p, "x");
    let f = p.open_pod_namespaces("x").unwrap();
    assert_eq!((f.user_id(), f.net_id()), (user, net));
    assert_eq!((fd_id(f.user()), fd_id(f.net())), (user, net));
    p.release("x", Duration::from_secs(2)).unwrap();

    let q = sh("exec cat >/dev/null", 8);
    insert_child(&q, "fake", "exec cat >/dev/null");
    unavail(
        &q.open_pod_namespaces("fake").unwrap_err(),
        MSG_NS_IDENTITY_MISMATCH,
    );
    q.release("fake", Duration::from_secs(2)).unwrap();
}

/// supervisor の bin の解決の共通口: 隣の固定名・0755 で成功し、0775・不在・親なしは拒否する（PLUG-11・#4483）。
#[test]
fn plug11_4483_supervisor_beside_resolution_is_shared() {
    let euid = current_euid().unwrap();
    let dir = scratch("4483-beside");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let exe = dir.join("plugin");
    let sup = holder_executable_beside(&exe).unwrap();
    assert_eq!(
        open_supervisor_beside_at(&exe, euid)
            .err()
            .map(|e| e.code()),
        Some(ErrorCode::FailedPrecondition)
    );
    std::fs::write(&sup, b"#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&sup, std::fs::Permissions::from_mode(0o755)).unwrap();
    // 祖先（temp_dir）が検査を通らない環境では成功を要求しない（環境依存の部分だけを分ける）。
    let tmp_ok = check_ancestors_trust(&sup, euid).is_ok();
    let r = open_supervisor_beside_at(&exe, euid);
    assert_eq!(r.is_ok(), tmp_ok);
    if let Ok(v) = r {
        let prog = v.command().get_program().to_string_lossy().into_owned();
        assert!(prog.starts_with("/proc/self/fd/"), "{prog}");
    }
    std::fs::set_permissions(&sup, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert_eq!(
        open_supervisor_beside_at(&exe, euid)
            .err()
            .map(|e| e.message().to_owned()),
        Some(MSG_UNTRUSTED_EXE.to_owned())
    );
    assert_eq!(
        open_supervisor_beside_at(Path::new("plugin"), euid)
            .err()
            .map(|e| e.message().to_owned()),
        Some(MSG_UNRESOLVED_EXE.to_owned())
    );
    let _ = std::fs::remove_dir_all(&dir);
}
// ---- #2940: 素性の収集と再採用した記録の観測（R11・CRI-2・SEC-5） ----

/// READY と starttime から作る素性は、具体値のまま `PodHolder` に載る。
#[test]
fn cri2_sec5_2940_holder_from_ready_carries_exact_identity() {
    let ns = |i| NsId { dev: 4, ino: i };
    let ready = PodHolderReady::new(4242, ns(10), ns(11), ns(12), ns(13), None, SHM).unwrap();
    let holder = holder_from_ready(&ready, 123456).unwrap();
    let id = holder.identity().unwrap();
    assert_eq!(holder.pid().get(), 4242);
    assert_eq!(id.pid().get(), 4242);
    assert_eq!(id.start_time_ticks(), 123456);
    assert_eq!((id.user().dev, id.user().ino), (4, 10));
    assert_eq!((id.ipc().dev, id.ipc().ino), (4, 11));
    assert_eq!((id.net().dev, id.net().ino), (4, 12));
    // #4823: READY の shm（tmpfs のルート）がそのまま素性に載る。
    assert_eq!((id.shm().dev, id.shm().ino), (48, 2));
}

/// CRI-2・SEC-1・#4823: READY の shm の dev が自分の `/dev/shm` と同じなら拒否し、stat できないときも拒否する。
#[test]
fn cri2_sec1_4823_ready_shm_must_not_be_the_host_tmpfs() {
    let shm = NsId { dev: 48, ino: 2 };
    check_shm_is_private(shm, Some(49)).unwrap();
    for own in [Some(48), None] {
        let e = check_shm_is_private(shm, own).unwrap_err();
        assert_eq!(e.code(), ErrorCode::FailedPrecondition);
        assert_eq!(e.message(), MSG_SHM_IS_HOST);
    }
}

/// ns の照合が無効な試験用の構成は素性を持たない（記録では `holder=-`）。
#[test]
fn cri2_sec5_2940_unverified_fixed_holder_has_no_identity() {
    let dir = std::env::temp_dir().join(format!("fc-podholder-2940-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let staged = Staged::new(&dir, "a");
    let p = staged.provider("cat >/dev/null");
    let cfg = config();
    let holder = p.spawn(&req("x", &cfg, 5000)).unwrap();
    assert!(holder.identity().is_none());
    p.release("x", Duration::from_secs(2)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

/// 観測は `/proc/<pid>/stat` の starttime（22 番目）を返し、回収済みの pid は `Absent`。表は見ず、回収もしない。
#[test]
fn cri2_sec5_2940_observe_process_start_reports_starttime_then_absent() {
    let p = sh("exit 3", 8);
    let pid = insert_child(&p, "live", "cat >/dev/null");
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let after_comm = &stat[stat.rfind(')').unwrap() + 1..];
    let want: u64 = after_comm
        .split_whitespace()
        .nth(19)
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(
        p.observe_process_start(pid).unwrap(),
        ProcessStartObservation::Present {
            start_time_ticks: want
        }
    );
    // 観測は子を回収しない（release が回収するまで /proc/<pid> が残る）。
    assert!(!proc_gone(pid));
    p.release("live", Duration::from_secs(2)).unwrap();
    assert!(proc_gone(pid));
    assert_eq!(
        p.observe_process_start(pid).unwrap(),
        ProcessStartObservation::Absent
    );
}

/// SEC-5・CRI-2・#2241(#4709): 本番の provider は uid 0 を `PermissionDenied`・固定文言で恒久拒否し、非 root は通し、
/// 取得失敗は `FailedPrecondition`。euid を注入して 3 通りを固定値で通す。固定 program の provider は euid に依らず検査しない。
#[test]
fn sec5_4709_rootful_guard_refuses_uid_zero_with_permission_denied() {
    let p = ProductionPodHolder::production();
    let e = p.rootful_guard_with(|| Ok(0)).expect_err("uid 0");
    assert_eq!(e.code(), ErrorCode::PermissionDenied);
    assert_eq!(
        e.message(),
        "the rootful privilege model is permanently refused by policy (SEC-5)"
    );
    assert_eq!(p.rootful_guard_with(|| Ok(1000)), Ok(()));
    let e = p.rootful_guard_with(|| Err(())).expect_err("unreadable");
    assert_eq!(e.code(), ErrorCode::FailedPrecondition);
    assert_eq!(
        e.message(),
        "cannot determine the plugin process credentials"
    );
    assert_eq!(sh("true", 1).rootful_guard_with(|| Ok(0)), Ok(()));
}

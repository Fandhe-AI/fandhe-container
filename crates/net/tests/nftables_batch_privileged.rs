//! nf_tables バッチ（`NEWTABLE` / `NEWCHAIN` / `DELTABLE`）の実機前提結合試験（NET-11・TASK-137.4・#307・MS-8）。
//!
//! `NetlinkNetfilterSocket::send_batch` で、隔離 netns の中にテーブル・regular chain・nat base chain を
//! 作って消す往復と、失敗バッチが all-or-nothing（何も適用されない）であることを実カーネルで照合する。
//! `chain_info`（GETCHAIN の成功経路。NET-10・TASK-148.1）で base chain の policy を読み取れることも照合する。
//! 版番号つきの投入と空のまとまりが、古い版番号では断られて何も適用しないことも照合する（NET-3・SEC-1・#3191）。
//! 成功時の同期点（`NFT_MSG_GETGEN` → `NEWGEN` → errno 0 の ACK。#306 で実機未確認だった経路）の確認も兼ねる。
//!
//! `CAP_NET_ADMIN` が必要なため既定のテスト集合から `#[ignore]` で分離する（ci.md「実機前提テスト」。
//! 既定集合の網羅は root を要さない `nftables_batch_socket` が担う）。host の ruleset を変更しないよう、
//! 自プロセスの netns が親プロセスの netns と異なる隔離 netns でなければ panic で拒否する（fail-closed）。
//! 実行方法・必要環境は AGENTS.md「実機前提テスト」節を参照。Linux のみ。

#![cfg(target_os = "linux")]

use std::process::Command;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::nftables_batch::{
    BaseChain, ChainCreate, ChainType, NF_IP_PRI_NAT_SRC, NetlinkNetfilterSocket, NfInetHook,
    NftBatch, NftBatchAck, NftBatchError, NftBatchOutcome, NftBatchPosition, NftFamily,
    NftGenerationError, NftName, TableCreate, TableDelete,
};
use fandhe_container_net::nftables_rules::{NftRuleExprs, RuleCreate, RuleDump};

/// 待ちの期限（REPAIR-5）。`FANDHE_CONTAINER_TEST_TIMEOUT_SECS`（1〜600、既定 10 秒）で上書きできる。
fn timeout() -> Duration {
    let secs = std::env::var("FANDHE_CONTAINER_TEST_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|s| (1..=600).contains(s))
        .unwrap_or(10);
    Duration::from_secs(secs)
}

/// 自プロセスと親プロセスの network namespace が別物であることを検証する（fail-closed）。
///
/// `unshare -n <exe>` は unshare 自身が exec で置き換わるため、親は host netns のシェル等になる。
/// 素の `cargo test -- --ignored` では親が cargo（host netns）になり、ここで拒否される。
/// 同じ netns で並列に走る試験が版番号を進め合わないよう、返した guard を持つ間はほかの試験を待たせる。
fn assert_isolated_from_parent_netns() -> MutexGuard<'static, ()> {
    static SERIAL: Mutex<()> = Mutex::new(());
    let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let own = std::fs::read_link("/proc/self/ns/net").expect("read own netns link");
    let parent_path = format!("/proc/{}/ns/net", std::os::unix::process::parent_id());
    let parent = std::fs::read_link(&parent_path)
        .unwrap_or_else(|e| panic!("refusing to run: cannot read parent netns {parent_path}: {e}"));
    assert_ne!(
        own, parent,
        "refusing to run: same network namespace as the parent process; run under `unshare -n` so the host ruleset is not modified"
    );
    serial
}

fn unique_name(tag: &str) -> NftName {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    NftName::new(&format!("fandhe-it-{tag}-{}-{nanos}", std::process::id())).expect("name")
}

fn name(s: &str) -> NftName {
    NftName::new(s).expect("name")
}

/// バッチを送り、期限内に戻ったことも確認する（REPAIR-5）。
fn send(
    socket: &NetlinkNetfilterSocket,
    fill: impl FnOnce(&mut NftBatch) -> Result<(), NetError>,
) -> Result<NftBatchAck, NftBatchError> {
    let limit = timeout();
    let started = Instant::now();
    let result = socket.send_batch(limit, fill);
    assert!(started.elapsed() < limit, "batch exceeded {limit:?}");
    result
}

/// 失敗が 1 件だけで、位置・errno・code が期待どおりであることを照合する。
fn assert_single_failure(err: &NftBatchError, index: usize, errno: i32, code: NetErrorCode) {
    // nfnetlink が使えない環境は弱めずに失敗させる（ci.md）。
    assert_ne!(err.code(), NetErrorCode::Unimplemented, "{err}");
    assert_eq!(err.outcome(), NftBatchOutcome::Aborted, "{err}");
    assert_eq!(err.failures().len(), 1, "{err}");
    let f = err.failures().first().copied().expect("one failure");
    assert_eq!(f.position(), NftBatchPosition::Body { index }, "{err}");
    assert_eq!(f.errno(), errno, "{err}");
    assert_eq!(f.code(), code, "{err}");
    assert_eq!(err.code(), code, "{err}");
}

/// テスト途中で失敗しても作ったテーブルを消す（ベストエフォート。隔離 netns なので host には影響しない）。
struct Cleanup<'a> {
    socket: &'a NetlinkNetfilterSocket,
    table: NftName,
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        let del = TableDelete::new(NftFamily::Inet, self.table.clone());
        let _ = self
            .socket
            .send_batch(timeout(), |b| b.push_with(|seq| del.build(seq)).map(|_| ()));
    }
}

/// NET-11・TASK-137.4: テーブル・regular chain・nat base chain の作成と削除が往復できる。
#[test]
#[ignore = "requires CAP_NET_ADMIN inside an isolated network namespace (e.g. unshare -n as root); NET-11"]
fn net11_table_chain_create_delete_roundtrip_in_isolated_netns() {
    let _serial = assert_isolated_from_parent_netns();
    let socket = NetlinkNetfilterSocket::open().expect("open NETLINK_NETFILTER");
    let t = unique_name("rt");
    let _cleanup = Cleanup {
        socket: &socket,
        table: t.clone(),
    };

    // 作成: 同期点（GETGEN → NEWGEN → ACK）を含めて成功する。
    let create_table = TableCreate::new(NftFamily::Inet, t.clone()).exclusive();
    let regular = ChainCreate::regular(NftFamily::Inet, t.clone(), name("fwd"));
    let base = ChainCreate::base(
        NftFamily::Inet,
        t.clone(),
        name("postrouting"),
        BaseChain {
            chain_type: ChainType::Nat,
            hook: NfInetHook::PostRouting,
            priority: NF_IP_PRI_NAT_SRC,
        },
    )
    .expect("base chain");
    let ack = send(&socket, |b| {
        b.push_with(|seq| create_table.build(seq))?;
        b.push_with(|seq| regular.build(seq))?;
        b.push_with(|seq| base.build(seq))?;
        Ok(())
    })
    .expect("create table and chains");
    let seqs = ack.body_seqs();
    assert_eq!(seqs.len(), 3);
    assert!(ack.begin_seq() < seqs[0], "begin before body");
    assert!(seqs[0] < seqs[1] && seqs[1] < seqs[2], "body order");
    assert!(seqs[2] < ack.end_seq(), "body before end");

    // 作成の確認: EXCL の再作成は EEXIST（17）。
    let err = send(&socket, |b| {
        b.push_with(|seq| create_table.build(seq)).map(|_| ())
    })
    .expect_err("table already exists");
    assert_single_failure(&err, 0, 17, NetErrorCode::AlreadyExists);

    // 削除（DELTABLE は配下の chain もまとめて消す）。
    let del = TableDelete::new(NftFamily::Inet, t.clone());
    send(&socket, |b| b.push_with(|seq| del.build(seq)).map(|_| ())).expect("delete table");

    // 削除の確認: 再削除は ENOENT（2）。
    let err = send(&socket, |b| b.push_with(|seq| del.build(seq)).map(|_| ()))
        .expect_err("table already deleted");
    assert_single_failure(&err, 0, 2, NetErrorCode::NotFound);
}

/// NET-11・TASK-137.4: 途中で失敗したバッチは何も適用されない（all-or-nothing）。
#[test]
#[ignore = "requires CAP_NET_ADMIN inside an isolated network namespace (e.g. unshare -n as root); NET-11"]
fn net11_failed_batch_is_all_or_nothing_in_isolated_netns() {
    let _serial = assert_isolated_from_parent_netns();
    let socket = NetlinkNetfilterSocket::open().expect("open NETLINK_NETFILTER");
    let t = unique_name("aon");
    let _cleanup = Cleanup {
        socket: &socket,
        table: t.clone(),
    };

    // 1 件目は有効、2 件目は存在しないテーブルへの chain 作成で失敗する。
    let create_table = TableCreate::new(NftFamily::Inet, t.clone()).exclusive();
    let orphan = ChainCreate::regular(NftFamily::Inet, unique_name("missing"), name("c"));
    let err = send(&socket, |b| {
        b.push_with(|seq| create_table.build(seq))?;
        b.push_with(|seq| orphan.build(seq))?;
        Ok(())
    })
    .expect_err("second message must fail");
    assert_single_failure(&err, 1, 2, NetErrorCode::NotFound);

    // 1 件目も適用されていない: 削除は ENOENT になる。
    let del = TableDelete::new(NftFamily::Inet, t.clone());
    let err = send(&socket, |b| b.push_with(|seq| del.build(seq)).map(|_| ()))
        .expect_err("table must not exist");
    assert_single_failure(&err, 0, 2, NetErrorCode::NotFound);
}

/// NET-10・TASK-148.1: 実在する base chain の GETCHAIN が NEWCHAIN を返し、policy を読み取れる。
///
/// `ChainCreate` は policy 属性を載せないため、カーネルの既定（`NF_ACCEPT`）が返ることを具体値で照合する。
/// 存在しないチェインの照会は `NotFound` になる（`nftables_batch_socket` の非特権試験は権限なしでも通るため、
/// 成功経路の実カーネル往復はここで担う）。
#[test]
#[ignore = "requires CAP_NET_ADMIN inside an isolated network namespace (e.g. unshare -n as root); NET-10, TASK-148.1"]
fn net10_chain_info_reads_policy_of_base_chain_in_isolated_netns() {
    use fandhe_container_net::nftables_batch::{
        ChainGet, ChainPolicy, ChainType, NF_IP_PRI_FILTER,
    };

    let _serial = assert_isolated_from_parent_netns();
    let socket = NetlinkNetfilterSocket::open().expect("open NETLINK_NETFILTER");
    let t = unique_name("ci");
    let _cleanup = Cleanup {
        socket: &socket,
        table: t.clone(),
    };

    let create_table = TableCreate::new(NftFamily::Inet, t.clone()).exclusive();
    let forward = ChainCreate::base(
        NftFamily::Inet,
        t.clone(),
        name("forward"),
        BaseChain {
            chain_type: ChainType::Filter,
            hook: NfInetHook::Forward,
            priority: NF_IP_PRI_FILTER,
        },
    )
    .expect("base chain");
    send(&socket, |b| {
        b.push_with(|seq| create_table.build(seq))?;
        b.push_with(|seq| forward.build(seq))?;
        Ok(())
    })
    .expect("create table and base chain");

    let started = Instant::now();
    let limit = timeout();
    let info = socket
        .chain_info(
            &ChainGet::new(NftFamily::Inet, t.clone(), name("forward")),
            limit,
        )
        .expect("GETCHAIN of an existing base chain");
    assert!(started.elapsed() < limit);
    assert_eq!(info.policy(), Some(ChainPolicy::Accept));
    assert_eq!(info.hook(), Some(NfInetHook::Forward.value()));

    // 存在しないチェインは NotFound（テーブルはあるがチェインが無い）。
    let err = socket
        .chain_info(
            &ChainGet::new(NftFamily::Inet, t.clone(), name("missing")),
            limit,
        )
        .expect_err("missing chain");
    assert_eq!(err.code(), NetErrorCode::NotFound, "{err}");
}

/// NET-3・NET-11・SEC-1・#3191: 古い版番号の投入は `Changed` でルールが 1 つも入らず、今の版番号なら入る。
/// 空のまとまりも同じ版で判定され、版は進まない。別の netns の更新でも版は動かない。
#[test]
#[ignore = "requires CAP_NET_ADMIN inside an isolated network namespace (e.g. unshare -n as root); NET-3, NET-11"]
fn net3_3191_stale_generation_is_rejected_by_kernel() {
    let _serial = assert_isolated_from_parent_netns();
    let limit = timeout();
    let socket = NetlinkNetfilterSocket::open().expect("open NETLINK_NETFILTER");
    let (first, second) = (unique_name("gen-a"), unique_name("gen-b"));
    let _cleanup = [&first, &second].map(|t| Cleanup {
        socket: &socket,
        table: t.clone(),
    });
    // テーブル・チェイン・ルール 1 件を 1 バッチで入れる。
    let install = |b: &mut NftBatch, t: &NftName| {
        let (f, c) = (NftFamily::Inet, name("c"));
        b.push_with(|seq| TableCreate::new(f, t.clone()).build(seq))?;
        b.push_with(|seq| ChainCreate::regular(f, t.clone(), c.clone()).build(seq))?;
        let rule = RuleCreate::new(f, t.clone(), c.clone(), NftRuleExprs::new());
        b.push_with(|seq| rule.build(seq)).map(|_| ())
    };
    let rules = |t: &NftName| {
        let req = RuleDump::new(NftFamily::Inet, t.clone());
        socket.dump_rules(&req, limit).expect("dump rules").len()
    };

    let stale = socket.generation(limit).expect("generation");
    socket
        .send_batch_at(stale, limit, |b| install(b, &first))
        .expect("install at the current generation");
    let current = socket.generation(limit).expect("generation");
    assert_ne!(current, stale);

    let got = socket.send_batch_at(stale, limit, |b| install(b, &second));
    assert_eq!(got.map(|_| ()), Err(NftGenerationError::Changed));
    assert_eq!((rules(&first), rules(&second)), (1, 0));
    assert_eq!(
        socket.sync_generation(stale, limit),
        Err(NftGenerationError::Changed)
    );
    assert_eq!(socket.sync_generation(current, limit), Ok(()));

    // 空のまとまりは専用の入口でだけ送れる。
    match socket.send_batch_at(current, limit, |_| Ok(())) {
        Err(NftGenerationError::Batch(e)) => {
            assert_eq!(e.code(), NetErrorCode::InvalidArgument, "{e}");
            assert_eq!(e.outcome(), NftBatchOutcome::NotSent, "{e}");
        }
        other => panic!("empty batch must be refused: {other:?}"),
    }

    // 別の netns で、テーブルの作成・削除の試験を別プロセスとして走らせる。
    // 期限を過ぎたら、`timeout` が自分と子孫のプロセスグループを SIGKILL で止め、試験は失敗する（REPAIR-5）。
    // SIGTERM では、それを無視する孫が残って出力の読み取りも終わらない。
    let other = Command::new("timeout")
        .args(["-s", "KILL", &limit.as_secs().to_string()])
        .args(["unshare", "-n"])
        .arg(std::env::current_exe().expect("current exe"))
        .args(["--ignored", "--exact"])
        .arg("net11_table_chain_create_delete_roundtrip_in_isolated_netns")
        .output()
        .expect("run unshare");
    let stdout = String::from_utf8_lossy(&other.stdout);
    assert!(
        other.status.success() && stdout.contains("1 passed"),
        "{other:?}"
    );
    assert_eq!(socket.generation(limit).expect("generation"), current);

    socket
        .send_batch_at(current, limit, |b| install(b, &second))
        .expect("install at the unchanged generation");
    assert_eq!(rules(&second), 1);
}

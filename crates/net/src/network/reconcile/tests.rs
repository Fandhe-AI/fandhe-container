//! `network::reconcile` の単体試験（root 不要。カーネル操作は fake。NET-1・NET-7・REPAIR-4・#3346）。

use std::cell::{Cell, RefCell};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use super::*;
use crate::network::recorded::{RecordedError, create_recorded_with};
use crate::network::{NetworkName, PortProtocol, PortPublish, PublishedListeners};
use crate::network_store::{
    MemberIntent, MemberRecord, NetworkDefinition, NetworkStore, RecordedPublish, SyncFault,
    fail_syncs_of_for_test,
};
use crate::nftables_rules::NftRuleHandle;

mod claimed;
mod pending;
mod pending_privileged;
mod pending_rules;
mod rebooted;
mod source_guard;

const TOKEN: &str = "fandhe-net:web:1:0:0";
const OTHER_TOKEN: &str = "fandhe-net:web:9:9:9";
const NETNS_DIR: &str = "/run/fc-test-ns";
/// 意図記録に控える置き場の識別子（fake の現在の置き場も既定で同じ）。
const DIR_ID: (u64, u64) = (7, 11);

struct Tmp(PathBuf);
impl Tmp {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "fc-netreconcile-{}-{}-{tag}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir(&p).unwrap();
        std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        Tmp(p)
    }
}
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn pfx(a: [u8; 4], len: u8) -> crate::netlink_route::IpPrefix {
    crate::netlink_route::IpPrefix::new(IpAddr::V4(Ipv4Addr::from(a)), len).unwrap()
}
fn name() -> NetworkName {
    NetworkName::new("web").unwrap()
}
fn setup(t: &Tmp) -> NetworkStore {
    let store = NetworkStore::open(&t.0).unwrap();
    store
        .create(&NetworkDefinition::bridge("web", pfx([10, 0, 0, 0], 24)).unwrap())
        .unwrap();
    store
}
fn host() -> HostGeneration {
    HostGeneration::current().unwrap()
}
fn mid(s: &str) -> MemberId {
    MemberId::new(s).unwrap()
}
fn ep(s: &str) -> EndpointId {
    EndpointId::new(s).unwrap()
}
fn member_token(id: &str) -> String {
    format!("{TOKEN}/ep/{id}/g/00000000000000000000000000000001")
}
fn intent(op: RealizedOp, token: &str) -> RealizedIntent {
    RealizedIntent::new(
        op,
        name(),
        token,
        pfx([10, 0, 0, 0], 24),
        pfx([10, 0, 0, 1], 24),
        host(),
    )
    .unwrap()
}
fn realized_rec() -> RealizedRecord {
    realized_rec_with_table(42)
}
fn realized_rec_with_table(handle: u64) -> RealizedRecord {
    let names = NetworkResourceNames::derive(&name()).unwrap();
    let created = CreatedNetwork {
        name: name(),
        bridge: names.bridge().clone(),
        bridge_index: IfIndex::new(7).unwrap(),
        bridge_token: TOKEN.to_owned(),
        table: names.table().clone(),
        gateway: pfx([10, 0, 0, 1], 24),
        name_resolution: NameResolution::default(),
    };
    RealizedRecord::from_created(
        &created,
        pfx([10, 0, 0, 0], 24),
        NftTableHandle::new(handle).unwrap(),
        host(),
    )
    .unwrap()
}
fn member_intent(id: &str, last: u8) -> MemberIntent {
    member_intent_nodir(id, last)
        .with_netns_dir(std::path::Path::new(NETNS_DIR))
        .unwrap()
        .with_netns_dir_id(DIR_ID)
        .unwrap()
}
/// 置き場を記録しない旧形式の意図記録。
fn member_intent_nodir(id: &str, last: u8) -> MemberIntent {
    MemberIntent::new(
        mid(id),
        ep(id),
        pfx([10, 0, 0, last], 24),
        &member_token(id),
    )
    .unwrap()
}
fn member_rec(id: &str, last: u8) -> MemberRecord {
    MemberRecord::new(
        mid(id),
        ep(id),
        pfx([10, 0, 0, last], 24),
        &member_token(id),
        std::path::Path::new(NETNS_DIR),
        (8, 9),
        &[],
    )
    .unwrap()
}
fn port(host_port: u16) -> PortPublish {
    PortPublish::new(
        PortProtocol::Tcp,
        Ipv4Addr::new(192, 168, 1, 5),
        host_port,
        80,
    )
    .unwrap()
}
fn table_reply(handle: u64, userdata: Option<&str>) -> TableInfo {
    let mut p = vec![2u8, 0, 0, 0];
    let mut attrs: Vec<(u16, Vec<u8>)> = vec![(4, handle.to_be_bytes().to_vec())];
    if let Some(u) = userdata {
        attrs.push((6, u.as_bytes().to_vec()));
    }
    for (ty, data) in attrs {
        p.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        p.extend_from_slice(&ty.to_ne_bytes());
        p.extend_from_slice(&data);
        while p.len() % 4 != 0 {
            p.push(0);
        }
    }
    TableInfo::decode(&p).unwrap()
}

/// bridge の状態の代役。
#[derive(Clone)]
enum Br {
    Absent,
    Alias(Option<String>),
    Fail(NetErrorCode),
}
/// テーブルの状態の代役。
#[derive(Clone)]
enum Tb {
    Absent,
    Userdata(Option<String>),
    Fail(NetErrorCode),
}

impl Tb {
    fn reply(&self) -> Result<TableInfo, NetError> {
        match self {
            Tb::Absent => Err(err(NetErrorCode::NotFound)),
            Tb::Userdata(u) => Ok(table_reply(42, u.as_deref())),
            Tb::Fail(c) => Err(err(*c)),
        }
    }
}

/// link の一覧の代役。(別名, ifindex, master) の列で、`Err` は全件を確かめきれないとき。
type RenamedLinks = Result<Vec<(String, u32, Option<u32>)>, NetErrorCode>;

struct Fake {
    bridge: RefCell<Br>,
    table: RefCell<Tb>,
    live_veths: RefCell<Vec<String>>,
    veth_err: Cell<Option<NetErrorCode>>,
    /// c1 の送信元の守りの表。
    guard: RefCell<Tb>,
    /// 接続時の名前では引けない link。
    renamed: RefCell<RenamedLinks>,
    pin: RefCell<Result<bool, NetErrorCode>>,
    dnat: RefCell<Result<Vec<PublishedListener>, NetErrorCode>>,
    /// DNAT ルールの転送先アドレス。
    dnat_targets: RefCell<Result<Vec<Ipv4Addr>, NetErrorCode>>,
    rollback_ok: Cell<bool>,
    /// 巻き戻しの請求書の (bridge, table) の組。
    rollbacks: RefCell<Vec<(bool, bool)>>,
    source_filter: Cell<Result<bool, NetErrorCode>>,
    dnat_calls: Cell<usize>,
    /// pin が残っている置き場（この置き場への照会だけ `Ok(false)`）。
    pin_present_dir: RefCell<Option<PathBuf>>,
    /// 現在の置き場の識別子（記録の識別子と違えば置き場の差し替えとして `Err`）。
    pin_dir_actual: Cell<(u64, u64)>,
    /// 照会された置き場。
    pin_dirs: RefCell<Vec<PathBuf>>,
}

impl Fake {
    fn new(bridge: Br, table: Tb) -> Self {
        Self {
            bridge: RefCell::new(bridge),
            table: RefCell::new(table),
            live_veths: RefCell::new(Vec::new()),
            veth_err: Cell::new(None),
            guard: RefCell::new(Tb::Absent),
            renamed: RefCell::new(Ok(Vec::new())),
            pin: RefCell::new(Ok(true)),
            dnat: RefCell::new(Ok(Vec::new())),
            dnat_targets: RefCell::new(Ok(Vec::new())),
            rollback_ok: Cell::new(true),
            rollbacks: RefCell::new(Vec::new()),
            source_filter: Cell::new(Ok(true)),
            dnat_calls: Cell::new(0),
            pin_present_dir: RefCell::new(None),
            pin_dir_actual: Cell::new(DIR_ID),
            pin_dirs: RefCell::new(Vec::new()),
        }
    }
    fn owned() -> Self {
        Self::new(
            Br::Alias(Some(TOKEN.to_owned())),
            Tb::Userdata(Some(TOKEN.to_owned())),
        )
    }
    fn absent() -> Self {
        Self::new(Br::Absent, Tb::Absent)
    }
    fn rollback_count(&self) -> usize {
        self.rollbacks.borrow().len()
    }
}

fn err(code: NetErrorCode) -> NetError {
    NetError::new(code, "fake")
}

impl ReconcileOps for Fake {
    fn link_attachment(&self, link: &IfName) -> Result<LinkAttachment, NetError> {
        let bridge = NetworkResourceNames::derive(&name()).unwrap();
        if link == bridge.bridge() {
            return match &*self.bridge.borrow() {
                Br::Absent => Err(err(NetErrorCode::NotFound)),
                Br::Alias(a) => Ok(LinkAttachment {
                    index: IfIndex::new(7).unwrap(),
                    master: None,
                    alias: a.clone(),
                }),
                Br::Fail(c) => Err(err(*c)),
            };
        }
        if let Some(c) = self.veth_err.get() {
            return Err(err(c));
        }
        if self.live_veths.borrow().iter().any(|v| v == link.as_str()) {
            return Ok(LinkAttachment {
                index: IfIndex::new(10).unwrap(),
                master: Some(IfIndex::new(7).unwrap()),
                alias: Some(member_token("x")),
            });
        }
        Err(err(NetErrorCode::NotFound))
    }
    fn links_by_alias(&self, token: &str) -> Result<Vec<LinkAttachment>, NetError> {
        let links = self.renamed.borrow();
        let links = links.as_ref().map_err(|c| err(*c))?.iter();
        Ok(links
            .filter(|(alias, ..)| alias == token)
            .map(|(alias, index, master)| LinkAttachment {
                index: IfIndex::new(*index).unwrap(),
                master: master.map(|m| IfIndex::new(m).unwrap()),
                alias: Some(alias.clone()),
            })
            .collect())
    }
    fn table_info(&self, _table: &NftName) -> Result<TableInfo, NetError> {
        self.table.borrow().reply()
    }
    fn source_guard_info(&self, endpoint: &EndpointId) -> Result<TableInfo, NetError> {
        // 表を持てるのは c1 だけ。
        if *endpoint != ep("c1") {
            return Err(err(NetErrorCode::NotFound));
        }
        self.guard.borrow().reply()
    }
    fn rollback(&self, claim: &FailedCreateClaim) -> Result<(), NetError> {
        self.rollbacks
            .borrow_mut()
            .push((claim.includes_bridge(), claim.includes_table()));
        if !self.rollback_ok.get() {
            return Err(err(NetErrorCode::Internal));
        }
        if claim.includes_bridge() {
            *self.bridge.borrow_mut() = Br::Absent;
        }
        if claim.includes_table() {
            *self.table.borrow_mut() = Tb::Absent;
        }
        Ok(())
    }
    fn pin_absent(&self, rec: &NetnsDirRecord, _endpoint: &EndpointId) -> Result<bool, NetError> {
        let dir = rec.path();
        self.pin_dirs.borrow_mut().push(dir.to_path_buf());
        if rec.dir_id() != self.pin_dir_actual.get() {
            return Err(err(NetErrorCode::FailedPrecondition));
        }
        if self.pin_present_dir.borrow().as_deref() == Some(dir) {
            return Ok(false);
        }
        (*self.pin.borrow()).map_err(err)
    }
    fn dnat_listeners(&self, _table: &NftName) -> Result<Vec<PublishedListener>, NetError> {
        self.dnat_calls.set(self.dnat_calls.get() + 1);
        self.dnat.borrow().clone().map_err(err)
    }
    fn dnat_targets(&self, _table: &NftName) -> Result<Vec<Ipv4Addr>, NetError> {
        self.dnat_targets.borrow().clone().map_err(err)
    }
    fn source_filter_installed(
        &self,
        _: &NftName,
        bridge: IfIndex,
        gateway: &IpPrefix,
    ) -> Result<bool, NetError> {
        assert_eq!(bridge.get(), 7);
        assert_eq!(*gateway, intent(RealizedOp::Create, TOKEN).gateway());
        self.source_filter.get().map_err(err)
    }
}

fn run(guard: &NetworkLockGuard<'_>, fake: &Fake) -> Result<ReconcileReport, NetError> {
    reconcile_recorded_with(&host(), guard, fake)
}

fn code<T: std::fmt::Debug>(r: Result<T, NetError>) -> NetErrorCode {
    r.unwrap_err().code()
}

/// create の途中で落ちた状態（意図記録のみ）を作る。
fn crashed_create(n: &NetworkLockGuard<'_>) {
    n.write_realized_intent(&intent(RealizedOp::Create, TOKEN))
        .unwrap();
}

/// NET-1・#3346: カーネルに何も無ければ意図記録を消し、続く create が成功する。
#[test]
fn net1_3346_create_intent_absent_kernel_discards_intent() {
    let t = Tmp::new("absent");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    crashed_create(&n);
    let fake = Fake::absent();
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::Discarded);
    assert_eq!(n.realized_intent().unwrap(), None);
    assert_eq!(n.realized().unwrap(), None);
    assert_eq!(fake.rollback_count(), 0);
}

/// NET-1・#3346: 実体が揃っていれば `realized` へ昇格する（ifindex 7・handle 42・gateway・subnet が具体値で一致）。
#[test]
fn net1_3346_create_intent_complete_promotes() {
    let t = Tmp::new("promote");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    crashed_create(&n);
    let fake = Fake::owned();
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::Promoted);
    assert_eq!(n.realized_intent().unwrap(), None);
    assert_eq!(n.realized().unwrap(), Some(realized_rec()));
    assert_eq!(fake.rollback_count(), 0, "昇格ではカーネルを変更しない");
}

/// NET-1・NET-5・SEC-1・#6189: 詐称を落とす chain が無い・違う作成は昇格せずに巻き戻し、照会できなければ何も変えない。
#[test]
fn sec1_6189_create_intent_without_source_filter_is_not_promoted() {
    for (filter, want, rolled_back) in [
        (Ok(false), RealizedReconcile::RolledBack, true),
        (
            Err(NetErrorCode::Timeout),
            RealizedReconcile::Unresolved(Unresolved::Unproven),
            false,
        ),
    ] {
        let t = Tmp::new("filter");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        crashed_create(&n);
        let fake = Fake::owned();
        fake.source_filter.set(filter);
        assert_eq!(run(&n, &fake).unwrap().realized, want);
        assert_eq!(n.realized().unwrap(), None);
        let (rollbacks, kept) = if rolled_back {
            (vec![(true, true)], None)
        } else {
            (vec![], Some(intent(RealizedOp::Create, TOKEN)))
        };
        assert_eq!(*fake.rollbacks.borrow(), rollbacks);
        assert_eq!(n.realized_intent().unwrap(), kept);
    }
}

/// NET-1・REPAIR-4・#6068: 作成の請求書を消した後の同期に失敗したら、同期が通るまで意図記録を消さず、次の操作へ進まない。
#[test]
fn net1_6068_create_intent_is_kept_until_the_claim_removal_is_synced() {
    let _fault = SyncFault::on_this_thread();
    let t = Tmp::new("claimsync");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    crashed_create(&n);
    let claim = FailedCreateClaim::for_reconcile(name(), TOKEN, true, true).unwrap();
    n.save_reclaim_create(&claim).unwrap();
    let fake = Fake::absent();
    fail_syncs_of_for_test(&["pending-reclaim"]);
    for _ in 0..3 {
        assert_eq!(code(run(&n, &fake)), NetErrorCode::Internal);
        assert_eq!(n.reclaim_records().unwrap().create, None);
        assert_eq!(
            n.realized_intent().unwrap(),
            Some(intent(RealizedOp::Create, TOKEN))
        );
    }
    fail_syncs_of_for_test(&[]);
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::Discarded);
    assert_eq!(n.realized_intent().unwrap(), None);
}

/// NET-1・#3346: 混在（bridge だけ所有）は所有する資源だけを巻き戻す。
#[test]
fn net1_3346_create_intent_partial_rolls_back_owned_only() {
    let t = Tmp::new("partial");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    crashed_create(&n);
    let fake = Fake::new(Br::Alias(Some(TOKEN.to_owned())), Tb::Absent);
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::RolledBack);
    assert_eq!(*fake.rollbacks.borrow(), vec![(true, false)]);
    assert_eq!(n.realized_intent().unwrap(), None);
    assert_eq!(n.realized().unwrap(), None);
}

/// 名前を変えられた bridge（#6069）。決まった名前は空いているか、他人の link になっている。
fn renamed_bridge(named: Br, links: RenamedLinks) -> Fake {
    let fake = Fake::new(named, Tb::Userdata(Some(TOKEN.into())));
    *fake.renamed.borrow_mut() = links;
    fake
}

/// NET-1・SEC-1・REPAIR-4・#6069: 名前を変えられた自分の bridge を「無い」と取り違えない。途中で落ちた作成は
/// 昇格せずに bridge ごと巻き戻し、途中で落ちた削除も bridge ごと終える。
#[test]
fn net1_6069_renamed_bridge_is_rolled_back_not_promoted() {
    for named in [Br::Absent, Br::Alias(Some("someone-else".into()))] {
        for op in [RealizedOp::Create, RealizedOp::Delete] {
            let t = Tmp::new("renamedbr");
            let store = setup(&t);
            let g = store.lock_global_exclusive().unwrap();
            let n = g.lock_network(&name()).unwrap();
            let done = if op == RealizedOp::Create {
                RealizedReconcile::RolledBack
            } else {
                n.commit_realized(&realized_rec()).unwrap();
                RealizedReconcile::Completed
            };
            n.write_realized_intent(&intent(op, TOKEN)).unwrap();
            let links = vec![(OTHER_TOKEN.into(), 8, None), (TOKEN.into(), 7, None)];
            let fake = renamed_bridge(named.clone(), Ok(links));
            assert_eq!(run(&n, &fake).unwrap().realized, done);
            assert_eq!(*fake.rollbacks.borrow(), vec![(true, true)]);
            assert_eq!(n.realized().unwrap(), None);
            assert_eq!(n.realized_intent().unwrap(), None);
        }
    }
}

/// NET-1・SEC-1・REPAIR-4・REPAIR-5・#6069: 2 本以上・一覧を読み切れない・記録と ifindex が違うときは、何も消さず
/// 記録も残す。ほかのネットワークの別名しか無ければ、名前の照会の結果に従う。
#[test]
fn net1_6069_undecided_renamed_bridge_keeps_the_records() {
    let own = |index| (TOKEN.to_owned(), index, None);
    let cases: [(Br, RenamedLinks); 6] = [
        (Br::Absent, Ok(vec![own(7), own(8)])),
        (Br::Alias(None), Ok(vec![own(7), own(8)])),
        (Br::Absent, Ok(vec![own(8)])),
        (Br::Absent, Err(NetErrorCode::Timeout)),
        (Br::Absent, Err(NetErrorCode::FailedPrecondition)),
        (Br::Alias(None), Ok(vec![(OTHER_TOKEN.to_owned(), 7, None)])),
    ];
    for (i, (named, links)) in cases.into_iter().enumerate() {
        let t = Tmp::new("undecidedbr");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        n.commit_realized(&realized_rec()).unwrap();
        n.write_realized_intent(&intent(RealizedOp::Delete, TOKEN))
            .unwrap();
        let fake = renamed_bridge(named, links);
        assert_eq!(
            run(&n, &fake).unwrap().realized,
            RealizedReconcile::Unresolved(Unresolved::Unproven),
            "case {i}"
        );
        assert_eq!(fake.rollback_count(), 0, "case {i}");
        assert_eq!(n.realized().unwrap(), Some(realized_rec()), "case {i}");
        assert!(n.realized_intent().unwrap().is_some(), "case {i}");
    }
}

/// NET-1・#3346: 証明できない場合は何も変えず、続く操作は `FailedPrecondition` のまま。
#[test]
fn net1_3346_create_intent_unproven_is_fail_closed() {
    let cases: Vec<(&str, Fake)> = vec![
        (
            "empty-alias",
            Fake::new(Br::Alias(None), Tb::Userdata(Some(TOKEN.into()))),
        ),
        (
            "other-alias",
            Fake::new(
                Br::Alias(Some(OTHER_TOKEN.into())),
                Tb::Userdata(Some(TOKEN.into())),
            ),
        ),
        (
            "bridge-fail",
            Fake::new(Br::Fail(NetErrorCode::Timeout), Tb::Absent),
        ),
        // NET-1・REPAIR-4: 復号の DataLoss（重複 IFLA_IFALIAS 等）は
        // 記録の破損の Err(DataLoss) ではなく Unproven に畳まれ、何も変えない。
        (
            "bridge-dataloss",
            Fake::new(
                Br::Fail(NetErrorCode::DataLoss),
                Tb::Userdata(Some(TOKEN.into())),
            ),
        ),
        (
            "table-dataloss",
            Fake::new(
                Br::Alias(Some(TOKEN.into())),
                Tb::Fail(NetErrorCode::DataLoss),
            ),
        ),
        (
            "table-timeout",
            Fake::new(
                Br::Alias(Some(TOKEN.into())),
                Tb::Fail(NetErrorCode::Timeout),
            ),
        ),
        (
            "table-userdata-mismatch",
            Fake::new(
                Br::Alias(Some(TOKEN.into())),
                Tb::Userdata(Some(OTHER_TOKEN.into())),
            ),
        ),
        (
            "table-no-userdata",
            Fake::new(Br::Alias(Some(TOKEN.into())), Tb::Userdata(None)),
        ),
    ];
    for (tag, fake) in cases {
        let t = Tmp::new(tag);
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        crashed_create(&n);
        let report = run(&n, &fake).unwrap();
        assert_eq!(
            report.realized,
            RealizedReconcile::Unresolved(Unresolved::Unproven),
            "{tag}"
        );
        assert_eq!(fake.rollback_count(), 0, "{tag}");
        assert_eq!(
            n.realized_intent().unwrap(),
            Some(intent(RealizedOp::Create, TOKEN)),
            "{tag}"
        );
        // 続く create は未解決の操作として拒否される。
        let def = NetworkDefinition::bridge("web", pfx([10, 0, 0, 0], 24)).unwrap();
        let r = create_recorded_with(
            &host(),
            &n,
            &def,
            pfx([10, 0, 0, 1], 24),
            |_| unreachable!("create must not run"),
            |_| unreachable!(),
        );
        match r {
            Err(RecordedError::Store(e)) => {
                assert_eq!(e.code(), NetErrorCode::FailedPrecondition, "{tag}");
                assert_eq!(
                    e.message(),
                    "network has an unreconciled operation",
                    "{tag}"
                );
            }
            other => panic!("{tag}: unexpected {other:?}"),
        }
    }
}

/// REPAIR-4・#3346: 巻き戻しに失敗したら意図記録を残し、次回の照合が再試行して収束する。
#[test]
fn net1_3346_rollback_failure_keeps_intent() {
    let t = Tmp::new("rbfail");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    crashed_create(&n);
    let fake = Fake::new(Br::Alias(Some(TOKEN.into())), Tb::Absent);
    fake.rollback_ok.set(false);
    let report = run(&n, &fake).unwrap();
    assert_eq!(
        report.realized,
        RealizedReconcile::Unresolved(Unresolved::RollbackIncomplete)
    );
    assert!(n.realized_intent().unwrap().is_some());
    fake.rollback_ok.set(true);
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::RolledBack);
    assert_eq!(fake.rollback_count(), 2);
    assert_eq!(n.realized_intent().unwrap(), None);
}

/// #3346: create の意図記録と `realized` が両方ある窓は、トークン一致なら意図記録だけ消す。不一致は DataLoss。
#[test]
fn net1_3346_create_intent_with_realized_removes_intent() {
    let t = Tmp::new("createreal");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    n.commit_realized(&realized_rec()).unwrap();
    n.write_realized_intent(&intent(RealizedOp::Create, TOKEN))
        .unwrap();
    let fake = Fake::owned();
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::Completed);
    assert_eq!(n.realized_intent().unwrap(), None);
    assert_eq!(n.realized().unwrap(), Some(realized_rec()));
    // 不一致。
    n.write_realized_intent(&intent(RealizedOp::Create, OTHER_TOKEN))
        .unwrap();
    assert_eq!(code(run(&n, &fake)), NetErrorCode::DataLoss);
    assert!(n.realized_intent().unwrap().is_some());
}

/// NET-1・#3346: 削除の途中で落ちた状態を完了させる。
#[test]
fn net1_3346_delete_intent_completes_delete() {
    // (a) カーネルは削除済み。 (b) 資源が残っていて巻き戻す。
    for (tag, fake, rollbacks) in [
        ("gone", Fake::absent(), 0usize),
        ("owned", Fake::owned(), 1usize),
    ] {
        let t = Tmp::new(tag);
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        n.commit_realized(&realized_rec()).unwrap();
        n.write_realized_intent(&intent(RealizedOp::Delete, TOKEN))
            .unwrap();
        let report = run(&n, &fake).unwrap();
        assert_eq!(report.realized, RealizedReconcile::Completed, "{tag}");
        assert_eq!(n.realized().unwrap(), None, "{tag}");
        assert_eq!(n.realized_intent().unwrap(), None, "{tag}");
        assert_eq!(fake.rollback_count(), rollbacks, "{tag}");
    }
    // 意図記録の gateway が realized と違えば DataLoss。
    let t = Tmp::new("dlmismatch");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    n.commit_realized(&realized_rec()).unwrap();
    n.write_realized_intent(
        &RealizedIntent::new(
            RealizedOp::Delete,
            name(),
            TOKEN,
            pfx([10, 0, 0, 0], 24),
            pfx([10, 0, 0, 2], 24),
            host(),
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(code(run(&n, &Fake::absent())), NetErrorCode::DataLoss);
}

/// #3346: `realized` を消した後に落ちた delete（意図記録のみ）は意図記録を消す。
#[test]
fn net1_3346_delete_intent_without_realized_removes_intent() {
    let t = Tmp::new("delnoreal");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    n.write_realized_intent(&intent(RealizedOp::Delete, TOKEN))
        .unwrap();
    let report = run(&n, &Fake::absent()).unwrap();
    assert_eq!(report.realized, RealizedReconcile::Completed);
    assert_eq!(n.realized_intent().unwrap(), None);
}

/// #3346: 巻き戻しの成功後に同じトークンの `pending-reclaim/create` を消し、違うトークンのものは残す。
#[test]
fn net1_3346_pending_create_claim_removed_after_rollback() {
    for (tag, saved_token, remains) in [("same", TOKEN, false), ("other", OTHER_TOKEN, true)] {
        let t = Tmp::new(tag);
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        crashed_create(&n);
        n.save_reclaim_create(
            &FailedCreateClaim::for_reconcile(name(), saved_token, true, true).unwrap(),
        )
        .unwrap();
        let fake = Fake::new(Br::Alias(Some(TOKEN.into())), Tb::Absent);
        let report = run(&n, &fake).unwrap();
        assert_eq!(report.realized, RealizedReconcile::RolledBack, "{tag}");
        assert_eq!(
            n.reclaim_records().unwrap().create.is_some(),
            remains,
            "{tag}"
        );
    }
}

fn ready(n: &NetworkLockGuard<'_>) {
    n.commit_realized(&realized_rec()).unwrap();
}

/// NET-7・#3346: 実体の無い意図記録を消し、アドレスが再び払い出される。
#[test]
fn net7_3346_sweep_removes_orphan_intent_and_frees_address() {
    let t = Tmp::new("sweep");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    ready(&n);
    n.write_member_intent(&member_intent("c1", 2)).unwrap();
    let mut ipam = n.rebuild_ipam().unwrap();
    assert_eq!(
        ipam.allocate(&ep("c2")).unwrap(),
        pfx([10, 0, 0, 3], 24),
        "意図記録のアドレスは使用中"
    );
    let fake = Fake::owned();
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::None);
    assert_eq!(report.removed_intents, vec![mid("c1")]);
    assert!(report.kept_intents.is_empty());
    assert!(n.member_intents().unwrap().is_empty());
    let mut ipam = n.rebuild_ipam().unwrap();
    assert_eq!(ipam.allocate(&ep("c3")).unwrap(), pfx([10, 0, 0, 2], 24));
}

/// NET-7・#3346: 実体のある意図記録は消さず、理由を報告する。
#[test]
fn net7_3346_sweep_keeps_intents_with_substance() {
    let veth = VethNames::derive(&ep("c1")).unwrap();
    let veth_name = veth.host().as_str().to_owned();
    type Setup = Box<dyn Fn(&Fake)>;
    let cases: Vec<(&str, Setup, bool, IntentKeep)> = vec![
        (
            "veth-present",
            Box::new(move |f: &Fake| f.live_veths.borrow_mut().push(veth_name.clone())),
            true,
            IntentKeep::VethPresent,
        ),
        (
            "veth-query-fails",
            Box::new(|f: &Fake| f.veth_err.set(Some(NetErrorCode::Timeout))),
            true,
            IntentKeep::VethUnproven,
        ),
        // #3484: veth の復号の DataLoss も Err にならず VethUnproven で残す。
        (
            "veth-query-dataloss",
            Box::new(|f: &Fake| f.veth_err.set(Some(NetErrorCode::DataLoss))),
            true,
            IntentKeep::VethUnproven,
        ),
        // #6063: 名前を変えられた veth と、link の全件を確かめきれないとき。
        (
            "veth-renamed",
            Box::new(|f: &Fake| {
                *f.renamed.borrow_mut() = Ok(vec![(member_token("c1"), 10, None)]);
            }),
            true,
            IntentKeep::VethPresent,
        ),
        (
            "veth-list-incomplete",
            Box::new(|f: &Fake| {
                *f.renamed.borrow_mut() = Err(NetErrorCode::FailedPrecondition);
            }),
            true,
            IntentKeep::VethUnproven,
        ),
        // #6187: 守りの表だけが残ったとき。自分のものも他人のものも、確かめられないときも残す。
        (
            "guard-own",
            Box::new(|f: &Fake| *f.guard.borrow_mut() = Tb::Userdata(Some(member_token("c1")))),
            true,
            IntentKeep::SourceGuard,
        ),
        (
            "guard-foreign",
            Box::new(|f: &Fake| *f.guard.borrow_mut() = Tb::Userdata(None)),
            true,
            IntentKeep::SourceGuard,
        ),
        (
            "guard-query-fails",
            Box::new(|f: &Fake| *f.guard.borrow_mut() = Tb::Fail(NetErrorCode::Timeout)),
            true,
            IntentKeep::SourceGuard,
        ),
        (
            "pin-present",
            Box::new(|f: &Fake| *f.pin.borrow_mut() = Ok(false)),
            true,
            IntentKeep::PinPresent,
        ),
        (
            "pin-unknown",
            Box::new(|f: &Fake| *f.pin.borrow_mut() = Err(NetErrorCode::Internal)),
            true,
            IntentKeep::PinUnknown,
        ),
        (
            "no-netns-dir",
            Box::new(|_: &Fake| {}),
            false,
            IntentKeep::PinUnknown,
        ),
        (
            "dnat-dump-fails",
            Box::new(|f: &Fake| *f.dnat.borrow_mut() = Err(NetErrorCode::Timeout)),
            true,
            IntentKeep::DnatUnaccounted,
        ),
        (
            "dnat-targets-candidate-address",
            Box::new(|f: &Fake| {
                *f.dnat_targets.borrow_mut() = Ok(vec![Ipv4Addr::new(10, 0, 0, 2)]);
            }),
            true,
            IntentKeep::DnatUnaccounted,
        ),
        (
            "dnat-targets-dump-fails",
            Box::new(|f: &Fake| *f.dnat_targets.borrow_mut() = Err(NetErrorCode::Timeout)),
            true,
            IntentKeep::DnatUnaccounted,
        ),
        (
            "dnat-unaccounted",
            Box::new(|f: &Fake| {
                *f.dnat.borrow_mut() = Ok(PublishedListeners::from_ports_for_test(&[port(8080)])
                    .listeners()
                    .to_vec());
            }),
            true,
            IntentKeep::DnatUnaccounted,
        ),
    ];
    for (tag, setup_fake, with_dir, keep) in cases {
        let t = Tmp::new(tag);
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        ready(&n);
        let intent = if with_dir {
            member_intent("c1", 2)
        } else {
            member_intent_nodir("c1", 2)
        };
        n.write_member_intent(&intent).unwrap();
        let fake = Fake::owned();
        setup_fake(&fake);
        let report = run(&n, &fake).unwrap();
        assert!(report.removed_intents.is_empty(), "{tag}");
        assert_eq!(report.kept_intents, vec![(mid("c1"), keep)], "{tag}");
        assert_eq!(n.member_intents().unwrap().len(), 1, "{tag}");
    }
    // attach の請求書がある意図記録は、カーネル照会の前に残す。
    let t = Tmp::new("claim");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    ready(&n);
    n.write_member_intent(&member_intent("c1", 2)).unwrap();
    let claim = crate::network::FailedAttachClaim::from_record(&format!(
        "fandhe-net-attach-claim v1\nnetwork=web\nendpoint=c1\ntoken={TOKEN}\ngeneration=00000000000000000000000000000001\nveth=1\nnetns=0\npin=-\nquarantine=1\n"
    ))
    .unwrap();
    n.save_reclaim_attach(&claim).unwrap();
    let report = run(&n, &Fake::owned()).unwrap();
    assert_eq!(
        report.kept_intents,
        vec![(mid("c1"), IntentKeep::AttachClaim)]
    );
}

/// NET-7・#3346: 公開の記録で説明できる DNAT（1 公開 2 ルール）があっても、候補は掃除できる。本数超過は残す。
#[test]
fn net7_3346_sweep_dnat_accounting_uses_published_records() {
    let published = port(8080);
    let h = |n: u64| NftRuleHandle::new(n).unwrap();
    let both = PublishedListeners::from_ports_for_test(&[published, published])
        .listeners()
        .to_vec();
    let three = PublishedListeners::from_ports_for_test(&[published, published, published])
        .listeners()
        .to_vec();
    for (tag, observed, removed) in [("two-rules", both, true), ("three-rules", three, false)] {
        let t = Tmp::new(tag);
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        ready(&n);
        let owner = member_rec("c9", 5)
            .with_publishes(
                NftTableHandle::new(42).unwrap(),
                vec![RecordedPublish::new(published, h(1), h(2))],
            )
            .unwrap();
        n.commit_member(&owner).unwrap();
        n.write_member_intent(&member_intent("c1", 2)).unwrap();
        let fake = Fake::owned();
        *fake.dnat.borrow_mut() = Ok(observed);
        let report = run(&n, &fake).unwrap();
        assert_eq!(report.removed_intents.len(), usize::from(removed), "{tag}");
        assert_eq!(fake.dnat_calls.get(), 1, "{tag}");
        assert_eq!(n.members().unwrap().len(), 1, "確定記録は残る");
    }
}

/// NET-7・#3346: 確定記録と同一の意図記録は冗長として消し、確定記録は残す。
#[test]
fn net7_3346_sweep_removes_redundant_intent_with_member() {
    let t = Tmp::new("redundant");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    ready(&n);
    n.write_member_intent(&member_intent("c1", 2)).unwrap();
    n.commit_member(&member_rec("c1", 2)).unwrap();
    // commit_member が意図記録を消す実装でも、残った場合の窓を模擬するため再度書く。
    let _ = n.write_member_intent(&member_intent("c1", 2));
    let fake = Fake::owned();
    let report = run(&n, &fake).unwrap();
    assert_eq!(n.member_intents().unwrap().len(), 0);
    assert_eq!(n.members().unwrap().len(), 1);
    assert!(report.kept_intents.is_empty());
    assert_eq!(
        fake.dnat_calls.get(),
        0,
        "冗長な記録の掃除ではカーネルを見ない"
    );
}

/// #3346: 共有ロックのガードでは何も変えず、カーネルにも触れない。
#[test]
fn net1_3346_shared_guard_reconcile_is_noop() {
    let t = Tmp::new("shared");
    let store = setup(&t);
    {
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        crashed_create(&n);
    }
    let g = store.lock_global_shared().unwrap();
    let n = g.lock_network_shared(&name()).unwrap();
    let fake = Fake::owned();
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::None);
    assert_eq!(fake.rollback_count(), 0);
    assert!(n.realized_intent().unwrap().is_some());
}

/// #3346: 未解決の `realized.intent` が残る間は掃除しない。
#[test]
fn net1_3346_unresolved_realized_skips_sweep() {
    let t = Tmp::new("skipsweep");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    n.commit_realized(&realized_rec()).unwrap();
    n.write_realized_intent(&intent(RealizedOp::Delete, TOKEN))
        .unwrap();
    n.write_member_intent(&member_intent("c1", 2)).unwrap();
    let fake = Fake::new(Br::Alias(None), Tb::Userdata(Some(TOKEN.into())));
    let report = run(&n, &fake).unwrap();
    assert_eq!(
        report.realized,
        RealizedReconcile::Unresolved(Unresolved::Unproven)
    );
    assert_eq!(n.member_intents().unwrap().len(), 1);
    assert_eq!(fake.dnat_calls.get(), 0);
}

/// NET-7・#3346: pin の置き場は意図記録ごとに確かめる。置き場 A に pin が残る意図記録は、
/// 別の置き場 B の attach があっても消さない（単一の置き場で全件を判定しない）。
#[test]
fn net7_3346_sweep_checks_pin_in_each_intents_own_dir() {
    let t = Tmp::new("perdir");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    ready(&n);
    let dir_a = std::path::Path::new("/run/fc-ns-a");
    let dir_b = std::path::Path::new("/run/fc-ns-b");
    n.write_member_intent(&member_intent("c1", 2).with_netns_dir(dir_a).unwrap())
        .unwrap();
    n.write_member_intent(&member_intent("c2", 3).with_netns_dir(dir_b).unwrap())
        .unwrap();
    let fake = Fake::owned();
    *fake.pin_present_dir.borrow_mut() = Some(dir_a.to_path_buf());
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.removed_intents, vec![mid("c2")]);
    assert_eq!(
        report.kept_intents,
        vec![(mid("c1"), IntentKeep::PinPresent)]
    );
    let mut dirs = fake.pin_dirs.borrow().clone();
    dirs.sort();
    assert_eq!(dirs, vec![dir_a.to_path_buf(), dir_b.to_path_buf()]);
    assert_eq!(n.member_intents().unwrap().len(), 1);
}

/// NET-1・SEC-1・#3346: 置き場が移動・差し替えられて識別子が記録と違うとき、元の置き場の pin の有無を
/// 証明できないので意図記録を消さない（`PinUnknown`）。識別子の無い旧形式も同様に残す。
#[test]
fn net1_3346_sweep_keeps_intent_when_pin_dir_identity_differs_or_is_missing() {
    let t = Tmp::new("dirid");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    ready(&n);
    n.write_member_intent(&member_intent("c1", 2)).unwrap();
    n.write_member_intent(
        &member_intent_nodir("c2", 3)
            .with_netns_dir(std::path::Path::new(NETNS_DIR))
            .unwrap(),
    )
    .unwrap();
    let fake = Fake::owned();
    // 置き場が別のディレクトリに差し替わった（pin は元の置き場に残っているかもしれない）。
    fake.pin_dir_actual.set((7, 12));
    let report = run(&n, &fake).unwrap();
    assert!(report.removed_intents.is_empty());
    assert_eq!(
        report.kept_intents,
        vec![
            (mid("c1"), IntentKeep::PinUnknown),
            (mid("c2"), IntentKeep::PinUnknown)
        ]
    );
    assert_eq!(n.member_intents().unwrap().len(), 2);
    // 識別子の無い c2 は、置き場が同じでも判定不能のまま（fake は呼ばれない）。
    fake.pin_dir_actual.set(DIR_ID);
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.removed_intents, vec![mid("c1")]);
    assert_eq!(
        report.kept_intents,
        vec![(mid("c2"), IntentKeep::PinUnknown)]
    );
}

/// NET-1・#3346: 前回途中で落ちた削除を照合が完了させたときだけ、記録つき削除は成功として返せる。
/// 再試行しても `realized` が無く再実行できないため、呼び出し側はこの判定で本体へ進まない。
#[test]
fn net1_3346_delete_completed_by_reconcile_only_when_realized_gone() {
    let t = Tmp::new("delcomplete");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    ready(&n);
    n.write_realized_intent(&intent(RealizedOp::Delete, TOKEN))
        .unwrap();
    let report = run(&n, &Fake::absent()).unwrap();
    assert_eq!(report.realized, RealizedReconcile::Completed);
    assert!(delete_completed_by_reconcile(&report, &n).unwrap());
    assert_eq!(n.realized().unwrap(), None);

    // 確定済みの作成の意図記録だけを消した Completed では realized が残るので、削除は完了していない。
    let t2 = Tmp::new("delcomplete2");
    let store2 = setup(&t2);
    let g2 = store2.lock_global_exclusive().unwrap();
    let n2 = g2.lock_network(&name()).unwrap();
    ready(&n2);
    n2.write_realized_intent(&intent(RealizedOp::Create, TOKEN))
        .unwrap();
    let report2 = run(&n2, &Fake::owned()).unwrap();
    assert_eq!(report2.realized, RealizedReconcile::Completed);
    assert!(!delete_completed_by_reconcile(&report2, &n2).unwrap());
    assert!(n2.realized().unwrap().is_some());
}

fn other_host() -> HostGeneration {
    let cur = host();
    let netns = crate::network_store::NetnsIdentity::new(cur.netns().dev(), cur.netns().ino() + 1);
    HostGeneration::new(cur.boot_id(), netns).unwrap()
}

/// NET-1・REPAIR-3・#3346: 同じトークンの作成回収請求書が残る両所有は昇格せず巻き戻し、請求書も消す。
#[test]
fn net1_3346_matching_create_claim_blocks_promotion() {
    let t = Tmp::new("claim-promote");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    crashed_create(&n);
    n.save_reclaim_create(&FailedCreateClaim::for_reconcile(name(), TOKEN, true, true).unwrap())
        .unwrap();
    let fake = Fake::owned();
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::RolledBack);
    assert_eq!(n.realized().unwrap(), None);
    assert_eq!(n.realized_intent().unwrap(), None);
    assert!(n.reclaim_records().unwrap().create.is_none());
    assert_eq!(fake.rollback_count(), 1);
}

/// NET-1・NET-7・SEC-1・#3346: 世代が違う namespace からは削除の完了も掃除もしない。
#[test]
fn net1_3346_generation_mismatch_keeps_records() {
    let t = Tmp::new("gen-mismatch");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    n.commit_realized(&realized_rec()).unwrap();
    n.write_realized_intent(&intent(RealizedOp::Delete, TOKEN))
        .unwrap();
    let report = reconcile_recorded_with(&other_host(), &n, &Fake::absent()).unwrap();
    assert_eq!(
        report.realized,
        RealizedReconcile::Unresolved(Unresolved::GenerationMismatch)
    );
    assert!(n.realized().unwrap().is_some());
    assert!(n.realized_intent().unwrap().is_some());

    n.remove_realized_intent().unwrap();
    n.write_member_intent(&member_intent("c1", 2)).unwrap();
    let report = reconcile_recorded_with(&other_host(), &n, &Fake::owned()).unwrap();
    assert!(report.removed_intents.is_empty());
    assert_eq!(n.member_intents().unwrap().len(), 1);
}

/// NET-7・SEC-1・#3346: 墓標（解除済みの公開）は DNAT の説明に数えない。墓標だけが説明する受け口の DNAT が
/// 残っていれば、実体の無い意図記録も掃除せず `DnatUnaccounted` で残す。
#[test]
fn net7_3346_sweep_does_not_count_tombstones_as_live_dnat() {
    let published = port(8080);
    let h = |n: u64| NftRuleHandle::new(n).unwrap();
    let both = PublishedListeners::from_ports_for_test(&[published, published])
        .listeners()
        .to_vec();
    let t = Tmp::new("tombstone");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    ready(&n);
    let owner = member_rec("c9", 5)
        .with_publishes(
            NftTableHandle::new(42).unwrap(),
            vec![RecordedPublish::new(published, h(1), h(2))],
        )
        .unwrap()
        .with_unpublished(&published)
        .unwrap();
    n.commit_member(&owner).unwrap();
    n.write_member_intent(&member_intent("c1", 2)).unwrap();
    let fake = Fake::owned();
    *fake.dnat.borrow_mut() = Ok(both);
    let report = run(&n, &fake).unwrap();
    assert!(report.removed_intents.is_empty());
    assert_eq!(
        report.kept_intents,
        vec![(mid("c1"), IntentKeep::DnatUnaccounted)]
    );
}

/// NET-1・SEC-1・#3346: `realized` の無い意図記録は、別の namespace から開いたストアでは不在を信用せず据え置く
/// （bridge・テーブルが両方不在に見えても、意図記録と同じトークンの請求書を消さない）。
#[test]
fn net1_3346_create_intent_without_realized_checks_generation() {
    let t = Tmp::new("create-gen");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    crashed_create(&n);
    n.save_reclaim_create(&FailedCreateClaim::for_reconcile(name(), TOKEN, true, true).unwrap())
        .unwrap();
    let fake = Fake::absent();
    let report = reconcile_recorded_with(&other_host(), &n, &fake).unwrap();
    assert_eq!(
        report.realized,
        RealizedReconcile::Unresolved(Unresolved::GenerationMismatch)
    );
    assert!(n.realized_intent().unwrap().is_some());
    assert!(n.reclaim_records().unwrap().create.is_some());
    assert_eq!(fake.rollback_count(), 0);
    // 同じ世代なら従来どおり扱う。
    let report = run(&n, &fake).unwrap();
    assert_eq!(report.realized, RealizedReconcile::Discarded);
    assert!(n.reclaim_records().unwrap().create.is_none());
}

/// NET-7・SEC-1・NET-3・#3346: 解除中（意図の印のみ）の公開は DNAT の説明に数えない。A の解除が DELRULE 後・
/// 記録更新前に止まり、再起動後に同じ受け口を B が公開したルールが残ったとき、A の印で B のルールを
/// 説明済みと扱って候補（B のアドレス）を解放しない。
#[test]
fn net7_3346_sweep_does_not_count_unpublishing_as_live_dnat() {
    let published = port(8080);
    let h = |n: u64| NftRuleHandle::new(n).unwrap();
    let both = PublishedListeners::from_ports_for_test(&[published, published])
        .listeners()
        .to_vec();
    let t = Tmp::new("unpublishing");
    let store = setup(&t);
    let g = store.lock_global_exclusive().unwrap();
    let n = g.lock_network(&name()).unwrap();
    ready(&n);
    let owner = member_rec("c9", 5)
        .with_publishes(
            NftTableHandle::new(42).unwrap(),
            vec![RecordedPublish::new(published, h(1), h(2))],
        )
        .unwrap()
        .with_unpublishing(&published)
        .unwrap();
    n.commit_member(&owner).unwrap();
    n.write_member_intent(&member_intent("c1", 2)).unwrap();
    let fake = Fake::owned();
    *fake.dnat.borrow_mut() = Ok(both);
    let report = run(&n, &fake).unwrap();
    assert!(report.removed_intents.is_empty());
    assert_eq!(
        report.kept_intents,
        vec![(mid("c1"), IntentKeep::DnatUnaccounted)]
    );
    assert_eq!(n.member_intents().unwrap().len(), 1);
}

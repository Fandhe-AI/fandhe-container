//! 意図記録だけが残った接続の回収（`reconcile::pending`）の単体試験（NET-1・SEC-1・REPAIR-4・#5833）。

use super::*;
use crate::network::reconcile::pending::{
    DnatRule, PendingAttachOps, UnfinishedAttach, reclaim_pending_attach_with,
};
use crate::network::source_guard::SourceGuardRemoval;
use crate::network::{
    DeleteResource, DeleteStep, NetworkDeleteError, NetworkDeleteReport, ResourceState,
};

/// host veth の ifindex と、bridge の ifindex（[`Fake`] と同じ）。
const VETH: u32 = 10;
const BRIDGE: u32 = 7;

/// 消せる資源を持つカーネルの代役。`log` は状態を変えた操作の順序。
pub(super) struct Kernel {
    pub(super) base: Fake,
    /// host veth の別名と master。
    pub(super) veth: RefCell<Option<(Option<String>, Option<u32>)>>,
    /// pin の所有トークン。
    pub(super) pin: RefCell<Option<String>>,
    /// 専用テーブルの DNAT。照会の失敗は [`Fake`] の `dnat_targets` で起こす。
    pub(super) rules: RefCell<Vec<DnatRule>>,
    /// DNAT を消した直後に 1 回だけ現れるルール。
    pub(super) comes_back: RefCell<Option<DnatRule>>,
    /// 失敗させる操作（`rules` / `relist`〔DNAT を消した後の照会〕 / `veth` / `guard` / `pin`）と、その分類。
    pub(super) fails: Cell<Option<(&'static str, NetErrorCode)>>,
    /// 状態を変える操作をこの回数だけ済ませたら、全体の期限を過ぎたことにする。
    pub(super) expires_after: Cell<usize>,
    /// 置き場を開いた回数。
    pub(super) opened: Cell<usize>,
    pub(super) log: RefCell<Vec<String>>,
}

impl Kernel {
    /// 接続のどこで落ちたかを、残った veth の master（`None` は veth なし）と pin の有無で表す。
    pub(super) fn crashed(veth: Option<Option<u32>>, pin: bool) -> Self {
        Self {
            base: Fake::owned(),
            veth: RefCell::new(veth.map(|master| (Some(member_token("c1")), master))),
            pin: RefCell::new(pin.then(|| member_token("c1"))),
            rules: RefCell::new(Vec::new()),
            comes_back: RefCell::new(None),
            fails: Cell::new(None),
            expires_after: Cell::new(usize::MAX),
            opened: Cell::new(0),
            log: RefCell::new(Vec::new()),
        }
    }
    fn change(&self, what: &'static str) -> Result<(), NetError> {
        if let Some((op, code)) = self.fails.get()
            && op == what
        {
            return Err(err(code));
        }
        self.log.borrow_mut().push(what.to_owned());
        Ok(())
    }
    fn reclaim(&self, intent: &MemberIntent) -> Result<NetworkDeleteReport, NetworkDeleteError> {
        let sole_address = true;
        let attach = UnfinishedAttach {
            intent,
            sole_address,
        };
        reclaim_pending_attach_with(self, &realized_rec(), attach)
    }
}

impl ReconcileOps for Kernel {
    fn link_attachment(&self, link: &IfName) -> Result<LinkAttachment, NetError> {
        match &*self.veth.borrow() {
            Some((alias, master)) if link == VethNames::derive(&ep("c1")).unwrap().host() => {
                Ok(LinkAttachment {
                    index: IfIndex::new(VETH).unwrap(),
                    master: master.map(|m| IfIndex::new(m).unwrap()),
                    alias: alias.clone(),
                })
            }
            _ => self.base.link_attachment(link),
        }
    }
    fn links_by_alias(&self, token: &str) -> Result<Vec<LinkAttachment>, NetError> {
        self.base.links_by_alias(token)
    }
    fn dnat_targets(&self, table: &NftName) -> Result<Vec<Ipv4Addr>, NetError> {
        self.base.dnat_targets(table)
    }
    fn table_info(&self, table: &NftName) -> Result<TableInfo, NetError> {
        self.base.table_info(table)
    }
    fn source_guard_info(&self, endpoint: &EndpointId) -> Result<TableInfo, NetError> {
        self.base.source_guard_info(endpoint)
    }
    fn rollback(&self, _: &FailedCreateClaim) -> Result<(), NetError> {
        unreachable!()
    }
    fn pin_absent(&self, _: &NetnsDirRecord, _: &EndpointId) -> Result<bool, NetError> {
        unreachable!()
    }
    fn dnat_listeners(&self, _: &NftName) -> Result<Vec<PublishedListener>, NetError> {
        unreachable!()
    }
    fn source_filter_installed(
        &self,
        _: &NftName,
        _: IfIndex,
        _: &IpPrefix,
    ) -> Result<bool, NetError> {
        unreachable!()
    }
}

impl PendingAttachOps for Kernel {
    type PinDir = ();
    fn open_pin_dir(&self, dir: &NetnsDirRecord) -> Result<(), NetError> {
        assert_eq!(dir.path(), std::path::Path::new(NETNS_DIR));
        self.opened.set(self.opened.get() + 1);
        if dir.dir_id() == self.base.pin_dir_actual.get() {
            return Ok(());
        }
        Err(err(NetErrorCode::FailedPrecondition))
    }
    fn prove_pin(&self, _: &(), _: &EndpointId, token: &str) -> Result<(), NetError> {
        if self.pin.borrow().as_deref().is_none_or(|t| t == token) {
            return Ok(());
        }
        Err(err(NetErrorCode::FailedPrecondition))
    }
    fn unpin(&self, dir: &(), id: &EndpointId, token: &str) -> Result<(), NetError> {
        self.prove_pin(dir, id, token)?;
        self.change("pin")?;
        *self.pin.borrow_mut() = None;
        Ok(())
    }
    fn dnat_rules(&self, table: &NftName) -> Result<Vec<DnatRule>, NetError> {
        self.base.dnat_targets(table)?;
        match self.fails.get() {
            Some(("relist", code)) if self.log.borrow().iter().any(|op| op == "rules") => {
                Err(err(code))
            }
            _ => Ok(self.rules.borrow().clone()),
        }
    }
    fn delete_rules(
        &self,
        _: &NftName,
        rules: &[(NftName, NftRuleHandle)],
    ) -> Result<(), NetError> {
        assert!(!rules.is_empty());
        self.change("rules")?;
        self.rules.borrow_mut().retain(|r| {
            let id = r.handle.map(|handle| (r.chain.clone(), handle));
            !id.is_some_and(|id| rules.contains(&id))
        });
        self.rules.borrow_mut().extend(self.comes_back.take());
        Ok(())
    }
    fn delete_link(&self, link: IfIndex) -> Result<(), NetError> {
        assert_eq!(link, IfIndex::new(VETH).unwrap());
        self.change("veth")?;
        *self.veth.borrow_mut() = None;
        if let Ok(links) = &mut *self.base.renamed.borrow_mut() {
            links.retain(|(_, index, _)| *index != VETH);
        }
        Ok(())
    }
    fn remove_source_guard(
        &self,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<SourceGuardRemoval, NetError> {
        assert_eq!((endpoint, token), (&ep("c1"), &*member_token("c1")));
        // 生きた veth の守りを先に外さない（SEC-1）。
        assert!(self.veth.borrow().is_none());
        self.change("guard")?;
        *self.base.guard.borrow_mut() = Tb::Absent;
        Ok(SourceGuardRemoval::Removed)
    }
    fn deadline_exceeded(&self) -> bool {
        self.log.borrow().len() >= self.expires_after.get()
    }
}

/// NET-1・#5833: 接続のどこで落ちても、自分の veth と pin をこの順に消し、もう一度呼んでも成功する。
#[test]
fn net1_5833_pending_attach_is_reclaimed_at_each_crash_point() {
    let intent = member_intent("c1", 2);
    let removed = vec![
        DeleteResource::Veth(VethNames::derive(&ep("c1")).unwrap().host().clone()),
        DeleteResource::Netns(PathBuf::from("/run/fc-test-ns/c1")),
    ];
    for (tag, veth, pin, log) in [
        ("before the pin", None, false, &["pin"][..]),
        ("after the pin", None, true, &["pin"]),
        ("after the veth", Some(None), true, &["veth", "pin"]),
        (
            "after the bridge",
            Some(Some(BRIDGE)),
            true,
            &["veth", "pin"],
        ),
    ] {
        let kernel = Kernel::crashed(veth, pin);
        let report = kernel.reclaim(&intent).expect(tag);
        assert_eq!(*kernel.log.borrow(), log, "{tag}");
        assert_eq!(
            (report.removed, report.leftover),
            (removed.clone(), vec![]),
            "{tag}"
        );
        assert!(kernel.reclaim(&intent).is_ok(), "{tag}");
    }
}

/// NET-1・SEC-1・#6063: 名前を変えられた自分の veth は別名で見つけて消す。ほかの接続の別名を持つ link には触れない。
#[test]
fn net1_6063_pending_attach_reclaims_a_renamed_veth_only() {
    for master in [None, Some(BRIDGE)] {
        let kernel = Kernel::crashed(None, true);
        let others = vec![
            (member_token("c2"), 11, Some(BRIDGE)),
            (member_token("c1").replace("0001", "0002"), 12, None),
            (format!("{}0", member_token("c1")), 13, None),
        ];
        let mut links = others.clone();
        links.insert(1, (member_token("c1"), VETH, master));
        *kernel.base.renamed.borrow_mut() = Ok(links);
        // 2 回目は、ほかの接続の link だけが残った状態。
        for log in [&["veth", "pin"][..], &["veth", "pin", "pin"]] {
            kernel.reclaim(&member_intent("c1", 2)).unwrap();
            assert_eq!(*kernel.log.borrow(), log, "{master:?}");
            assert_eq!(*kernel.base.renamed.borrow(), Ok(others.clone()));
        }
    }
}

/// NET-1・SEC-1・#5833: 1 つでも証明できなければ、証明できたものも含めて何も消さずに断る。
#[test]
fn net1_5833_pending_attach_changes_nothing_unless_all_is_proven() {
    type Prepare = fn(&Kernel);
    fn rename(k: &Kernel, links: RenamedLinks) {
        *k.veth.borrow_mut() = None;
        *k.base.renamed.borrow_mut() = links;
    }
    let cases: [(&str, Prepare); 18] = [
        ("host veth ownership not proven", |k| {
            *k.veth.borrow_mut() = Some((None, None));
        }),
        ("host veth ownership not proven", |k| {
            let other = member_token("c1").replace("0001", "0002");
            *k.veth.borrow_mut() = Some((Some(other), Some(BRIDGE)));
        }),
        ("host veth is attached elsewhere", |k| {
            *k.veth.borrow_mut() = Some((Some(member_token("c1")), Some(8)));
        }),
        ("host veth is attached elsewhere", |k| {
            *k.base.bridge.borrow_mut() = Br::Alias(Some(OTHER_TOKEN.to_owned()));
        }),
        ("host veth is attached elsewhere", |k| {
            *k.base.bridge.borrow_mut() = Br::Absent;
        }),
        // #6069: bridge の名前が変えられているときは、別名が一致しても断る。
        ("host veth is attached elsewhere", |k| {
            *k.base.bridge.borrow_mut() = Br::Absent;
            *k.base.renamed.borrow_mut() = Ok(vec![(TOKEN.to_owned(), BRIDGE, None)]);
        }),
        ("host veth cannot be read (TIMEOUT)", |k| {
            *k.veth.borrow_mut() = None;
            k.base.veth_err.set(Some(NetErrorCode::Timeout));
        }),
        // #6063: 接続時の名前の link が無いとき。
        ("host veth is attached elsewhere", |k| {
            rename(k, Ok(vec![(member_token("c1"), VETH, Some(8))]));
        }),
        ("host veth ownership token is on several links", |k| {
            let link = |index| (member_token("c1"), index, None);
            rename(k, Ok(vec![link(VETH), link(11)]));
        }),
        ("host veth cannot be read (FAILED_PRECONDITION)", |k| {
            rename(k, Err(NetErrorCode::FailedPrecondition));
        }),
        ("host veth cannot be read (TIMEOUT)", |k| {
            rename(k, Err(NetErrorCode::Timeout));
        }),
        ("host veth cannot be read (RESOURCE_EXHAUSTED)", |k| {
            rename(k, Err(NetErrorCode::ResourceExhausted));
        }),
        ("host veth cannot be read (DATA_LOSS)", |k| {
            rename(k, Err(NetErrorCode::DataLoss));
        }),
        (
            "netns pin ownership not proven (FAILED_PRECONDITION)",
            |k| *k.pin.borrow_mut() = Some(member_token("c2")),
        ),
        (
            "netns pin ownership not proven (FAILED_PRECONDITION)",
            |k| k.base.pin_dir_actual.set((7, 12)),
        ),
        ("port rules cannot be read (DATA_LOSS)", |k| {
            *k.base.dnat_targets.borrow_mut() = Err(NetErrorCode::DataLoss);
        }),
        ("record has no netns directory identity", |_| {}),
        ("record is from another network", |_| {}),
    ];
    for (what, prepare) in cases {
        let kernel = Kernel::crashed(Some(Some(BRIDGE)), true);
        prepare(&kernel);
        let intent = match what {
            "record has no netns directory identity" => member_intent_nodir("c1", 2),
            "record is from another network" => {
                let token = member_token("c1").replace(TOKEN, OTHER_TOKEN);
                MemberIntent::new(mid("c1"), ep("c1"), pfx([10, 0, 0, 2], 24), &token).unwrap()
            }
            _ => member_intent("c1", 2),
        };
        let failure = kernel.reclaim(&intent).expect_err(what);
        assert_eq!(failure.code(), NetErrorCode::FailedPrecondition, "{what}");
        assert_eq!(
            failure.error.message(),
            format!("unfinished attach left resources: {what}; manual reclaim required")
        );
        assert_eq!(failure.step, DeleteStep::Validate, "{what}");
        assert_eq!(failure.report, NetworkDeleteReport::default(), "{what}");
        assert!(kernel.log.borrow().is_empty(), "{what}");
    }
}

/// NET-1・REPAIR-4・#5833: 証明の後の削除の失敗は、手順と取り残しを報告する。原因が消えれば再実行で収束する。
#[test]
fn net1_5833_pending_attach_reports_leftovers_and_converges() {
    let intent = member_intent("c1", 2);
    let host = VethNames::derive(&ep("c1")).unwrap().host().clone();
    let pin = DeleteResource::Netns(PathBuf::from("/run/fc-test-ns/c1"));
    for (op, code, step, leftover) in [
        (
            "veth",
            NetErrorCode::Timeout,
            DeleteStep::DeleteVeth,
            vec![
                (DeleteResource::Veth(host), ResourceState::Unknown),
                (pin.clone(), ResourceState::Unknown),
            ],
        ),
        (
            "pin",
            NetErrorCode::PermissionDenied,
            DeleteStep::UnpinNetns,
            vec![(pin, ResourceState::Present)],
        ),
    ] {
        let kernel = Kernel::crashed(Some(None), true);
        kernel.fails.set(Some((op, code)));
        let failure = kernel.reclaim(&intent).expect_err(op);
        assert_eq!((failure.code(), failure.step), (code, step), "{op}");
        assert_eq!(failure.report.leftover, leftover, "{op}");
        kernel.fails.set(None);
        assert!(kernel.reclaim(&intent).is_ok(), "{op}");
        assert_eq!(*kernel.log.borrow(), ["veth", "pin"], "{op}");
    }
}

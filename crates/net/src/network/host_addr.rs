//! 公開先がホスト自身のアドレスかを、DNAT の投入前に確かめる（NET-1・NET-3・SEC-1・#5838）。
//!
//! 公開の DNAT は `prerouting` と `output` に入る。ホストが持たないアドレスを公開先にすると、
//! そのアドレスへ向かうほかの通信（ホスト発・転送）をコンテナへ横取りしてしまうため、投入前に断る。
//! fandhe のネットワークのサブネット内（gateway を含む）も断る。gateway は DNS ヘルパーの待ち受け先で、
//! 公開を許すと名前解決を横取りできる。
//!
//! `bind` の成否では判定しない。broadcast や `ip_nonlocal_bind=1` でも成功するため。
//!
//! 呼び出し元は、受け口の予約の前の `network::attach_with_source`・`network::publish_ports_with` と、版番号を読んだ
//! 後の `network::send_dnat_batch`。後者は、同時に作られるネットワークを見落とさないため（#6174）。
//! 最後の照会の後にアドレスが外れる窓は残る（`docs/design/network-wiring.md` の D11）。

use std::net::Ipv4Addr;

use super::OWNER_TOKEN_PREFIX;
use super::publish::PortPublish;
use crate::error::{NetError, NetErrorCode};
use crate::netlink_route::{IfIndex, Ipv4IfAddr};

/// ある時点でホストの netns に付いていた IPv4 アドレスと、fandhe が所有する link の一覧。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct HostIpv4Addrs {
    addrs: Vec<Ipv4IfAddr>,
    fandhe_links: Vec<IfIndex>,
}

impl HostIpv4Addrs {
    /// `links` は同じ netns の全 link の (ifindex, 別名)。
    ///
    /// `links` に無い link のアドレスは捨てる。2 つの一覧は別々に読むので、間に消えた（または作られた）
    /// fandhe の bridge の gateway を、見分けられないままホストのアドレスとして通さないため。
    // Linux と試験のほかに呼び出し元が無い（照会は Linux だけ）。
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    pub(crate) fn new(
        mut addrs: Vec<Ipv4IfAddr>,
        links: impl IntoIterator<Item = (IfIndex, Option<String>)>,
    ) -> Self {
        let links: Vec<_> = links.into_iter().collect();
        addrs.retain(|a| links.iter().any(|(index, _)| *index == a.index()));
        let owned =
            |alias: Option<String>| alias.is_some_and(|a| a.starts_with(OWNER_TOKEN_PREFIX));
        Self {
            addrs,
            fandhe_links: links
                .into_iter()
                .filter_map(|(index, alias)| owned(alias).then_some(index))
                .collect(),
        }
    }

    /// 単体試験が公開先に使う 192.0.2.10 だけを持つホスト。
    #[cfg(test)]
    pub(crate) fn documentation_host() -> Self {
        let index = IfIndex::new(2).expect("nonzero");
        let local = Ipv4Addr::new(192, 0, 2, 10);
        Self::new(
            vec![Ipv4IfAddr::for_test(index, local, 24)],
            [(index, None)],
        )
    }

    /// すべての公開先が、ホストのアドレスと完全に一致し、fandhe のサブネットの外にあることを確かめる。
    ///
    /// - エラー: 1 件でも外れれば `FailedPrecondition`。メッセージにアドレスは載せない
    pub(crate) fn ensure_publishable(&self, ports: &[PortPublish]) -> Result<(), NetError> {
        let refuse = |msg: &str| Err(NetError::new(NetErrorCode::FailedPrecondition, msg));
        for host in ports.iter().map(PortPublish::host_addr) {
            if self
                .addrs
                .iter()
                .any(|a| self.fandhe_links.contains(&a.index()) && a.subnet_contains(host))
            {
                return refuse("publish address belongs to a container network");
            }
            if !self.is_local(host) {
                return refuse("publish address is not assigned to this host");
            }
        }
        Ok(())
    }

    fn is_local(&self, addr: Ipv4Addr) -> bool {
        self.addrs.iter().any(|a| a.local() == addr)
    }
}

/// ホストの netns（`route` を開いた netns）の IPv4 アドレスと、全 link の別名を読む。
///
/// 2 回の照会は `deadline` を共有し、どちらかが失敗すれば公開を断る（fail-closed。REPAIR-5）。
#[cfg(target_os = "linux")]
pub(crate) fn scan_host_ipv4_addrs(
    route: &crate::netlink_route::NetlinkRouteSocket,
    deadline: &crate::sys::Deadline,
) -> Result<HostIpv4Addrs, NetError> {
    scan_with(
        || route.ipv4_addresses(deadline.remaining()),
        || route.link_aliases(deadline.remaining()),
    )
}

/// 2 つの照会を、アドレス、link の順に呼ぶ。
///
/// bridge は所有トークンを刻んでからアドレスを付けるので、この順なら、読んだ gateway の link は、
/// トークンつきで見つかるか、もう無いかのどちらかになる。逆の順では、トークンを刻む前の bridge を先に読み、
/// その gateway をホストのアドレスとして通しうる（SEC-1）。
#[cfg(any(target_os = "linux", test))]
fn scan_with(
    addrs: impl FnOnce() -> Result<Vec<Ipv4IfAddr>, NetError>,
    links: impl FnOnce() -> Result<Vec<(IfIndex, Option<String>)>, NetError>,
) -> Result<HostIpv4Addrs, NetError> {
    let addrs = addrs()?;
    let links = links()?;
    Ok(HostIpv4Addrs::new(addrs, links))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::publish::PortProtocol;

    fn ifx(i: u32) -> IfIndex {
        IfIndex::new(i).unwrap()
    }

    fn port(addr: [u8; 4]) -> PortPublish {
        PortPublish::new(PortProtocol::Tcp, Ipv4Addr::from(addr), 8080, 80).unwrap()
    }

    /// eth0（2）に 192.0.2.10/24、fandhe の bridge（7）に 10.89.0.1/24、ほかの bridge（9）に 172.17.0.1/16。
    fn host() -> HostIpv4Addrs {
        let a = |i, addr: [u8; 4], len| Ipv4IfAddr::for_test(ifx(i), Ipv4Addr::from(addr), len);
        HostIpv4Addrs::new(
            vec![
                a(1, [127, 0, 0, 1], 8),
                a(2, [192, 0, 2, 10], 24),
                a(7, [10, 89, 0, 1], 24),
                a(9, [172, 17, 0, 1], 16),
            ],
            [
                (ifx(1), None),
                (ifx(2), Some("uplink".to_owned())),
                (ifx(7), Some("fandhe-net:front:1:2:3".to_owned())),
                (ifx(9), None),
            ],
        )
    }

    fn message(addr: [u8; 4]) -> String {
        let e = host().ensure_publishable(&[port(addr)]).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        e.message().to_owned()
    }

    /// NET-1・SEC-1: ホストに付いたアドレスと完全に一致する公開先だけを通す。
    #[test]
    fn net1_accepts_only_exact_host_addresses() {
        assert_eq!(host().ensure_publishable(&[port([192, 0, 2, 10])]), Ok(()));
        assert_eq!(host().ensure_publishable(&[port([172, 17, 0, 1])]), Ok(()));
        // 同じサブネットの別ホスト・broadcast・network アドレス・無関係な宛先。
        for other in [
            [192, 0, 2, 11],
            [192, 0, 2, 255],
            [192, 0, 2, 0],
            [198, 51, 100, 7],
        ] {
            assert_eq!(
                message(other),
                "publish address is not assigned to this host"
            );
        }
        assert_eq!(
            HostIpv4Addrs::default()
                .ensure_publishable(&[port([192, 0, 2, 10])])
                .unwrap_err()
                .code(),
            NetErrorCode::FailedPrecondition
        );
    }

    /// NET-1・SEC-1: fandhe のサブネット内は、gateway も、ホストの別の link に付いたアドレスも断る。
    #[test]
    fn net1_rejects_fandhe_subnet_and_gateway() {
        let msg = "publish address belongs to a container network";
        assert_eq!(message([10, 89, 0, 1]), msg);
        assert_eq!(message([10, 89, 0, 2]), msg);
        let mut h = host();
        h.addrs.push(Ipv4IfAddr::for_test(
            ifx(3),
            Ipv4Addr::new(10, 89, 0, 200),
            32,
        ));
        let e = h.ensure_publishable(&[port([10, 89, 0, 200])]).unwrap_err();
        assert_eq!(e.message(), msg);
    }

    /// NET-1・SEC-1: 2 つの照会の間に link が消えたアドレスは、ホストのものと数えない。
    #[test]
    fn net1_ignores_addresses_of_vanished_links() {
        let gateway = Ipv4IfAddr::for_test(ifx(7), Ipv4Addr::new(10, 89, 0, 1), 24);
        let e = HostIpv4Addrs::new(vec![gateway], [(ifx(1), None)])
            .ensure_publishable(&[port([10, 89, 0, 1])])
            .unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(e.message(), "publish address is not assigned to this host");
    }

    /// NET-1・SEC-1・#6132: 2 つの照会の間に、作りかけの bridge へトークンと gateway が付いても、gateway を通さない。
    #[test]
    fn net1_6132_gateway_added_between_the_scans_is_refused() {
        // どちらの照会も、先に呼ばれた方は link だけの bridge を、後の方は作り終えた bridge を見る。
        let ready = std::cell::Cell::new(false);
        let gateway = Ipv4IfAddr::for_test(ifx(7), Ipv4Addr::new(10, 89, 0, 1), 24);
        let token = || "fandhe-net:front:1:2:3".to_owned();
        let host = scan_with(
            || Ok(ready.replace(true).then_some(gateway).into_iter().collect()),
            || Ok(vec![(ifx(7), ready.replace(true).then(token))]),
        );
        let e = host.unwrap().ensure_publishable(&[port([10, 89, 0, 1])]);
        assert_eq!(e.unwrap_err().code(), NetErrorCode::FailedPrecondition);
    }

    /// NET-1: 複数の公開のうち 1 件でも外れれば全体を断る。
    #[test]
    fn net1_rejects_when_any_port_is_not_local() {
        let e = host()
            .ensure_publishable(&[port([192, 0, 2, 10]), port([198, 51, 100, 7])])
            .unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
    }
}

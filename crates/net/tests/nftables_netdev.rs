//! netdev の表と ingress の chain の、公開 API での組み立てと応答の復号の結合試験（NET-5・NET-11・SEC-1・#6185）。
//!
//! ソケットを使わないので、権限なしで 3 OS の既定の集合で動く。

use fandhe_container_net::error::{NetError, NetErrorCode};
use fandhe_container_net::netlink::{AttrIter, NlMsgBuilder, NlMsgIter};
use fandhe_container_net::netlink_route::IfName;
use fandhe_container_net::nftables_batch::{
    ChainCreate, ChainInfo, ChainPolicy, DumpedChain, NftBatch, NftFamily, NftName, TableCreate,
};

const PRIORITY: [u8; 4] = [0xff, 0xff, 0xfe, 0x0c]; // -500

fn name(name: &str) -> NftName {
    NftName::new(name).unwrap()
}

fn ingress(policy: ChainPolicy) -> Result<ChainCreate, NetError> {
    let device = IfName::new("fcvh0").unwrap();
    ChainCreate::netdev_ingress(name("fandhe_ep_a"), name("ingress"), device, -500, policy)
}

fn attrs(iter: AttrIter<'_>) -> Vec<(u16, Vec<u8>)> {
    iter.map(|a| a.map(|a| (a.attr_type(), a.payload().to_vec())))
        .collect::<Result<_, _>>()
        .unwrap()
}

/// NET-5・NET-11・SEC-1: 表と chain を 1 つのバッチに積むと、口・優先度・policy が決まった値で載る。
#[test]
fn net5_6185_netdev_table_and_ingress_chain_are_encoded() {
    for (policy, wire) in [(ChainPolicy::Drop, 0), (ChainPolicy::Accept, 1)] {
        let table = TableCreate::new(NftFamily::Netdev, name("fandhe_ep_a"));
        let chain = ingress(policy).unwrap();
        let mut batch = NftBatch::new(1).unwrap();
        batch.push_with(|seq| table.build(seq)).unwrap();
        batch.push_with(|seq| chain.build(seq)).unwrap();
        let out = batch.finish().unwrap();
        let msgs: Vec<_> = NlMsgIter::new(out.bytes()).map(Result::unwrap).collect();
        assert_eq!(msgs.len(), 4);
        let (table, chain) = (&msgs[1], &msgs[2]);
        assert_eq!(table.header().msg_type(), 0x0A00);
        assert_eq!(table.payload()[..4], [5, 0, 0, 0]);
        let want = [(1, b"fandhe_ep_a\0".to_vec())];
        assert_eq!(attrs(table.attrs(4).unwrap()), want);

        assert_eq!(chain.header().msg_type(), 0x0A03);
        assert_eq!(chain.payload()[..4], [5, 0, 0, 0]);
        let mut got = attrs(chain.attrs(4).unwrap());
        let (hook_type, hook) = got.remove(2);
        assert_eq!(hook_type, 4);
        let want = [
            (1, vec![0; 4]),
            (2, PRIORITY.to_vec()),
            (3, b"fcvh0\0".to_vec()),
        ];
        assert_eq!(attrs(AttrIter::new(&hook)), want);
        let want = [
            (1, b"fandhe_ep_a\0".to_vec()),
            (3, b"ingress\0".to_vec()),
            (5, vec![0, 0, 0, wire]),
            (7, b"filter\0".to_vec()),
        ];
        assert_eq!(got, want);
    }
    let err = ingress(ChainPolicy::Other(7)).unwrap_err();
    assert_eq!(err.code(), NetErrorCode::InvalidArgument);
}

/// 口の一覧の 1 件（属性の種類と値）。
type Device = (u16, &'static [u8]);

/// カーネルの応答と同じ並びの chain（口の一覧の後に、1 つめの口を単独でも載せる）。
fn reply(devices: &[Device]) -> Result<ChainInfo, NetError> {
    let mut b = NlMsgBuilder::new(0x0A03, 0, 1, 0);
    b.put_fixed(&[5, 0, 0, 0])?;
    b.put_nested(4, |hook| {
        hook.put_attr(1, &[0; 4])?;
        hook.put_attr(2, &PRIORITY)?;
        hook.put_nested(4, |list| {
            devices.iter().try_for_each(|(ty, v)| list.put_attr(*ty, v))
        })?;
        match devices {
            [(_, only)] => hook.put_attr(3, only),
            _ => Ok(()),
        }
    })?;
    b.put_attr(5, &[0; 4])?;
    ChainInfo::decode(&b.finish()?[16..])
}

/// NET-5・SEC-1: 口の一覧を読み戻す。口なしは空で、名前以外の形や不正な名前は `DataLoss`。
#[test]
fn net5_6185_ingress_chain_reply_is_decoded() {
    let cases: [(&[Device], &[&str]); 3] = [
        (&[], &[]),
        (&[(1, b"fcvh0\0")], &["fcvh0"]),
        (&[(1, b"a\0"), (1, b"b\0")], &["a", "b"]),
    ];
    for (devices, want) in cases {
        let info = reply(devices).unwrap();
        let got: Vec<_> = info.devices().iter().map(IfName::as_str).collect();
        assert_eq!(got, want);
        assert_eq!((info.hook(), info.priority()), (Some(0), Some(-500)));
        assert_eq!(info.policy(), Some(ChainPolicy::Drop));
    }
    let bad: [Device; 4] = [(2, b"a\0"), (1, b"a"), (1, b"\0"), (1, b"a/b\0")];
    for entry in bad {
        let err = reply(&[entry]).unwrap_err();
        assert_eq!(err.code(), NetErrorCode::DataLoss, "{entry:?}");
    }
}

/// NET-5・NET-11・SEC-1: chain の列挙は他者の表を読み飛ばし、自分の表の壊れた応答は `DataLoss`。
#[test]
fn net5_6185_dumped_chains_are_filtered_by_table_prefix() {
    let decode = |family: u8, table: &[u8], chain: &[u8]| {
        let mut b = NlMsgBuilder::new(0x0A03, 0, 1, 0);
        b.put_fixed(&[family, 0, 0, 0]).unwrap();
        b.put_attr(1, table).unwrap();
        b.put_attr(3, chain).unwrap();
        b.put_attr(5, &[0; 4]).unwrap();
        DumpedChain::decode(&b.finish().unwrap()[16..], NftFamily::Netdev, "fandhe_ep_")
    };
    let ours = decode(5, b"fandhe_ep_a\0", b"ingress\0").unwrap().unwrap();
    assert_eq!(ours.table().as_str(), "fandhe_ep_a");
    assert_eq!(ours.name().as_str(), "ingress");
    assert_eq!(ours.info().policy(), Some(ChainPolicy::Drop));
    assert_eq!(decode(5, b"other\0", b"a/b\0").unwrap(), None);
    for (family, chain) in [(1, &b"ingress\0"[..]), (5, b"a/b\0"), (5, b"ingress")] {
        let err = decode(family, b"fandhe_ep_a\0", chain).unwrap_err();
        assert_eq!(err.code(), NetErrorCode::DataLoss, "{family} {chain:?}");
    }
}

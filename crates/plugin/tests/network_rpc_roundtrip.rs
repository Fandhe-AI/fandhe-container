//! ネットワーク操作の要求・応答 DTO（`network_rpc`）がフレームのワイヤー表現を通っても保たれ、不正入力を拒否する
//! ことの結合試験（#4721・PLUG-1・NET-1・REPAIR-2・SEC-1）。公開 API だけを使い、バイト列を具体値で照合する。

use fandhe_container_plugin::{
    ControlMessage, Frame, MessageId, NetworkAttachBody, NetworkAttachedBody, NetworkBody,
    NetworkMemberBody, NetworkNameBody, NetworkNetnsBody, NetworkPublishBody, NetworkRequest,
    NetworkResponse, NetworkRpcCidr, NetworkRpcName, NetworkRpcNetnsPath, NetworkRpcPortProtocol,
    NetworkRpcPublishes, PROTOCOL_VERSION, PluginErrorCode, RuntimeId, decode_message,
    encode_message,
};

fn name() -> NetworkRpcName {
    NetworkRpcName::new("app").expect("name")
}

fn container() -> RuntimeId {
    RuntimeId::new("web-1").expect("id")
}

fn cidr(addr: &str, prefix_len: u8) -> NetworkRpcCidr {
    NetworkRpcCidr::new(addr.parse().expect("addr"), prefix_len).expect("cidr")
}

fn network() -> NetworkBody {
    NetworkBody {
        name: name(),
        subnet: cidr("10.89.1.0", 24),
    }
}

fn netns(path: &str, dev: u64, ino: u64) -> NetworkNetnsBody {
    NetworkNetnsBody {
        name: NetworkRpcName::new("web-1").expect("name"),
        path: NetworkRpcNetnsPath::new(path).expect("path"),
        dev,
        ino,
    }
}

fn member() -> NetworkMemberBody {
    NetworkMemberBody {
        network: name(),
        container: container(),
    }
}

/// 192.0.2.10 の `host_port` を、コンテナの 80 番へ公開する。
fn publish(protocol: NetworkRpcPortProtocol, host_port: u16) -> NetworkPublishBody {
    NetworkPublishBody {
        protocol,
        host_addr: "192.0.2.10".parse().expect("addr"),
        host_port: host_port.try_into().expect("port"),
        container_port: 80.try_into().expect("port"),
    }
}

/// 要求の全 variant と、エンベロープ込みのペイロード（id は 1）。
fn requests() -> Vec<(NetworkRequest, &'static str)> {
    let attach = |address, publish| {
        NetworkRequest::Attach(NetworkAttachBody {
            network: name(),
            container: container(),
            address,
            publish: NetworkRpcPublishes::new(publish).expect("publish"),
        })
    };
    vec![
        (
            NetworkRequest::CreateNetwork(network()),
            r#"{"request":{"id":1,"body":{"create_network":{"name":"app","subnet":"10.89.1.0/24"}}}}"#,
        ),
        (
            attach(None, vec![]),
            r#"{"request":{"id":1,"body":{"attach":{"network":"app","container":"web-1","address":null,"publish":[]}}}}"#,
        ),
        (
            attach(
                Some(cidr("10.89.1.7", 24)),
                vec![
                    publish(NetworkRpcPortProtocol::Tcp, 8080),
                    publish(NetworkRpcPortProtocol::Udp, 65535),
                ],
            ),
            r#"{"request":{"id":1,"body":{"attach":{"network":"app","container":"web-1","address":"10.89.1.7/24","publish":[{"protocol":"tcp","host_addr":"192.0.2.10","host_port":8080,"container_port":80},{"protocol":"udp","host_addr":"192.0.2.10","host_port":65535,"container_port":80}]}}}}"#,
        ),
        (
            NetworkRequest::Detach(member()),
            r#"{"request":{"id":1,"body":{"detach":{"network":"app","container":"web-1"}}}}"#,
        ),
        (
            NetworkRequest::DeleteNetwork(NetworkNameBody { name: name() }),
            r#"{"request":{"id":1,"body":{"delete_network":{"name":"app"}}}}"#,
        ),
        (
            NetworkRequest::Ping,
            r#"{"request":{"id":1,"body":"ping"}}"#,
        ),
    ]
}

/// 応答の全 variant と、エンベロープ込みのペイロード（id は 1）。
fn responses() -> Vec<(NetworkResponse, &'static str)> {
    let attached = |address, gateway, netns| {
        NetworkResponse::Attached(NetworkAttachedBody {
            network: name(),
            container: container(),
            address,
            gateway,
            netns,
        })
    };
    vec![
        (
            NetworkResponse::NetworkCreated(network()),
            r#"{"response":{"id":1,"body":{"network_created":{"name":"app","subnet":"10.89.1.0/24"}}}}"#,
        ),
        (
            attached(
                cidr("10.89.1.2", 24),
                Some("10.89.1.1".parse().expect("gateway")),
                netns("/run/fandhe/netns/web-1", 4, 4_026_532_008),
            ),
            r#"{"response":{"id":1,"body":{"attached":{"network":"app","container":"web-1","address":"10.89.1.2/24","gateway":"10.89.1.1","netns":{"name":"web-1","path":"/run/fandhe/netns/web-1","dev":4,"ino":4026532008}}}}}"#,
        ),
        (
            attached(cidr("fd00::2", 64), None, netns("/n", u64::MAX, 0)),
            r#"{"response":{"id":1,"body":{"attached":{"network":"app","container":"web-1","address":"fd00::2/64","gateway":null,"netns":{"name":"web-1","path":"/n","dev":18446744073709551615,"ino":0}}}}}"#,
        ),
        (
            NetworkResponse::Detached(member()),
            r#"{"response":{"id":1,"body":{"detached":{"network":"app","container":"web-1"}}}}"#,
        ),
        (
            NetworkResponse::NetworkDeleted(NetworkNameBody { name: name() }),
            r#"{"response":{"id":1,"body":{"network_deleted":{"name":"app"}}}}"#,
        ),
        (
            NetworkResponse::Pong,
            r#"{"response":{"id":1,"body":"pong"}}"#,
        ),
    ]
}

/// バイト列を 1 フレームのワイヤーへ包み、受信側と同じ経路で復号する。
fn decode_wire<T: serde::de::DeserializeOwned>(
    payload: &str,
) -> Result<ControlMessage<T>, PluginErrorCode> {
    let wire = Frame::new(payload.as_bytes().to_vec())
        .map_err(|e| e.code())?
        .encode();
    let frame = Frame::decode(&wire).map_err(|e| e.code())?;
    decode_message(&frame).map_err(|e| e.code())
}

fn assert_exact_roundtrip<T>(msg: ControlMessage<T>, payload: &str)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq,
{
    let frame = encode_message(&msg).expect("encode");
    assert_eq!(std::str::from_utf8(frame.payload()), Ok(payload));
    assert_eq!(decode_wire::<T>(payload), Ok(msg));
}

/// PLUG-1・NET-1: 要求と応答の全 variant が、フレームを通して具体的なペイロードと一致し、同じ値に戻る。
/// attach のネットワーク名・コンテナ ID・アドレス・ゲートウェイ・netns の同一性も欠けない（#5822）。フレームの版は 2 のまま。
#[test]
fn plug1_4721_all_variants_roundtrip_with_exact_payload() {
    assert_eq!(PROTOCOL_VERSION, 2);
    let id = MessageId::new(1);
    for (body, payload) in requests() {
        assert_exact_roundtrip(ControlMessage::Request { id, body }, payload);
    }
    for (body, payload) in responses() {
        assert_exact_roundtrip(ControlMessage::Response { id, body }, payload);
    }
}

fn assert_request_rejected(body: &str) {
    assert_eq!(
        decode_wire::<NetworkRequest>(&format!(r#"{{"request":{{"id":1,"body":{body}}}}}"#)),
        Err(PluginErrorCode::InvalidArgument),
        "{body}"
    );
}

fn assert_response_rejected(body: &str) {
    assert_eq!(
        decode_wire::<NetworkResponse>(&format!(r#"{{"response":{{"id":1,"body":{body}}}}}"#)),
        Err(PluginErrorCode::InvalidArgument),
        "{body}"
    );
}

/// SEC-1: 未知の欄・未知の操作（範囲外の 3 操作を含む）・配列形・欄の省略を拒否する。
#[test]
fn sec1_4721_unknown_and_malformed_bodies_are_rejected() {
    for bad in [
        r#"{"create_network":{"name":"app","subnet":"10.89.1.0/24","x":0}}"#,
        r#"{"attach":{"network":"app","container":"web-1","address":null,"publish":[],"x":0}}"#,
        r#"{"detach":{"network":"app","container":"web-1","x":0}}"#,
        r#"{"delete_network":{"name":"app","x":0}}"#,
        r#"{"create_network":["app","10.89.1.0/24"]}"#,
        r#"{"attach":["app","web-1",null,[]]}"#,
        r#"{"detach":["app","web-1"]}"#,
        r#"{"delete_network":["app"]}"#,
        r#"["ping"]"#,
        r#"{"attach":{"network":"app","container":"web-1","publish":[]}}"#,
        r#"{"attach":{"network":"app","container":"web-1","address":null}}"#,
        r#"{"detach":{"network":"app"}}"#,
        r#"{"create_netns":{"network":"app","container":"web-1"}}"#,
        r#"{"publish_port":{"network":"app","container":"web-1"}}"#,
        r#"{"unpublish_port":{"network":"app","container":"web-1"}}"#,
        // ランタイム操作の本体とは取り違えない。
        r#"{"start":{"id":"web-1"}}"#,
    ] {
        assert_request_rejected(bad);
    }
    for bad in [
        r#"{"network_created":{"name":"app","subnet":"10.89.1.0/24","x":0}}"#,
        r#"{"attached":{"network":"app","container":"web-1","address":"10.89.1.2/24","gateway":null,"netns":{"name":"web-1","path":"/run/fandhe/netns/web-1","dev":4,"ino":4026532008},"x":0}}"#,
        r#"{"detached":{"network":"app","container":"web-1","x":0}}"#,
        r#"{"network_deleted":{"name":"app","x":0}}"#,
        r#"{"network_created":["app","10.89.1.0/24"]}"#,
        r#"{"attached":["app","web-1","10.89.1.2/24",null,{"name":"web-1","path":"/n","dev":4,"ino":5}]}"#,
        r#"{"detached":["app","web-1"]}"#,
        r#"{"network_deleted":["app"]}"#,
        r#"{"attached":{"network":"app","container":"web-1","address":"10.89.1.2/24","netns":{"name":"web-1","path":"/run/fandhe/netns/web-1","dev":4,"ino":4026532008}}}"#,
        r#"{"attached":{"network":"app","container":"web-1","address":null,"gateway":null,"netns":{"name":"web-1","path":"/run/fandhe/netns/web-1","dev":4,"ino":4026532008}}}"#,
        r#"{"netns_created":{"container":"web-1","name":"web-1"}}"#,
    ] {
        assert_response_rejected(bad);
    }
}

/// REPAIR-2・SEC-1: 名前・コンテナ ID・アドレスは上限ちょうどを受け、1 超えと不正な形を拒否する。
#[test]
fn repair2_4721_limits_accept_boundary_and_reject_over_through_wire() {
    let attach = |network: &str, container: &str, address: &str| {
        format!(
            r#"{{"attach":{{"network":"{network}","container":"{container}","address":"{address}","publish":[]}}}}"#
        )
    };
    let longest_cidr = "0000:0000:0000:0000:0000:ffff:255.255.255.255/128";
    let max = attach(&"n".repeat(64), &"c".repeat(255), longest_cidr);
    let wire = format!(r#"{{"request":{{"id":1,"body":{max}}}}}"#);
    assert_eq!(
        decode_wire::<NetworkRequest>(&wire),
        Ok(ControlMessage::Request {
            id: MessageId::new(1),
            body: NetworkRequest::Attach(NetworkAttachBody {
                network: NetworkRpcName::new("n".repeat(64)).expect("name"),
                container: RuntimeId::new("c".repeat(255)).expect("id"),
                address: Some(cidr("::ffff:255.255.255.255", 128)),
                publish: NetworkRpcPublishes::default(),
            }),
        })
    );
    assert_request_rejected(&attach(&"n".repeat(65), "c", "10.0.0.1/24"));
    assert_request_rejected(&attach("n", &"c".repeat(256), "10.0.0.1/24"));
    assert_request_rejected(&attach("n", "c", &format!("{longest_cidr}0")));
    assert_request_rejected(&attach("../n", "c", "10.0.0.1/24"));
    assert_request_rejected(&attach("n", "../c", "10.0.0.1/24"));
    assert_request_rejected(&attach("n", "c", "10.0.0.1/33"));

    for gateway in ["10.89.1.1/24", "gateway", &"1".repeat(4096)] {
        assert_response_rejected(&format!(
            r#"{{"attached":{{"network":"n","container":"c","address":"10.89.1.2/24","gateway":"{gateway}","netns":{{"name":"c","path":"/n","dev":4,"ino":5}}}}}}"#
        ));
    }
}

/// NET-3・SEC-1・REPAIR-2・#5838: attach の公開の列は 64 件ちょうどまでを受け、`null`・列でない形・不正な要素を拒否する。
/// 欄の省略は `sec1_4721_*` が固定する。
#[test]
fn net3_5838_attach_publish_is_bounded_and_strict() {
    let body = |publish: &str| {
        format!(
            r#"{{"attach":{{"network":"app","container":"web-1","address":null,"publish":{publish}}}}}"#
        )
    };
    let port = |protocol: &str, addr: &str, host: &str, container: &str| {
        format!(
            r#"{{"protocol":{protocol},"host_addr":{addr},"host_port":{host},"container_port":{container}}}"#
        )
    };
    let ports = |n: u16| {
        let ports: Vec<_> = (1..=n)
            .map(|p| port(r#""tcp""#, r#""192.0.2.10""#, &p.to_string(), "80"))
            .collect();
        body(&format!("[{}]", ports.join(",")))
    };
    let entries = |n: u16| -> Vec<_> {
        (1..=n)
            .map(|p| publish(NetworkRpcPortProtocol::Tcp, p))
            .collect()
    };
    let wire = format!(r#"{{"request":{{"id":1,"body":{}}}}}"#, ports(64));
    let request = decode_wire::<NetworkRequest>(&wire).expect("64 ports");
    let ControlMessage::Request {
        body: NetworkRequest::Attach(attach),
        ..
    } = request
    else {
        panic!("not an attach request");
    };
    assert_eq!(attach.publish.as_slice(), entries(64));
    assert_request_rejected(&ports(65));
    let error = NetworkRpcPublishes::new(entries(65)).expect_err("65 ports");
    assert_eq!(
        (error.code(), error.message()),
        (PluginErrorCode::InvalidArgument, "too many published ports")
    );

    let (tcp, addr) = (r#""tcp""#, r#""192.0.2.10""#);
    let good = port(tcp, addr, "8080", "80");
    for publish in [
        "null",
        "{}",
        r#""""#,
        "[null]",
        &good,
        &format!("[[{good}]]"),
    ] {
        assert_request_rejected(&body(publish));
    }
    for entry in [
        // 配列形・欄の省略・知らない欄・同じ欄の重複。
        r#"["tcp","192.0.2.10",8080,80]"#,
        r#"{"host_addr":"192.0.2.10","host_port":8080,"container_port":80}"#,
        r#"{"protocol":"tcp","host_port":8080,"container_port":80}"#,
        r#"{"protocol":"tcp","host_addr":"192.0.2.10","container_port":80}"#,
        r#"{"protocol":"tcp","host_addr":"192.0.2.10","host_port":8080}"#,
        r#"{"protocol":"tcp","host_addr":"192.0.2.10","host_port":8080,"container_port":80,"x":0}"#,
        r#"{"protocol":"tcp","host_addr":"192.0.2.10","host_port":8080,"host_port":1,"container_port":80}"#,
        // プロトコル。
        &port("null", addr, "8080", "80"),
        &port(r#""TCP""#, addr, "8080", "80"),
        &port(r#""sctp""#, addr, "8080", "80"),
        // アドレスは IPv4 の正規形だけ。
        &port(tcp, "null", "8080", "80"),
        &port(tcp, r#""""#, "8080", "80"),
        &port(tcp, r#""::1""#, "8080", "80"),
        &port(tcp, r#""192.0.2""#, "8080", "80"),
        &port(tcp, r#""192.0.2.010""#, "8080", "80"),
        &port(tcp, r#""192.0.2.10/24""#, "8080", "80"),
        &port(tcp, r#""localhost""#, "8080", "80"),
        &port(tcp, "[192,0,2,10]", "8080", "80"),
        // ポートは 1〜65535 の整数だけ。
        &port(tcp, addr, "0", "80"),
        &port(tcp, addr, "65536", "80"),
        &port(tcp, addr, "-1", "80"),
        &port(tcp, addr, "80.0", "80"),
        &port(tcp, addr, r#""8080""#, "80"),
        &port(tcp, addr, "null", "80"),
        &port(tcp, addr, "8080", "0"),
        &port(tcp, addr, "8080", "65536"),
    ] {
        // 正しい要素の後ろにあっても断る。
        assert_request_rejected(&body(&format!("[{good},{entry}]")));
    }
}

/// SEC-1・REPAIR-2・#5822: attach の応答の netns は、欄の省略・`null`・未知の欄・配列形・範囲外の数を拒否し、
/// パスは 4096 バイトちょうどまでの絶対パスだけを受ける。
#[test]
fn sec1_5822_attached_netns_is_required_and_bounded() {
    let body = |netns: &str| {
        format!(
            r#"{{"attached":{{"network":"app","container":"web-1","address":"10.89.1.2/24","gateway":null{netns}}}}}"#
        )
    };
    let with_path = |path: &str| {
        body(&format!(
            r#","netns":{{"name":"web-1","path":"{path}","dev":4,"ino":5}}"#
        ))
    };
    let longest = format!("/{}", "n".repeat(4095));
    let wire = format!(
        r#"{{"response":{{"id":1,"body":{}}}}}"#,
        with_path(&longest)
    );
    assert_eq!(
        decode_wire::<NetworkResponse>(&wire),
        Ok(ControlMessage::Response {
            id: MessageId::new(1),
            body: NetworkResponse::Attached(NetworkAttachedBody {
                network: name(),
                container: container(),
                address: cidr("10.89.1.2", 24),
                gateway: None,
                netns: netns(&longest, 4, 5),
            }),
        })
    );
    for path in [&format!("{longest}n"), "", "run/n/web-1", r"/run/n\u0000"] {
        assert_response_rejected(&with_path(path));
    }
    for netns in [
        "",
        r#","netns":null"#,
        r#","netns":["web-1","/n",4,5]"#,
        r#","netns":{"name":"web-1","path":"/n","dev":4,"ino":5,"x":0}"#,
        r#","netns":{"path":"/n","dev":4,"ino":5}"#,
        r#","netns":{"name":"web-1","dev":4,"ino":5}"#,
        r#","netns":{"name":"web-1","path":"/n","ino":5}"#,
        r#","netns":{"name":"web-1","path":"/n","dev":4}"#,
        r#","netns":{"name":"../n","path":"/n","dev":4,"ino":5}"#,
        r#","netns":{"name":"web-1","path":"/n","dev":-1,"ino":5}"#,
        r#","netns":{"name":"web-1","path":"/n","dev":4,"ino":18446744073709551616}"#,
    ] {
        assert_response_rejected(&body(netns));
    }
    let secret = NetworkRpcNetnsPath::new("secret/path").expect_err("relative");
    assert_eq!(
        secret.message(),
        "netns path must be absolute without NUL and within the length limit"
    );
}

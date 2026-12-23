//! ネットワーク操作の要求・応答 DTO（`network_rpc`）がフレームのワイヤー表現を通っても保たれ、不正入力を拒否する
//! ことの結合試験（#4721・PLUG-1・NET-1・REPAIR-2・SEC-1）。公開 API だけを使い、バイト列を具体値で照合する。

use fandhe_container_plugin::{
    ControlMessage, Frame, MessageId, NetworkAttachBody, NetworkAttachedBody, NetworkBody,
    NetworkMemberBody, NetworkNameBody, NetworkRequest, NetworkResponse, NetworkRpcCidr,
    NetworkRpcName, PROTOCOL_VERSION, PluginErrorCode, RuntimeId, decode_message, encode_message,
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

fn member() -> NetworkMemberBody {
    NetworkMemberBody {
        network: name(),
        container: container(),
    }
}

/// 要求の全 variant と、エンベロープ込みのペイロード（id は 1）。
fn requests() -> Vec<(NetworkRequest, &'static str)> {
    let attach = |address| {
        NetworkRequest::Attach(NetworkAttachBody {
            network: name(),
            container: container(),
            address,
        })
    };
    vec![
        (
            NetworkRequest::CreateNetwork(network()),
            r#"{"request":{"id":1,"body":{"create_network":{"name":"app","subnet":"10.89.1.0/24"}}}}"#,
        ),
        (
            attach(None),
            r#"{"request":{"id":1,"body":{"attach":{"network":"app","container":"web-1","address":null}}}}"#,
        ),
        (
            attach(Some(cidr("10.89.1.7", 24))),
            r#"{"request":{"id":1,"body":{"attach":{"network":"app","container":"web-1","address":"10.89.1.7/24"}}}}"#,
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
    let attached = |address, gateway| {
        NetworkResponse::Attached(NetworkAttachedBody {
            network: name(),
            container: container(),
            address,
            gateway,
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
            ),
            r#"{"response":{"id":1,"body":{"attached":{"network":"app","container":"web-1","address":"10.89.1.2/24","gateway":"10.89.1.1"}}}}"#,
        ),
        (
            attached(cidr("fd00::2", 64), None),
            r#"{"response":{"id":1,"body":{"attached":{"network":"app","container":"web-1","address":"fd00::2/64","gateway":null}}}}"#,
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
/// attach のネットワーク名・コンテナ ID・アドレス・ゲートウェイも欠けない。フレームの版は 2 のまま。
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
        r#"{"attach":{"network":"app","container":"web-1","address":null,"x":0}}"#,
        r#"{"detach":{"network":"app","container":"web-1","x":0}}"#,
        r#"{"delete_network":{"name":"app","x":0}}"#,
        r#"{"create_network":["app","10.89.1.0/24"]}"#,
        r#"{"attach":["app","web-1",null]}"#,
        r#"{"detach":["app","web-1"]}"#,
        r#"{"delete_network":["app"]}"#,
        r#"["ping"]"#,
        r#"{"attach":{"network":"app","container":"web-1"}}"#,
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
        r#"{"attached":{"network":"app","container":"web-1","address":"10.89.1.2/24","gateway":null,"x":0}}"#,
        r#"{"detached":{"network":"app","container":"web-1","x":0}}"#,
        r#"{"network_deleted":{"name":"app","x":0}}"#,
        r#"{"network_created":["app","10.89.1.0/24"]}"#,
        r#"{"attached":["app","web-1","10.89.1.2/24",null]}"#,
        r#"{"detached":["app","web-1"]}"#,
        r#"{"network_deleted":["app"]}"#,
        r#"{"attached":{"network":"app","container":"web-1","address":"10.89.1.2/24"}}"#,
        r#"{"attached":{"network":"app","container":"web-1","address":null,"gateway":null}}"#,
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
            r#"{{"attach":{{"network":"{network}","container":"{container}","address":"{address}"}}}}"#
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
            r#"{{"attached":{{"network":"n","container":"c","address":"10.89.1.2/24","gateway":"{gateway}"}}}}"#
        ));
    }
}

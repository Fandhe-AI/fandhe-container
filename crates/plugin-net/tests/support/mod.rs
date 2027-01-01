//! RPC の結合試験の共有部品: 起動側（bind する側）の socket・要求 1 往復・受け入れてはならないフレームの表。

#[path = "leftover_helpers.rs"]
mod leftover_helpers;

use std::collections::BTreeMap;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::time::Duration;

use fandhe_container_plugin::{
    ControlMessage, FRAME_HEADER_LEN, Frame, FrameHeader, JsonLinesPeerAuthObserver,
    MAX_PAYLOAD_LEN, MessageId, NetworkAttachBody, NetworkBody, NetworkMemberBody, NetworkNameBody,
    NetworkPublishBody, NetworkRequest, NetworkResponse, NetworkRpcCidr, NetworkRpcName,
    NetworkRpcPortProtocol, NetworkRpcPublishes, PROTOCOL_VERSION, PluginError, PluginErrorCode,
    RpcTimeout, RuntimeId, UdsListener, UdsStream, decode_message, encode_message,
};

/// 排他作成した 0700 のディレクトリに bind した起動側。`sun_path` の上限に収めるため `/tmp` 直下に置く。
pub struct Host {
    listener: UdsListener,
    dir: PathBuf,
}

impl Host {
    pub fn bind() -> Self {
        let dir = (0..1000u32)
            .map(|n| PathBuf::from(format!("/tmp/fc-pnet-{}-{n}", std::process::id())))
            .find(|p| match std::fs::DirBuilder::new().mode(0o700).create(p) {
                Ok(()) => true,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
                Err(e) => panic!("create test dir: {e}"),
            })
            .expect("too many stale test directories");
        let listener = UdsListener::bind(&dir.join("p.sock")).expect("bind");
        Self { listener, dir }
    }

    pub fn socket(&self) -> PathBuf {
        self.dir.join("p.sock")
    }

    /// 同じディレクトリの下の、まだ無い状態ルートのパス。
    #[allow(dead_code)] // `rpc.rs` は使わない。
    pub fn state_root(&self) -> PathBuf {
        self.dir.join("state")
    }

    /// 接続を 1 件受ける。同一 UID なので peer 認証の拒否は 0 件（PLUG-12）。
    pub fn accept(&self) -> UdsStream {
        let mut observer = JsonLinesPeerAuthObserver::new();
        let stream = self
            .listener
            .accept(Duration::from_secs(20), &mut observer)
            .expect("accept");
        assert_eq!(observer.len(), 0);
        stream
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        leftover_helpers::kill_leftover_helpers(&self.dir);
        let _ = std::fs::remove_dir_all(&self.dir); // 排他作成した自前のディレクトリのみ
    }
}

/// 1 要求を送り、同じ ID の応答を受ける。`Error` 応答は（コード, 文言）で返す。
#[track_caller]
pub fn call(
    stream: &mut UdsStream,
    id: u64,
    body: NetworkRequest,
) -> Result<NetworkResponse, (PluginErrorCode, String)> {
    let id = MessageId::new(id);
    let frame = encode_message(&ControlMessage::Request { id, body }).expect("encode");
    stream
        .write_frame(&frame, RpcTimeout::default())
        .expect("write");
    let reply = stream.read_frame(RpcTimeout::default()).expect("read");
    match decode_message(&reply).expect("decode") {
        ControlMessage::Response { id: got, body } if got == id => Ok(body),
        ControlMessage::Error { id: got, error } if got == id => {
            Err((error.code(), error.message().to_owned()))
        }
        other => panic!("unexpected reply: {other:?}"),
    }
}

/// 応答せずに切断されたことを確かめる。
#[track_caller]
pub fn assert_disconnected(stream: &mut UdsStream, case: &str) {
    let error = stream
        .read_frame(RpcTimeout::default())
        .expect_err("connection must be closed");
    assert_eq!(error.code(), PluginErrorCode::Unavailable, "{case}");
}

pub fn name(s: &str) -> NetworkRpcName {
    NetworkRpcName::new(s).expect("name")
}

pub fn cidr(addr: &str, prefix: u8) -> NetworkRpcCidr {
    NetworkRpcCidr::new(addr.parse().expect("addr"), prefix).expect("cidr")
}

pub fn create(network: &str, addr: &str, prefix: u8) -> NetworkRequest {
    NetworkRequest::CreateNetwork(NetworkBody {
        name: name(network),
        subnet: cidr(addr, prefix),
    })
}

pub fn delete(network: &str) -> NetworkRequest {
    NetworkRequest::DeleteNetwork(NetworkNameBody {
        name: name(network),
    })
}

/// コンテナ `c1` の接続。
pub fn attach(network: &str) -> NetworkRequest {
    attach_container(network, "c1")
}

pub fn attach_container(network: &str, container: &str) -> NetworkRequest {
    attach_publishing(network, container, vec![])
}

/// `publish` の公開つきの接続。
pub fn attach_publishing(
    network: &str,
    container: &str,
    publish: Vec<NetworkPublishBody>,
) -> NetworkRequest {
    NetworkRequest::Attach(NetworkAttachBody {
        network: name(network),
        container: RuntimeId::new(container).expect("id"),
        address: None,
        publish: NetworkRpcPublishes::new(publish).expect("publish"),
    })
}

/// `host_addr:host_port` をコンテナの 80 番へ転送する TCP の公開。
pub fn publish_tcp(host_addr: &str, host_port: u16) -> NetworkPublishBody {
    NetworkPublishBody {
        protocol: NetworkRpcPortProtocol::Tcp,
        host_addr: host_addr.parse().expect("addr"),
        host_port: host_port.try_into().expect("port"),
        container_port: 80.try_into().expect("port"),
    }
}

/// コンテナ `c1` の切り離し。
pub fn detach(network: &str) -> NetworkRequest {
    detach_container(network, "c1")
}

pub fn detach_container(network: &str, container: &str) -> NetworkRequest {
    NetworkRequest::Detach(NetworkMemberBody {
        network: name(network),
        container: RuntimeId::new(container).expect("id"),
    })
}

/// 応答せずに切断すべき入力（説明, バイト列, 受信ループの終了コード）。壊れたフレーム・上限超過・復号できない本体。
pub fn rejected_frames() -> Vec<(&'static str, Vec<u8>, PluginErrorCode)> {
    let bytes = |frame: Result<Frame, PluginError>| frame.expect("encode").encode();
    let request = |body: &str| {
        bytes(encode_message(&ControlMessage::Request {
            id: MessageId::new(1),
            body: body.to_owned(),
        }))
    };
    const PORT: &str =
        r#"{"protocol":"tcp","host_addr":"192.0.2.10","host_port":8080,"container_port":80}"#;
    let attach_with = |publish: &str| {
        let body = format!(
            r#"{{"request":{{"id":1,"body":{{"attach":{{"network":"web","container":"c1","address":null{publish}}}}}}}}}"#
        );
        bytes(Frame::new(body.into_bytes()))
    };
    let flip_last = |mut bytes: Vec<u8>| {
        *bytes.last_mut().expect("not empty") ^= 1;
        bytes
    };
    let long_name = "a".repeat(65);
    assert_eq!(raw_header(5), FrameHeader::new(5).expect("hdr").to_bytes());
    vec![
        (
            "header crc",
            flip_last(FrameHeader::new(0).expect("hdr").to_bytes().to_vec()),
            PluginErrorCode::DataLoss,
        ),
        (
            "payload checksum",
            flip_last(request("ping")),
            PluginErrorCode::DataLoss,
        ),
        (
            "payload over limit",
            raw_header(MAX_PAYLOAD_LEN + 1).to_vec(),
            PluginErrorCode::InvalidArgument,
        ),
        (
            "unknown operation",
            request("bogus"),
            PluginErrorCode::InvalidArgument,
        ),
        (
            "name over limit",
            bytes(encode_message(&ControlMessage::Request {
                id: MessageId::new(1),
                body: BTreeMap::from([(
                    "delete_network",
                    BTreeMap::from([("name", long_name.as_str())]),
                )]),
            })),
            PluginErrorCode::InvalidArgument,
        ),
        (
            "attach without publish",
            attach_with(""),
            PluginErrorCode::InvalidArgument,
        ),
        (
            "attach with 65 published ports",
            attach_with(&format!(r#","publish":[{}]"#, vec![PORT; 65].join(","))),
            PluginErrorCode::InvalidArgument,
        ),
        (
            "attach with a zero port",
            attach_with(&format!(r#","publish":[{}]"#, PORT.replace("8080", "0"))),
            PluginErrorCode::InvalidArgument,
        ),
        (
            "response instead of request",
            bytes(encode_message(&ControlMessage::Response {
                id: MessageId::new(1),
                body: NetworkResponse::Pong,
            })),
            PluginErrorCode::InvalidArgument,
        ),
    ]
}

/// 上限を超える長さでも CRC の正しいヘッダ（`FrameHeader::new` は上限超過を作れない）。
fn raw_header(payload_len: u32) -> [u8; FRAME_HEADER_LEN] {
    let l = payload_len.to_le_bytes();
    let p = [PROTOCOL_VERSION, l[0], l[1], l[2], l[3]];
    let crc = !p.iter().fold(!0u32, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |c, _| {
            (c >> 1) ^ (0x82F6_3B78 * (c & 1))
        })
    });
    let c = crc.to_le_bytes();
    [p[0], p[1], p[2], p[3], p[4], c[0], c[1], c[2], c[3]]
}

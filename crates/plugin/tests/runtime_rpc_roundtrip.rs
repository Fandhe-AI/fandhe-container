//! ランタイム操作の要求・応答 DTO（`runtime_rpc`）がフレームのワイヤー表現を通っても保たれ、
//! 不正入力を拒否することの結合試験（#4662・#2232 の W1・PLUG-1・PLUG-2・REPAIR-2・SEC-1）。
//!
//! 公開 API（`RuntimeRequest`・`RuntimeResponse`・`encode_message`・`decode_message`・`Frame`）だけを使い、
//! core 側 proxy と plugin バイナリが交わすバイト列（エンベロープ込みの JSON）を具体値で照合する。

use std::num::NonZeroU32;

use fandhe_container_plugin::{
    CHECKSUM_LEN, ControlMessage, CreateBody, DeleteBody, FRAME_HEADER_LEN, Frame, FrameHeader,
    IdBody, KillBody, MessageId, PROTOCOL_VERSION, PluginErrorCode,
    RUNTIME_ANNOTATIONS_MAX_ENTRIES, RUNTIME_ID_MAX_BYTES, RUNTIME_SIGNAL_MAX,
    RUNTIME_STOP_GRACE_MAX_MS, RuntimeAnnotations, RuntimeBundle, RuntimeId, RuntimeKillTarget,
    RuntimeRequest, RuntimeResponse, RuntimeSignal, RuntimeState, StatusBody, StopBody,
    StopGraceMillis, decode_message, encode_message,
};

fn id() -> RuntimeId {
    RuntimeId::new("web-1").expect("id")
}

/// 要求の全 variant と、エンベロープ込みのワイヤーのペイロード（id は 1）。
fn requests() -> Vec<(RuntimeRequest, &'static str)> {
    vec![
        (
            RuntimeRequest::Create(CreateBody {
                id: id(),
                bundle: RuntimeBundle::new("/var/lib/b").expect("bundle"),
                annotations: RuntimeAnnotations::new([
                    ("app".to_string(), "front".to_string()),
                    (
                        "io.fandhe.container.options-generation".to_string(),
                        "3".to_string(),
                    ),
                ])
                .expect("annotations"),
                instance: Some(7),
            }),
            r#"{"request":{"id":1,"body":{"create":{"id":"web-1","bundle":"/var/lib/b","annotations":{"app":"front","io.fandhe.container.options-generation":"3"},"instance":7}}}}"#,
        ),
        (
            RuntimeRequest::Start(IdBody { id: id() }),
            r#"{"request":{"id":1,"body":{"start":{"id":"web-1"}}}}"#,
        ),
        (
            RuntimeRequest::Kill(KillBody {
                id: id(),
                signal: RuntimeSignal::new(9).expect("signal"),
                target: RuntimeKillTarget::AllProcesses,
                stop_intent: false,
            }),
            r#"{"request":{"id":1,"body":{"kill":{"id":"web-1","signal":9,"target":"all_processes"}}}}"#,
        ),
        (
            RuntimeRequest::Stop(StopBody {
                id: id(),
                signal: RuntimeSignal::new(15).expect("signal"),
                grace_ms: StopGraceMillis::new(10_000).expect("grace"),
            }),
            r#"{"request":{"id":1,"body":{"stop":{"id":"web-1","signal":15,"grace_ms":10000}}}}"#,
        ),
        (
            RuntimeRequest::Delete(DeleteBody {
                id: id(),
                force: false,
            }),
            r#"{"request":{"id":1,"body":{"delete":{"id":"web-1","force":false}}}}"#,
        ),
        (
            RuntimeRequest::State(IdBody { id: id() }),
            r#"{"request":{"id":1,"body":{"state":{"id":"web-1"}}}}"#,
        ),
        (
            RuntimeRequest::Ping,
            r#"{"request":{"id":1,"body":"ping"}}"#,
        ),
    ]
}

/// 応答の全 variant と、エンベロープ込みのワイヤーのペイロード（id は 1）。
fn responses() -> Vec<(RuntimeResponse, &'static str)> {
    vec![
        (
            RuntimeResponse::Status(StatusBody {
                id: id(),
                state: RuntimeState::Running,
                pid: NonZeroU32::new(42),
                exit_code: None,
                instance: Some(7),
            }),
            r#"{"response":{"id":1,"body":{"status":{"id":"web-1","state":"running","pid":42,"exit_code":null,"instance":7}}}}"#,
        ),
        (
            RuntimeResponse::Status(StatusBody {
                id: id(),
                state: RuntimeState::Stopped,
                pid: None,
                exit_code: Some(137),
                instance: None,
            }),
            r#"{"response":{"id":1,"body":{"status":{"id":"web-1","state":"stopped","pid":null,"exit_code":137,"instance":null}}}}"#,
        ),
        (
            RuntimeResponse::Deleted(IdBody { id: id() }),
            r#"{"response":{"id":1,"body":{"deleted":{"id":"web-1"}}}}"#,
        ),
        (
            RuntimeResponse::Pong,
            r#"{"response":{"id":1,"body":"pong"}}"#,
        ),
    ]
}

/// バイト列を 1 フレームのワイヤーへ包み、`Frame::decode` を通して復号する（受信側と同じ経路）。
fn decode_wire<T: serde::de::DeserializeOwned>(
    payload: &[u8],
) -> Result<ControlMessage<T>, PluginErrorCode> {
    let wire = Frame::new(payload.to_vec()).map_err(|e| e.code())?.encode();
    let frame = Frame::decode(&wire).map_err(|e| e.code())?;
    decode_message(&frame).map_err(|e| e.code())
}

/// PLUG-1・PLUG-2・#4662: 要求の全 variant が、フレームのワイヤーを通して具体的なペイロードと一致し、同じ値に戻る。
#[test]
fn plug2_4662_requests_roundtrip_through_frame_wire_with_exact_payload() {
    for (body, payload) in requests() {
        let msg = ControlMessage::Request {
            id: MessageId::new(1),
            body,
        };
        let frame = encode_message(&msg).expect("encode");
        assert_eq!(std::str::from_utf8(frame.payload()), Ok(payload));
        let back = Frame::decode(&frame.encode()).expect("frame decode");
        assert_eq!(
            decode_message::<RuntimeRequest>(&back).expect("decode"),
            msg
        );
        assert_eq!(decode_wire::<RuntimeRequest>(payload.as_bytes()), Ok(msg));
    }
}

/// PLUG-1・PLUG-2・#4662: 応答の全 variant が、フレームのワイヤーを通して具体的なペイロードと一致し、同じ値に戻る。
#[test]
fn plug2_4662_responses_roundtrip_through_frame_wire_with_exact_payload() {
    for (body, payload) in responses() {
        let msg = ControlMessage::Response {
            id: MessageId::new(1),
            body,
        };
        let frame = encode_message(&msg).expect("encode");
        assert_eq!(std::str::from_utf8(frame.payload()), Ok(payload));
        let back = Frame::decode(&frame.encode()).expect("frame decode");
        assert_eq!(
            decode_message::<RuntimeResponse>(&back).expect("decode"),
            msg
        );
        assert_eq!(decode_wire::<RuntimeResponse>(payload.as_bytes()), Ok(msg));
    }
}

/// PLUG-2・SEC-1・#4662: 未知の欄・未知の操作・配列形の本体・必須欄の欠け（`null` でなく省略）を `InvalidArgument` で拒否する。
#[test]
fn sec1_4662_unknown_fields_and_malformed_bodies_are_rejected() {
    for bad in [
        r#"{"request":{"id":1,"body":{"start":{"id":"web-1","extra":1}}}}"#,
        r#"{"request":{"id":1,"body":{"create":{"id":"c","bundle":"/b","annotations":{},"instance":null,"label":"x"}}}}"#,
        r#"{"request":{"id":1,"body":{"create":{"id":"c","bundle":"/b","annotations":{}}}}}"#,
        r#"{"request":{"id":1,"body":{"start":["web-1"]}}}"#,
        r#"{"request":{"id":1,"body":{"exec":{"id":"web-1"}}}}"#,
        r#"{"request":{"id":1,"body":{"kill":{"id":"web-1","signal":9,"target":"pod"}}}}"#,
        r#"{"request":{"id":1,"body":["start","web-1"]}}"#,
        // 版 1 の暫定本体（`Vec<String>`）は版 2 の DTO として読めない。
        r#"{"request":{"id":1,"body":["ping"]}}"#,
    ] {
        assert_eq!(
            decode_wire::<RuntimeRequest>(bad.as_bytes()),
            Err(PluginErrorCode::InvalidArgument),
            "{bad}"
        );
    }
    for bad in [
        r#"{"response":{"id":1,"body":{"status":{"id":"web-1","state":"running","pid":42,"exit_code":null,"instance":7,"x":0}}}}"#,
        r#"{"response":{"id":1,"body":{"status":{"id":"web-1","state":"running","pid":42,"exit_code":null}}}}"#,
        r#"{"response":{"id":1,"body":{"status":{"id":"web-1","state":"running","pid":0,"exit_code":null,"instance":null}}}}"#,
        r#"{"response":{"id":1,"body":{"deleted":["web-1"]}}}"#,
    ] {
        assert_eq!(
            decode_wire::<RuntimeResponse>(bad.as_bytes()),
            Err(PluginErrorCode::InvalidArgument),
            "{bad}"
        );
    }
}

/// REPAIR-2・SEC-1・#4662: 各上限はちょうどを受け、1 超えをフレーム経由の復号で `InvalidArgument` にする。
#[test]
fn repair2_4662_limits_accept_boundary_and_reject_over_through_wire() {
    let create = |id: &str, annotations: &str| {
        format!(
            r#"{{"request":{{"id":1,"body":{{"create":{{"id":"{id}","bundle":"/b","annotations":{annotations},"instance":null}}}}}}}}"#
        )
    };
    let ok = |p: String| decode_wire::<RuntimeRequest>(p.as_bytes()).map(|_| ());
    let max_id = "a".repeat(RUNTIME_ID_MAX_BYTES);
    assert_eq!(ok(create(&max_id, "{}")), Ok(()));
    assert_eq!(
        ok(create(&format!("{max_id}a"), "{}")),
        Err(PluginErrorCode::InvalidArgument)
    );
    let many = |n: usize| {
        let entries: Vec<String> = (0..n).map(|i| format!(r#""k{i}":"""#)).collect();
        format!("{{{}}}", entries.join(","))
    };
    assert_eq!(
        ok(create("c", &many(RUNTIME_ANNOTATIONS_MAX_ENTRIES))),
        Ok(())
    );
    assert_eq!(
        ok(create("c", &many(RUNTIME_ANNOTATIONS_MAX_ENTRIES + 1))),
        Err(PluginErrorCode::InvalidArgument)
    );
    assert_eq!(
        ok(create("c", r#"{"k":"1","k":"2"}"#)),
        Err(PluginErrorCode::InvalidArgument)
    );
    let kill = |n: u64| {
        format!(
            r#"{{"request":{{"id":1,"body":{{"kill":{{"id":"c","signal":{n},"target":"init"}}}}}}}}"#
        )
    };
    assert_eq!(ok(kill(u64::from(RUNTIME_SIGNAL_MAX))), Ok(()));
    assert_eq!(
        ok(kill(u64::from(RUNTIME_SIGNAL_MAX) + 1)),
        Err(PluginErrorCode::InvalidArgument)
    );
    assert_eq!(ok(kill(0)), Err(PluginErrorCode::InvalidArgument));
    let stop = |ms: u64| {
        format!(
            r#"{{"request":{{"id":1,"body":{{"stop":{{"id":"c","signal":15,"grace_ms":{ms}}}}}}}}}"#
        )
    };
    assert_eq!(ok(stop(RUNTIME_STOP_GRACE_MAX_MS)), Ok(()));
    assert_eq!(
        ok(stop(RUNTIME_STOP_GRACE_MAX_MS + 1)),
        Err(PluginErrorCode::InvalidArgument)
    );
}

/// CRC-32C（Castagnoli・反射多項式 0x82F63B78）。版 1 のヘッダを CRC ごと正しく作るためだけに使う。
fn crc32c(parts: &[&[u8]]) -> u32 {
    let mut crc = !0u32;
    for b in parts.iter().flat_map(|p| p.iter()) {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// PLUG-2・#4662: 版 1 のフレームは、ヘッダ CRC・トレーラとも正しくても `Unimplemented` で拒否する
/// （暫定の `Vec<String>` 本体を版 2 の DTO として誤読しない）。
#[test]
fn plug2_4662_version_1_frame_is_rejected_even_when_checksums_are_valid() {
    assert_eq!(PROTOCOL_VERSION, 2);
    let msg = ControlMessage::Request {
        id: MessageId::new(1),
        body: RuntimeRequest::Ping,
    };
    let mut wire = encode_message(&msg).expect("encode").encode();
    let len = wire.len();
    // 自作の CRC が本物のヘッダ CRC と一致することを先に確かめる（偽の CRC で別の理由に落ちる試験にしない）。
    let v2 = FrameHeader::new(u32::try_from(len - FRAME_HEADER_LEN - CHECKSUM_LEN).expect("len"))
        .expect("h");
    let v2 = v2.to_bytes();
    assert_eq!(
        crc32c(&[&v2[..5]]).to_le_bytes(),
        [v2[5], v2[6], v2[7], v2[8]]
    );

    wire[0] = 1;
    let header_crc = crc32c(&[&wire[..5]]).to_le_bytes();
    wire[5..FRAME_HEADER_LEN].copy_from_slice(&header_crc);
    let trailer = crc32c(&[&wire[..5], &wire[FRAME_HEADER_LEN..len - CHECKSUM_LEN]]).to_le_bytes();
    wire[len - CHECKSUM_LEN..].copy_from_slice(&trailer);

    let e = Frame::decode(&wire).expect_err("version 1 must be rejected");
    assert_eq!(e.code(), PluginErrorCode::Unimplemented);
    assert_eq!(
        e.message(),
        "unsupported frame version 1; supported version is 2"
    );
}

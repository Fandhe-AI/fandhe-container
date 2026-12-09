//! plugin-macos の結合試験が共有する型つき要求の組み立て（#4691・PLUG-1）。
//!
//! `frame_loop.rs`・`e2e.rs`・`peer_auth.rs` が `#[path]` で取り込む（peer_auth・frame_loop は一部だけ使うため、
//! 使わない項目にだけ理由つきで `dead_code` を許す）。bundle は `dir/<name>/config.json` を書いて作る。

use std::path::Path;

use fandhe_container_plugin::{
    ControlMessage, CreateBody, DeleteBody, Frame, IdBody, KillBody, MessageId, PluginErrorCode,
    RuntimeAnnotations, RuntimeBundle, RuntimeId, RuntimeKillTarget, RuntimeRequest,
    RuntimeResponse, RuntimeSignal, RuntimeState, StatusBody, StopBody, StopGraceMillis,
    encode_message,
};

/// ゲスト側が用意する種類だけを持つ普通の `config.json`。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub const PLAIN: &str = r#"{"ociVersion":"1.2.0","process":{"args":["sh"]},
    "root":{"path":"rootfs","readonly":true},
    "mounts":[{"destination":"/proc","type":"proc","source":"proc"},
              {"destination":"/dev","type":"tmpfs","source":"tmpfs","options":["nosuid"]}]}"#;

/// `dir` をゲストの `/mnt/fandhe/b`（タグ `b`・読み取り専用）へ写す共有。bundle の create に要る（#2281・MAC-4）。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn shares(dir: &Path) -> fandhe_container_platform_macos::virtiofs::VirtiofsSharesSpec {
    use fandhe_container_platform_macos::guest_mount::GuestMountPoint;
    use fandhe_container_platform_macos::virtiofs::{
        ShareAccess, SharedDirectoryPath, VirtiofsShareSpec, VirtiofsSharesSpec, VirtiofsTag,
    };
    let share = VirtiofsShareSpec::new(
        VirtiofsTag::try_new("b").expect("tag"),
        SharedDirectoryPath::try_new(dir).expect("host dir"),
        ShareAccess::ReadOnly,
    )
    .with_guest_mount(GuestMountPoint::try_new("/mnt/fandhe/b").expect("mount"));
    VirtiofsSharesSpec::try_new(vec![share]).expect("shares")
}

pub fn rid(id: &str) -> RuntimeId {
    RuntimeId::new(id).expect("id")
}

/// `dir/name/config.json` に `config` を書いた bundle。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn bundle(dir: &Path, name: &str, config: &str) -> RuntimeBundle {
    let b = dir.join(name);
    std::fs::create_dir_all(&b).expect("bundle dir");
    std::fs::write(b.join("config.json"), config).expect("config.json");
    RuntimeBundle::new(b.to_str().expect("utf8")).expect("bundle")
}

#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn create(id: &str, bundle: &RuntimeBundle, instance: Option<u64>) -> RuntimeRequest {
    RuntimeRequest::Create(CreateBody {
        id: rid(id),
        bundle: bundle.clone(),
        annotations: RuntimeAnnotations::default(),
        instance,
    })
}

#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn start(id: &str) -> RuntimeRequest {
    RuntimeRequest::Start(IdBody { id: rid(id) })
}

#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn stop(id: &str) -> RuntimeRequest {
    RuntimeRequest::Stop(StopBody {
        id: rid(id),
        signal: RuntimeSignal::new(15).expect("signal"),
        grace_ms: StopGraceMillis::new(5_000).expect("grace"),
    })
}

#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn delete(id: &str) -> RuntimeRequest {
    RuntimeRequest::Delete(DeleteBody {
        id: rid(id),
        force: false,
    })
}

#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn state(id: &str) -> RuntimeRequest {
    RuntimeRequest::State(IdBody { id: rid(id) })
}

/// 全プロセス宛ての kill（macOS では中継せず `UNIMPLEMENTED`）。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn kill_all(id: &str) -> RuntimeRequest {
    RuntimeRequest::Kill(KillBody {
        id: rid(id),
        signal: RuntimeSignal::new(9).expect("signal"),
        target: RuntimeKillTarget::AllProcesses,
        stop_intent: false,
    })
}

/// 登録の無い id への kill・delete・state（中継の前に `NOT_FOUND` で断られる。MAC-4）。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn unregistered_ops(id: &str) -> [RuntimeRequest; 3] {
    [
        RuntimeRequest::Kill(KillBody {
            id: rid(id),
            signal: RuntimeSignal::new(9).expect("signal"),
            target: RuntimeKillTarget::Init,
            stop_intent: false,
        }),
        RuntimeRequest::Delete(DeleteBody {
            id: rid(id),
            force: false,
        }),
        RuntimeRequest::State(IdBody { id: rid(id) }),
    ]
}

/// pid・終了コードなしの状態応答。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn status(id: &str, state: RuntimeState, instance: u64) -> RuntimeResponse {
    RuntimeResponse::Status(StatusBody {
        id: rid(id),
        state,
        pid: None,
        exit_code: None,
        instance: Some(instance),
    })
}

pub fn request(id: u64, body: RuntimeRequest) -> Frame {
    encode_message(&ControlMessage::Request {
        id: MessageId::new(id),
        body,
    })
    .expect("encode")
}

/// 成功応答の本体を取り出す（`MessageId` の一致も確かめる）。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn expect_ok(msg: ControlMessage<RuntimeResponse>, want_id: u64) -> RuntimeResponse {
    match msg {
        ControlMessage::Response { id, body } => {
            assert_eq!(id.get(), want_id);
            body
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// エラー応答の (code, message) を取り出す（`MessageId` の一致も確かめる）。
pub fn expect_err(msg: ControlMessage<RuntimeResponse>, want_id: u64) -> (PluginErrorCode, String) {
    match msg {
        ControlMessage::Error { id, error } => {
            assert_eq!(id.get(), want_id);
            (error.code(), error.message().to_string())
        }
        other => panic!("unexpected {other:?}"),
    }
}

/// 登録の無い id への応答（MAC-4・ERR-1）。
#[allow(dead_code, reason = "取り込み元の試験によっては使わない共有補助")]
pub fn not_found() -> (PluginErrorCode, String) {
    (PluginErrorCode::NotFound, "container not found".to_string())
}

//! shim v2 の Create / Start を UDS 越しに通す結合試験（CRI-5・ERR-3・TASK-62.2・MS-7）。
#![cfg(unix)]

#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

use std::collections::HashSet;
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fandhe_container_core::traits::{
    ContainerRuntime, ContainerStatus, CreateRequest, DeleteRequest, DeleteResponse, ErrorCode,
    KillRequest, StartRequest as RtStart, StateRequest, StopRequest, TraitError,
};
use fandhe_container_cri::adapter::RuntimeAdapter;
use fandhe_container_cri::shim_v2::{
    CreateTaskRequest, CreateTaskResponse, FrameHeader, HEADER_LEN, MessageType, ServerConfig,
    ServiceRegistry, StartRequest, StartResponse, TaskApiVersion, TaskService, TtrpcRequest,
    TtrpcResponse, TtrpcServer,
};
use prost::Message;

/// rootful の恒久拒否の固定文言（supervisor の `privilege_gate` と同じ。SEC-5）。
const REFUSAL: &str = "the rootful privilege model is permanently refused by policy (SEC-5)";

/// 作成済み ID を覚えるだけの偽ランタイム。
struct Fake(Mutex<HashSet<String>>);

impl ContainerRuntime for Fake {
    fn create(&self, r: &CreateRequest) -> Result<ContainerStatus, TraitError> {
        if !self.0.lock().unwrap().insert(r.id().as_str().to_owned()) {
            return Err(TraitError::new(ErrorCode::AlreadyExists, "exists"));
        }
        Ok(ContainerStatus::created(r.id().clone(), None))
    }
    fn start(&self, r: &RtStart) -> Result<ContainerStatus, TraitError> {
        if r.id().as_str() == "refused" {
            return Err(TraitError::new(ErrorCode::PermissionDenied, REFUSAL));
        }
        if let "cut" | "whole" = r.id().as_str() {
            let e = TraitError::new(ErrorCode::Unavailable, "launch failed");
            return Err(if r.id().as_str() == "cut" {
                e.with_message_truncated()
            } else {
                e
            });
        }
        Ok(ContainerStatus::running(
            r.id().clone(),
            NonZeroU32::new(777),
        ))
    }
    fn kill(&self, _: &KillRequest) -> Result<ContainerStatus, TraitError> {
        Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
    }
    fn stop(&self, _: &StopRequest) -> Result<ContainerStatus, TraitError> {
        Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
    }
    fn delete(&self, _: &DeleteRequest) -> Result<DeleteResponse, TraitError> {
        Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
    }
    fn state(&self, _: &StateRequest) -> Result<ContainerStatus, TraitError> {
        Err(TraitError::new(ErrorCode::Unimplemented, "unused"))
    }
}

fn call(s: &mut UnixStream, sid: u32, method: &str, payload: Vec<u8>) -> TtrpcResponse {
    TtrpcResponse::decode(&call_raw(s, sid, method, payload)[..]).unwrap()
}

/// 要求を送り、応答の本文を復号せずに返す（未知の欄も見落とさないため）。
fn call_raw(s: &mut UnixStream, sid: u32, method: &str, payload: Vec<u8>) -> Vec<u8> {
    let body = TtrpcRequest {
        service: "containerd.task.v2.Task".into(),
        method: method.into(),
        payload,
        ..Default::default()
    }
    .encode_to_vec();
    let h = FrameHeader::new(body.len() as u32, sid, MessageType::Request, 0).unwrap();
    s.write_all(&h.to_bytes()).unwrap();
    s.write_all(&body).unwrap();
    let mut hb = [0u8; HEADER_LEN];
    s.read_exact(&mut hb).unwrap();
    let h = FrameHeader::from_bytes(&hb).unwrap();
    let mut rb = vec![0u8; h.length() as usize];
    s.read_exact(&mut rb).unwrap();
    rb
}

/// CRI-5・ERR-3: 実ソケット越しに Create → Start が成功し、重複 Create は ALREADY_EXISTS（6）。
#[test]
fn cri5_create_start_over_uds() {
    let root = test_root::test_root("ttrpc", "create-start");
    let path = root.join("s.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let mut reg = ServiceRegistry::new();
    let adapter = RuntimeAdapter::from_runtime(Fake(Mutex::new(HashSet::new())));
    reg.register(Arc::new(TaskService::new(TaskApiVersion::V2, adapter)))
        .unwrap();
    let handle = TtrpcServer::new(reg, ServerConfig::default())
        .serve(listener)
        .unwrap();

    let mut s = UnixStream::connect(&path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let create = CreateTaskRequest {
        id: "c1".into(),
        bundle: "/run/bundle".into(),
        ..Default::default()
    }
    .encode_to_vec();
    let r = call(&mut s, 1, "Create", create.clone());
    assert!(r.status.is_none());
    assert_eq!(CreateTaskResponse::decode(&r.payload[..]).unwrap().pid, 0);

    let start = StartRequest {
        id: "c1".into(),
        exec_id: String::new(),
    }
    .encode_to_vec();
    let r = call(&mut s, 3, "Start", start);
    assert!(r.status.is_none());
    assert_eq!(StartResponse::decode(&r.payload[..]).unwrap().pid, 777);

    let r = call(&mut s, 5, "Create", create);
    assert_eq!(r.status.unwrap().code, 6);

    drop(s);
    drop(handle);
}

/// SEC-5・CRI-5・ERR-3（#4709・PR #4904）: rootful の恒久拒否（`PermissionDenied` と固定文言）が
/// 実ソケット越しの Start で ttrpc の status code 7（PERMISSION_DENIED）と同じ文言で届く。
#[test]
fn sec5_start_rootful_refusal_is_ttrpc_permission_denied() {
    let root = test_root::test_root("ttrpc", "start-refused");
    let path = root.join("s.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let mut reg = ServiceRegistry::new();
    let adapter = RuntimeAdapter::from_runtime(Fake(Mutex::new(HashSet::new())));
    reg.register(Arc::new(TaskService::new(TaskApiVersion::V2, adapter)))
        .unwrap();
    let handle = TtrpcServer::new(reg, ServerConfig::default())
        .serve(listener)
        .unwrap();
    let mut s = UnixStream::connect(&path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    let create = CreateTaskRequest {
        id: "refused".into(),
        bundle: "/run/bundle".into(),
        ..Default::default()
    }
    .encode_to_vec();
    assert!(call(&mut s, 1, "Create", create).status.is_none());
    let start = StartRequest {
        id: "refused".into(),
        exec_id: String::new(),
    }
    .encode_to_vec();
    let status = call(&mut s, 3, "Start", start).status.expect("status");
    assert_eq!(status.code, 7);
    assert_eq!(status.message, REFUSAL);

    drop(s);
    drop(handle);
}

/// ERR-4・ERR-1・REPAIR-2・CRI-5（#5784）: 実ソケット越しの Start の失敗は、`message` の切り詰めの印の有無によらず同じバイト列
/// （`code` 14 と `message` だけ。`details` なし）で届く。印を運ばない理由と、shim の応答に印が無いことが「切り詰めなし」を
/// 意味しないことは `docs/design/shim-v2-truncated-mark.md`。
#[test]
fn err4_5784_start_failure_does_not_carry_the_truncated_mark() {
    let root = test_root::test_root("ttrpc", "start-truncated");
    let path = root.join("s.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let mut reg = ServiceRegistry::new();
    let adapter = RuntimeAdapter::from_runtime(Fake(Mutex::new(HashSet::new())));
    reg.register(Arc::new(TaskService::new(TaskApiVersion::V2, adapter)))
        .unwrap();
    let handle = TtrpcServer::new(reg, ServerConfig::default())
        .serve(listener)
        .unwrap();
    let mut s = UnixStream::connect(&path).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

    for (sid, id) in [(1, "cut"), (5, "whole")] {
        let create = CreateTaskRequest {
            id: id.into(),
            bundle: "/run/bundle".into(),
            ..Default::default()
        }
        .encode_to_vec();
        assert!(call(&mut s, sid, "Create", create).status.is_none(), "{id}");
        let start = StartRequest {
            id: id.into(),
            exec_id: String::new(),
        }
        .encode_to_vec();
        // Response.status（17 バイト）{ code = 14, message = 13 バイト }
        assert_eq!(
            call_raw(&mut s, sid + 2, "Start", start),
            b"\x0a\x11\x08\x0e\x12\x0dlaunch failed",
            "{id}"
        );
    }

    drop(s);
    drop(handle);
}

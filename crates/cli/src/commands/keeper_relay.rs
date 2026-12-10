//! macOS の `start`・`kill` を VM 保持役（`<--root>/@vm-keeper`）へ中継する（設計 4.4 の B。MAC-4・CLI-1）。
//!
//! - 手順: 要求の検証 → plugin の検証と死活確認（`plugin_backend::check_backend`）→ 保持役の起動か確認
//!   （`KeeperClient::ensure_running`）→ 中継（`KeeperClient::relay`）→ 応答の ID・種別・状態の照合
//! - 再送: 保持役が要求を受けていないと確かな `RelayError::NotSent` だけ、起動の確認から 1 回やり直す。
//!   `Unknown`（実行の有無が不明）・`Replied`（plugin が実行した後の失敗を含む）は再送せず失敗で返す
//! - 計測（REPAIR-4）: 起動の確認は `vm_keeper_ensure`、中継は試行ごとに `vm_keeper_relay.<種類>.<結果>` を 1 件、
//!   コマンド全体は `start`・`kill` を 1 件記録する。要求の中身・ID は記録しない
//! - 期限（REPAIR-5）: 1 試行は起動の確認 10 秒と中継 15 秒が上限で、最大 2 試行。実 VM で未計測（#5322）
//! - 未配線: create・delete・state・stop は従来どおり `plugin_backend::unavailable` で止まる
//!   （設計は docs/design/macos-shared-vm.md「#2281 ③ の記録」）

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::oci_runtime::{LifecycleOp, OciRuntimeError};
use fandhe_container_core::state_store::{FileStateStore, StateRoot};
use fandhe_container_core::traits::{ErrorCode, KillTarget, TraitError};
use fandhe_container_plugin::runtime_rpc::{
    IdBody, KillBody, RuntimeId, RuntimeKillTarget, RuntimeRequest, RuntimeResponse, RuntimeSignal,
    RuntimeState, StatusBody,
};
use fandhe_container_supervisor::vm_keeper::client::{
    ENSURE_RUNNING_TIMEOUT_DEFAULT, KeeperClient, RelayError, spawn_keeper,
};
use fandhe_container_supervisor::vm_keeper::protocol::relay_kind;

use super::CliExit;
use super::args::{GlobalArgs, KillArgs, StartArgs};
use super::create_start::{OP_LOG_ENV, build_audit_policy, build_start_request, export_ops};
use super::stop_delete::build_kill_request;

/// 状態ルートの下の保持役の基準ディレクトリ名（`ContainerId` に使えない `@` で始め、状態ストアの一覧に混ざらない）。
const KEEPER_DIR_NAME: &str = "@vm-keeper";
/// CLI の実体と同じディレクトリに置く保持役の実行ファイル名（`PATH` は探さない）。
const KEEPER_FILE_NAME: &str = "fandhe-container-vm-keeper";
/// 中継の試行回数の上限（初回 + `NotSent` のやり直し 1 回）。
const RELAY_ATTEMPTS: u32 = 2;

/// 中継の後に期待する応答の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    /// start: 稼働中だけ受ける（plugin-macos の start は成功で running を返す）。
    Running,
    /// kill: 形の正しい状態ならどれでも受ける（送った後の状態は plugin が観測した値）。
    AnyState,
}

/// 本番入口の macOS の `start`（成功時は何も出さない。OCI の start 互換）。
pub(super) fn run_start(global: &GlobalArgs, args: &StartArgs) -> CliExit {
    run(global, LifecycleOp::Start, "start", || start_request(args))
}

/// 本番入口の macOS の `kill`（成功時は何も出さない。シグナルの語彙は Linux と同じ固定表）。
pub(super) fn run_kill(global: &GlobalArgs, args: &KillArgs) -> CliExit {
    run(global, LifecycleOp::Kill, "kill", || kill_request(args))
}

/// 要求の構築から中継までを通し、計測を書き出して終了コードへ写す。要求が不正なら状態ルートも保持役も触らない。
fn run(
    global: &GlobalArgs,
    op: LifecycleOp,
    op_name: &str,
    build: impl FnOnce() -> Result<(RuntimeRequest, Expect), TraitError>,
) -> CliExit {
    let started = Instant::now();
    let recorder = OpRecorder::new();
    let result = build().and_then(|(req, expect)| {
        super::plugin_backend::check_backend(global)?;
        let base = keeper_base(global)?;
        let client = KeeperClient::new(&base)?;
        let exe = keeper_exe()?;
        relay_with_retry(
            &req,
            expect,
            &recorder,
            || ensure_keeper(&client, &exe, &base, &recorder),
            |r| client.relay(r),
        )
    });
    record(&recorder, op_name, result.is_ok(), started.elapsed());
    export_ops(&recorder, std::env::var_os(OP_LOG_ENV).as_deref());
    match result {
        Ok(()) => CliExit::Success,
        Err(e) => CliExit::Runtime(OciRuntimeError::from_trait_error(op, e)),
    }
}

/// start の要求。`--audit-policy` は保持役の経路で運べないため、指定があれば黙って捨てず `UNIMPLEMENTED` で止める。
fn start_request(args: &StartArgs) -> Result<(RuntimeRequest, Expect), TraitError> {
    let req = build_start_request(args)?;
    if build_audit_policy(args)?.is_some() {
        return Err(TraitError::new(
            ErrorCode::Unimplemented,
            "start --audit-policy is not supported through the vm keeper yet",
        ));
    }
    let id = runtime_id(req.id().as_str())?;
    Ok((RuntimeRequest::Start(IdBody { id }), Expect::Running))
}

/// kill の要求（core の proxy の kill と同じ写し方）。
fn kill_request(args: &KillArgs) -> Result<(RuntimeRequest, Expect), TraitError> {
    let req = build_kill_request(args)?;
    let target = match req.target() {
        KillTarget::Init => RuntimeKillTarget::Init,
        KillTarget::AllProcesses => RuntimeKillTarget::AllProcesses,
        _ => return Err(unencodable()),
    };
    let body = KillBody {
        id: runtime_id(req.id().as_str())?,
        signal: RuntimeSignal::new(req.signal().as_u8()).map_err(|_| unencodable())?,
        target,
        stop_intent: req.stop_intent(),
    };
    Ok((RuntimeRequest::Kill(body), Expect::AnyState))
}

fn runtime_id(id: &str) -> Result<RuntimeId, TraitError> {
    RuntimeId::new(id).map_err(|_| unencodable())
}

fn unencodable() -> TraitError {
    TraitError::new(
        ErrorCode::InvalidArgument,
        "request cannot be encoded for the plugin backend",
    )
}

/// 保持役の基準ディレクトリ `<状態ルート>/@vm-keeper` を 0700 で用意する（既存はそのまま使う）。
///
/// - 状態ルートは `FileStateStore::open` で作成・検証する（所有者・権限・symlink。SEC-1）
/// - 基準ディレクトリ自体の所有者・権限・symlink の検証は `KeeperClient::new` が行う（ここでは作るだけ）
fn keeper_base(global: &GlobalArgs) -> Result<PathBuf, TraitError> {
    use std::os::unix::fs::DirBuilderExt;
    let root = StateRoot::resolve(global.root.clone())?;
    drop(FileStateStore::open(root.clone())?);
    let base = root.path().join(KEEPER_DIR_NAME);
    match std::fs::DirBuilder::new().mode(0o700).create(&base) {
        Ok(()) => Ok(base),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(base),
        Err(_) => Err(TraitError::new(
            ErrorCode::Internal,
            "the vm keeper directory could not be created",
        )),
    }
}

/// CLI の実体と同じディレクトリの保持役の実行ファイル（`PATH`・環境変数による上書きは作らない。supervisor と同じ規則）。
/// 無ければ `FAILED_PRECONDITION`。
fn keeper_exe() -> Result<PathBuf, TraitError> {
    let precondition = || {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "cannot resolve the cli executable path",
        )
    };
    let exe = std::env::current_exe().map_err(|_| precondition())?;
    let path = match exe.parent() {
        Some(dir) if dir.is_absolute() => dir.join(KEEPER_FILE_NAME),
        _ => return Err(precondition()),
    };
    // 起動の失敗（errno の無い `INTERNAL`）と見分けるための事前確認。判定の正は起動そのもの。
    if !path.is_file() {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "the vm keeper executable is not installed next to the cli",
        ));
    }
    Ok(path)
}

/// 保持役が応答するまで確かめ、いなければ起動する（期限は既定の 10 秒）。結果と所要時間を記録する。
/// 起動した子は待たずに手放す（保持役は CLI より長く生きる。drop は kill しない）。
fn ensure_keeper(
    client: &KeeperClient,
    exe: &Path,
    base: &Path,
    recorder: &OpRecorder,
) -> Result<(), TraitError> {
    let started = Instant::now();
    let result = client
        .ensure_running(|| spawn_keeper(exe, base), ENSURE_RUNNING_TIMEOUT_DEFAULT)
        .map(|_| ());
    record(
        recorder,
        "vm_keeper_ensure",
        result.is_ok(),
        started.elapsed(),
    );
    result
}

/// 起動の確認と中継を、`NotSent` のときだけ最大 [`RELAY_ATTEMPTS`] 回まで行う。
///
/// - 戻り値: 応答が要求と一致したときだけ `Ok`
/// - エラー: 起動の確認の失敗はそのまま。中継の失敗は [`relay_failure`] で写す。応答の不一致は `Internal`
fn relay_with_retry(
    req: &RuntimeRequest,
    expect: Expect,
    recorder: &OpRecorder,
    mut ensure: impl FnMut() -> Result<(), TraitError>,
    mut relay: impl FnMut(&RuntimeRequest) -> Result<RuntimeResponse, RelayError>,
) -> Result<(), TraitError> {
    let mut attempt = 1;
    loop {
        ensure()?;
        let started = Instant::now();
        let outcome = relay(req);
        let label = match &outcome {
            Ok(_) => "ok",
            Err(RelayError::NotSent(_)) => "not_sent",
            Err(RelayError::Unknown(_)) => "unknown",
            Err(RelayError::Replied(_)) => "replied",
        };
        let name = format!("vm_keeper_relay.{}.{label}", relay_kind(req));
        record(recorder, &name, outcome.is_ok(), started.elapsed());
        match outcome {
            Ok(resp) => return check_reply(req, expect, resp),
            Err(RelayError::NotSent(_)) if attempt < RELAY_ATTEMPTS => attempt += 1,
            Err(e) => return Err(relay_failure(e)),
        }
    }
}

/// 中継の失敗を CLI のエラーへ写す。`Unknown` は実行されたかもしれないことを文言で示す（code は保つ）。
fn relay_failure(e: RelayError) -> TraitError {
    match e {
        RelayError::NotSent(e) | RelayError::Replied(e) => e,
        RelayError::Unknown(e) => TraitError::new(
            e.code(),
            format!(
                "the vm keeper relay outcome is unknown; the request may have been executed: {}",
                e.message()
            ),
        ),
    }
}

/// 応答が要求と同じ ID の状態で、期待する状態と矛盾しないことを確かめる（種別は `relay` が照合済み）。
fn check_reply(
    req: &RuntimeRequest,
    expect: Expect,
    resp: RuntimeResponse,
) -> Result<(), TraitError> {
    let want = match req {
        RuntimeRequest::Start(IdBody { id }) | RuntimeRequest::Kill(KillBody { id, .. }) => id,
        _ => return Err(mismatch()),
    };
    match resp {
        RuntimeResponse::Status(body)
            if body.id.as_str() == want.as_str() && state_ok(&body, expect) =>
        {
            Ok(())
        }
        _ => Err(mismatch()),
    }
}

/// 状態と pid・終了コードの組が core の proxy の照合（`status_from_body`）と同じ形かを見る。
fn state_ok(body: &StatusBody, expect: Expect) -> bool {
    let shaped = matches!(
        (body.state, body.pid, body.exit_code),
        (RuntimeState::Creating, None, None)
            | (RuntimeState::Created, _, None)
            | (RuntimeState::Running, _, None)
            | (RuntimeState::Stopped, None, _)
    );
    shaped && (expect == Expect::AnyState || body.state == RuntimeState::Running)
}

fn mismatch() -> TraitError {
    TraitError::new(
        ErrorCode::Internal,
        "the vm keeper relay reply does not match the request",
    )
}

fn record(recorder: &OpRecorder, name: &str, ok: bool, elapsed: Duration) {
    if let Ok(name) = OpName::new(name) {
        let outcome = if ok {
            OpOutcome::Success
        } else {
            OpOutcome::Failure
        };
        let _ = recorder.record(&name, outcome, elapsed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rid(s: &str) -> RuntimeId {
        RuntimeId::new(s).expect("id")
    }

    fn start(id: &str) -> RuntimeRequest {
        RuntimeRequest::Start(IdBody { id: rid(id) })
    }

    fn status(id: &str, state: RuntimeState, exit_code: Option<i32>) -> RuntimeResponse {
        RuntimeResponse::Status(StatusBody {
            id: rid(id),
            state,
            pid: None,
            exit_code,
            instance: Some(1),
        })
    }

    fn err(code: ErrorCode) -> TraitError {
        TraitError::new(code, "boom")
    }

    /// 記録された操作名を名前順に返す（名前ごとの成功・失敗の件数つき）。
    fn names(recorder: &OpRecorder) -> Vec<(String, u64, u64)> {
        let mut v: Vec<_> = recorder
            .snapshot()
            .iter()
            .map(|s| (s.name().as_str().to_owned(), s.success(), s.failure()))
            .collect();
        v.sort();
        v
    }

    /// `NotSent` だけ起動の確認から 1 回やり直し、2 回目の成功で `Ok` になる（MAC-4・REPAIR-5）。
    #[test]
    fn mac4_2281_not_sent_retries_once_from_ensure() {
        let recorder = OpRecorder::new();
        let mut ensures = 0;
        let mut replies = vec![
            Ok(status("c1", RuntimeState::Running, None)),
            Err(RelayError::NotSent(err(ErrorCode::Unavailable))),
        ];
        let r = relay_with_retry(
            &start("c1"),
            Expect::Running,
            &recorder,
            || {
                ensures += 1;
                Ok(())
            },
            |_| replies.pop().expect("reply"),
        );
        assert_eq!(r, Ok(()));
        assert_eq!(ensures, 2);
        assert_eq!(
            names(&recorder),
            [
                ("vm_keeper_relay.start.not_sent".to_owned(), 0, 1),
                ("vm_keeper_relay.start.ok".to_owned(), 1, 0),
            ]
        );
    }

    /// `NotSent` が 2 回続いたら 3 回目を送らず、最後の失敗をそのまま返す。
    #[test]
    fn mac4_2281_not_sent_twice_stops_after_two_attempts() {
        let recorder = OpRecorder::new();
        let mut calls = 0;
        let r = relay_with_retry(
            &start("c1"),
            Expect::Running,
            &recorder,
            || Ok(()),
            |_| {
                calls += 1;
                Err(RelayError::NotSent(err(ErrorCode::Unavailable)))
            },
        );
        assert_eq!(r.map_err(|e| e.code()), Err(ErrorCode::Unavailable));
        assert_eq!(calls, 2);
    }

    /// `Unknown`・`Replied` は再送しない（実行済みかもしれない要求を二度実行しない）。`Unknown` は code を保ち、
    /// 実行の可能性を文言で示す。
    #[test]
    fn mac4_2281_unknown_and_replied_are_not_retried() {
        for (e, want_msg) in [
            (
                RelayError::Unknown(err(ErrorCode::Timeout)),
                "the vm keeper relay outcome is unknown; the request may have been executed: boom",
            ),
            (RelayError::Replied(err(ErrorCode::NotFound)), "boom"),
        ] {
            let code = e.error().code();
            let recorder = OpRecorder::new();
            let mut slot = Some(e);
            let mut calls = 0;
            let r = relay_with_retry(
                &start("c1"),
                Expect::Running,
                &recorder,
                || Ok(()),
                |_| {
                    calls += 1;
                    Err(slot.take().expect("one call"))
                },
            );
            let got = r.expect_err("failure");
            assert_eq!((got.code(), got.message()), (code, want_msg));
            assert_eq!(calls, 1);
        }
    }

    /// 起動の確認が失敗したら中継しない（記録は中継の分を足さない）。
    #[test]
    fn mac4_2281_ensure_failure_skips_relay() {
        let recorder = OpRecorder::new();
        let r = relay_with_retry(
            &start("c1"),
            Expect::Running,
            &recorder,
            || Err(err(ErrorCode::PermissionDenied)),
            |_| panic!("relay must not run"),
        );
        assert_eq!(r.map_err(|e| e.code()), Err(ErrorCode::PermissionDenied));
        assert!(names(&recorder).is_empty());
    }

    /// 別 ID・期待と違う状態・形の壊れた状態・別種別の応答は成功にしない（`INTERNAL`）。
    #[test]
    fn mac4_2281_reply_must_match_id_and_state() {
        let kill = RuntimeRequest::Kill(KillBody {
            id: rid("c1"),
            signal: RuntimeSignal::new(15).expect("sig"),
            target: RuntimeKillTarget::Init,
            stop_intent: false,
        });
        let check = |req: &RuntimeRequest, expect, resp| {
            check_reply(req, expect, resp).map_err(|e| (e.code(), e.message().to_owned()))
        };
        let bad = Err((
            ErrorCode::Internal,
            "the vm keeper relay reply does not match the request".to_owned(),
        ));
        assert_eq!(
            check(
                &start("c1"),
                Expect::Running,
                status("c1", RuntimeState::Running, None)
            ),
            Ok(())
        );
        assert_eq!(
            check(
                &start("c1"),
                Expect::Running,
                status("c2", RuntimeState::Running, None)
            ),
            bad
        );
        assert_eq!(
            check(
                &start("c1"),
                Expect::Running,
                status("c1", RuntimeState::Created, None)
            ),
            bad
        );
        assert_eq!(
            check(
                &start("c1"),
                Expect::Running,
                status("c1", RuntimeState::Running, Some(0))
            ),
            bad
        );
        assert_eq!(
            check(&start("c1"), Expect::Running, RuntimeResponse::Pong),
            bad
        );
        assert_eq!(
            check(
                &kill,
                Expect::AnyState,
                status("c1", RuntimeState::Stopped, Some(143))
            ),
            Ok(())
        );
        assert_eq!(
            check(
                &kill,
                Expect::AnyState,
                status("c1", RuntimeState::Creating, Some(1))
            ),
            bad
        );
    }
}

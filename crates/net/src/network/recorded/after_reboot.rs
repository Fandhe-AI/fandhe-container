//! ホストの再起動（boot ID の違い）をまたぐ、記録だけからの detach の本体（NET-1・NET-3・SEC-1・REPAIR-4）。
//!
//! 役割: 通常の `detach_member_recorded_with` は、記録の世代（boot ID と network namespace）が現在と違うと断る
//! （nft のルールハンドルが別の boot のテーブルで再利用されうるため）。再起動後に残るメンバー記録・アドレス・
//! ポート予約（Active・解除中・墓標のすべて）は、その入口では抜けられない。本入口は **boot ID が違うときだけ**
//! それらを回収する。前の boot の bridge・veth・nsfs のマウント・nft テーブルはカーネルから消えているので、
//! 請求書にルールを載せず（`rules = None`。DELRULE を送らない）、カーネルに同名の資源が無いことの確認と、残った
//! 空の pin ファイルの除去だけを `run` に任せる（Linux 実装は `delete::member_after_reboot`）。
//! 呼び出し元は plugin-net の切り離しの RPC（`crates/plugin-net/src/recorded.rs`。先に [`check_detach_after_reboot_with`] を通す）。
//!
//! # 関門（カーネル操作の前に、何も変えずに断る。fail-closed）
//! 通常の入口と同じものを引き継ぐ。
//! - 排他ロックのガード・`realized` があり未完了の操作（`realized.intent`）が無い
//! - メンバー記録があり、所有トークンがこのネットワークのもの（`DataLoss`）
//! - 同じ endpoint の回収待ちの請求書（`pending-reclaim/attach`）が無い（`reclaim_failed_attach` が世代を照合せず、
//!   作り直されたテーブルに対してルールハンドルを比べうるため。先に回収する）
//! - `netns_dir`（呼び出し側の固定設定）が記録の置き場とバイト単位で一致する
//!
//! 通常の入口と違う点は 2 つ。
//! - **boot ID が同じなら断る**。netns も同じなら通常の入口を使うよう伝え、netns だけ違う場合は資源が別の
//!   namespace で生きている可能性があるので手動回収に回す
//! - **解除の印（`unpublishing`）では断らない**。前の boot のルールは残っておらず、`unpublish_port_recorded` は
//!   世代の照合で必ず断るため、断ると抜けられなくなる
//!
//! `realized` には触れない。全メンバーを片付けた後は `delete_network_recorded` が `realized` を消す。

use std::path::Path;

use super::{
    CreatedPin, EndpointId, FailedAttachClaim, HostGeneration, MemberId, NetError, NetErrorCode,
    NetOpKind, NetnsDirRecord, NetworkDeleteReport, NetworkLockGuard, PortRegistry, RecordedError,
    RecordedPublish, check_member_owned, precondition, record_net_op, require_exclusive_guard,
    require_no_attach_claim, settled_realized,
};

/// 切り離しを再起動後の入口（[`detach_member_after_reboot_with`]）へ回せるかを、記録だけで確かめる（NET-1・SEC-1・REPAIR-4・#5834）。
///
/// - 戻り値: `Ok` なら、boot ID が違い、`member_id` の確定記録が揃っているか、確定記録も意図記録も請求書も無い
/// - エラー: 1 つでも欠ける・読めない・比べられない。呼び出し元は通常の入口へ回す（世代の照合が断り、何も変えない）
/// - 本体より厳しく、意図記録だけが残る・解除の印つきの公開を持つメンバーも断る
#[cfg(any(target_os = "linux", test))]
pub(crate) fn check_detach_after_reboot_with(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    endpoint: &EndpointId,
    netns_dir: &Path,
) -> Result<(), NetError> {
    let realized = settled_realized(guard)?;
    if realized.generation().boot_id() == host.boot_id() {
        return Err(precondition("network belongs to the current boot"));
    }
    require_no_attach_claim(guard, endpoint)?;
    let members = guard.members()?;
    let Some(rec) = members.iter().find(|m| m.id() == member_id) else {
        return match guard.has_member_intent(member_id)? {
            true => Err(precondition(
                "unfinished attach belongs to another boot; manual reclaim required",
            )),
            false => Ok(()),
        };
    };
    check_member_owned(&realized, rec)?;
    require_no_attach_claim(guard, rec.endpoint())?;
    if rec.netns_dir_record().path() != netns_dir {
        return Err(precondition(
            "netns directory does not match the member record",
        ));
    }
    if rec.publishes().iter().any(RecordedPublish::unpublishing) {
        return Err(precondition("member has an unpublishing mark"));
    }
    Ok(())
}

/// 記録だけからメンバー 1 件を、再起動をまたいで切り離す本体（OS 非依存。カーネルの照会・pin の除去は `run`）。
///
/// 手順は、関門 → 請求書の合成（veth・netns のみ。ルール無し・quarantine 無し）→ `run` →
/// 解放中の印（publish 行の墓標化）→ ポート予約の解放 →
/// 意図記録の削除 → メンバー記録の削除（印を書けなければ予約を解放しない）。`run` が失敗したら記録と予約を残して [`RecordedError::Op`]。
/// 成功したのに予約の解放・記録の削除に失敗したときは [`RecordedError::Uncommitted`]（再実行で収束する）。
/// 1 件の操作として結果と所要時間を記録する（REPAIR-4）。
// 実機の呼び出し（公開ラッパー）は Linux 限定。他 OS では試験だけが使う。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn detach_member_after_reboot_with<E, F>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    netns_dir: &Path,
    ports: &mut PortRegistry,
    run: F,
) -> Result<NetworkDeleteReport, RecordedError<E, NetworkDeleteReport>>
where
    F: FnOnce(&FailedAttachClaim, &NetnsDirRecord) -> Result<NetworkDeleteReport, E>,
{
    record_net_op(
        guard.net_op_recorder(),
        NetOpKind::MemberDetachAfterReboot,
        || detach_after_reboot_inner(host, guard, member_id, netns_dir, ports, run),
    )
}

#[cfg(any(target_os = "linux", test))]
fn detach_after_reboot_inner<E, F>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    netns_dir: &Path,
    ports: &mut PortRegistry,
    run: F,
) -> Result<NetworkDeleteReport, RecordedError<E, NetworkDeleteReport>>
where
    F: FnOnce(&FailedAttachClaim, &NetnsDirRecord) -> Result<NetworkDeleteReport, E>,
{
    require_exclusive_guard(guard)?;
    let realized = settled_realized(guard).map_err(RecordedError::Store)?;
    // boot ID が違うときだけ受ける。同じ boot の記録は、資源が生きているかもしれない。
    if realized.generation().boot_id() == host.boot_id() {
        return Err(RecordedError::Store(precondition(
            if realized.generation() == host {
                "member belongs to the current boot; use detach_member_recorded"
            } else {
                "record is from another network namespace of the same boot"
            },
        )));
    }
    let members = guard.members().map_err(RecordedError::Store)?;
    let Some(rec) = members.iter().find(|m| m.id() == member_id) else {
        return Err(RecordedError::Store(NetError::new(
            NetErrorCode::NotFound,
            "member not found",
        )));
    };
    check_member_owned(&realized, rec).map_err(RecordedError::Store)?;
    require_no_attach_claim(guard, rec.endpoint()).map_err(RecordedError::Store)?;
    let dir = rec.netns_dir_record();
    if dir.path() != netns_dir {
        return Err(RecordedError::Store(NetError::new(
            NetErrorCode::InvalidArgument,
            "netns directory does not match the member record",
        )));
    }
    // ルールは載せない（別の boot のテーブルで同じハンドルが再利用されうる）。quarantine も立てない
    // （カーネルに何も無いと確かめたうえで、アドレスと予約は記録の削除で解放する）。
    let claim = FailedAttachClaim::from_detach(
        realized.name(),
        realized.token(),
        rec.endpoint(),
        rec.token(),
        rec.pin().map(|id| CreatedPin {
            id,
            dir: dir.dir_id(),
            boot: None,
        }),
        true,
        true,
        false,
        None,
    )
    .ok_or_else(|| {
        RecordedError::Store(NetError::new(
            NetErrorCode::Internal,
            "cannot build a reclaim claim from the member record",
        ))
    })?;
    let report = run(&claim, &dir).map_err(RecordedError::Op)?;
    let endpoint = rec.endpoint().clone();
    // 順序は「解放中の印 → 予約の解放 → 意図記録の削除 → メンバー記録の削除」（NET-3・REPAIR-4）。
    // - 印は、全 publish 行を墓標（`unpublished`。ルールが無いと確かめ済みで予約だけが残る状態）にして永続化する。
    //   書けなければ何も解放せずに返す（fail-closed）。
    // - `PortRegistry::release` は冪等（無ければ 0 件で成功）。解放が失敗しても記録と印が残るので、再実行が
    //   印つきの記録から解放をやり直して収束する。共有ファイルの予約だけが記録なしに取り残されることがない。
    // - `rebuild_port_registry_recorded` は墓標の行も予約として登録する（予約を保つ）。解放は本入口の再実行が担う。
    // - 意図記録を先に消す。逆だと、間で落ちたときに意図記録だけが残り、再実行が片付けられない。
    // - 記録の削除だけが失敗した場合、予約は解放済みで墓標つきの記録が残る。再実行が同じ手順で記録を消す。
    let finished = mark_releasing(guard, rec)
        .and_then(|()| ports.release(realized.name(), &endpoint).map(|_| ()))
        .and_then(|()| guard.remove_member_intent(member_id).map(|_| ()))
        .and_then(|()| guard.remove_member(member_id).map(|_| ()));
    match finished {
        Ok(()) => Ok(report),
        Err(error) => Err(RecordedError::Uncommitted {
            error,
            value: Box::new(report),
        }),
    }
}

/// 全 publish 行を墓標にしたメンバー記録を永続化する（解放中の印。既に全件が墓標なら書かない）。
/// publish 行が無ければ予約の根拠となる行が無いので何もしない。
#[cfg(any(target_os = "linux", test))]
fn mark_releasing(guard: &NetworkLockGuard<'_>, rec: &super::MemberRecord) -> Result<(), NetError> {
    let mut marked = rec.clone();
    let mut changed = false;
    for p in rec.publishes() {
        if !p.unpublished() {
            marked = marked.with_unpublished(p.publish())?;
            changed = true;
        }
    }
    if changed {
        guard.replace_member(&marked)?;
    }
    Ok(())
}

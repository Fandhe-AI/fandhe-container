//! 状態ストアの記録つきのネットワーク操作（create / attach / detach / delete。NET-1・NET-7・REPAIR-3・REPAIR-4）。
//!
//! 役割: `network_store` の記録（`realized`・`members/<id>`・各 intent・`pending-reclaim/`）の書き込み順序と、
//! カーネル操作（`create_network`・`attach_container`・`detach_container`・`delete_network`）の合成を 1 か所に置く。
//! 順序は D11 の write-ahead に従う: 意図記録 → カーネル操作 → 確定記録（成功）または請求書（取り残しつきの失敗）。
//! IPAM は独立したカウンタを持たず、ネットワークの排他ロックの下で記録から組み直す（`NetworkLockGuard::rebuild_ipam`）。
//! 呼び出し元は plugin-net で、plugin-cri（#3075）は未結線。ロック順序は「全体 → ネットワーク」で、
//! `NetworkLockGuard` が `GlobalLockGuard` の借用でしか作れないことで型が強制する。排他ロックのガードだけを受ける。
//!
//! # 構造
//! 本体の `*_recorded_with` はカーネル操作をクロージャで受ける OS 非依存の手順で、root なしで単体試験できる。
//! Linux 限定の公開ラッパー（`create_network_recorded` 等）が、netlink ソケットと期限を実カーネル操作へ束ねる。
//!
//! # 失敗時の規則（fail-closed）
//! - カーネル操作が成功したのに確定記録を書けなかった場合は [`RecordedError::Uncommitted`] で成功の値を返す。
//!   意図記録は消さない（アドレスは使用中のまま数え続ける）。呼び出し側は値を使って後始末か再記録を行う
//! - カーネル操作が取り残しつきで失敗した場合は、請求書を `pending-reclaim/` に保存してから意図記録を消す。
//!   保存に失敗したら意図記録を残し [`RecordedError::ReclaimUnsaved`] を返す。quarantine（アドレス・DNAT・ポート予約）を
//!   伴う attach の失敗では意図記録を消さない（再割り当てしない）
//! - 残った `realized.intent` は未完了の操作を示す。Linux ラッパーは先頭で `network::reconcile` の照合を行い、所有トークンで
//!   昇格・巻き戻しできたものは解消する。証明できないもの（空・他者の別名、照会の失敗、取り残しのある巻き戻し）は据え置き、
//!   次の操作は `FailedPrecondition`（`network has an unreconciled operation`）で拒否する。OS 非依存の
//!   `*_recorded_with` 本体は照合せず、拒否するだけ
//!
//! # 公開の記録と再起動後の個別解除（NET-3）
//! create は成功の直後に GETTABLE で専用テーブルを照会し、`NFTA_TABLE_USERDATA` が所有トークンと一致することを
//! 確かめたうえでテーブルのカーネル採番ハンドルを `realized` に記録する（確かめられなければ [`RecordedError::Uncommitted`]
//! で意図記録を残す）。attach は公開の受け口と rule handle 2 本を、そのテーブルハンドルとともに `members/<id>` に記録する。
//! 再起動後は `restore_published_ports_recorded` が dump を使わず記録から [`PublishedPort`] を復元し、
//! `unpublish_port_recorded_with` が記録と照合して個別に解除する。解除は rule handle を使う前に毎回生きたテーブルの
//! ハンドルと照合し、食い違えば（テーブルが作り直されている）DELRULE を送らず [`UnpublishRules::StaleHandles`] で断る。
//! 解除の成功後は、そのメンバー記録から該当の公開を外して書き直す。
//!
//! # 再起動後の detach（記録だけからの切り離し。NET-1・NET-3・NET-6・SEC-1・REPAIR-4）
//! - `detach_member_recorded`: 生きた `AttachedContainer` を取らず、`members/<id>` から請求書を合成して既存の回収
//!   （`reclaim_failed_attach` と同じ規則）で DNAT ルール → host veth → netns の pin を外し、ポート予約とメンバー記録
//!   （= IPAM のアドレス）を解放する。pin の三者照合のため、メンバー記録は pin の識別子を持つ（FCMEM1 の `pin`。無ければ
//!   pin が残っているとき `Unknown` の取り残しで手動回収）。所有トークン・世代・回収待ちの請求書・置き場・解除の印を、
//!   カーネル操作の前に fail-closed で確かめる。世代（boot ID・network namespace）が違うと断る。確定記録が無く
//!   意図記録だけが残る（接続の途中で落ちた）ときは、所有トークンで証明できた veth と pin だけを消す（`reconcile::pending`）
//! - `detach_member_recorded_after_reboot`: boot ID が違う記録（前の boot の残り）を回収する。ルールハンドルは使わず
//!   （DELRULE を送らない）、カーネルに同名の bridge・テーブル・host veth・pin のマウントが無いことを照会で確かめてから、
//!   残った空の pin ファイルと所有記録、ポート予約（Active・解除中・墓標）、メンバー記録だけを片付ける
//!   （`after_reboot`・`delete::member_after_reboot`）。同じ boot で netns だけ違う記録、カーネルに資源が残る場合、
//!   回収待ちの請求書が残る endpoint は手動回収（`docs/setup/network-reclaim-recovery.md`）
//! - `detach_container_recorded` が記録との照合で拒否した場合、渡された `AttachedContainer` は破棄され、netns の pin・
//!   host veth・DNAT は残る（fd が閉じるだけ）。渡されたコンテナと記録が同じものと証明できず、外すと別メンバーの pin を
//!   外しうるため、あえて外さない。見分け方と回収は `docs/setup/network-reclaim-recovery.md`。メンバー記録が残る拒否は
//!   `detach_member_recorded` で回収に収束できる（同じ endpoint の請求書が残るときを除く）
//!
//! # 未実装範囲（REPAIR-3）
//! - 記録の無い孤児 veth（意図記録も無いもの）の回収。残った `realized.intent` /
//!   `members-intent/*` の照合は `network::reconcile` が Linux ラッパーの先頭で行う
//! - 同じ boot で network namespace だけ違う記録の detach（資源が別 namespace で生きうる。手動回収）
//! - 請求書が残る間、その endpoint の接続・切り離しと、ネットワークの削除は断る（自動では回収しない）。呼び出し側が先に
//!   `reclaim_attach_recorded` を呼ぶ（plugin-net の切り離しがそうする）
//!
//! # 再起動後の PortRegistry の組み直し（NET-3・REPAIR-4・REPAIR-5）
//! `rebuild_port_registry_recorded` が、全ネットワークのメンバー記録の `publish` 行（Active・解除中・墓標のすべて）と、
//! 回収待ちの請求書の DNAT ルールの受け口を、持ち主 `(ネットワーク名, endpoint)` で `PortRegistry` へ登録する。
//! カーネル操作は無く記録を読むだけ（nft ソケットは取らない）。各ネットワークを自分でロックするので、同じプロセスが
//! どれかのネットワークをロックする前に呼ぶ。呼び出し元は plugin-net の公開つきの接続（要求ごとに 1 回）で、
//! plugin-cri（#3075）は未結線。
//!
//! - 世代（boot ID・netns）は照合しない。再起動前の記録でも、行がある間は予約を保つ（不変条件）。回収は
//!   `detach_member_recorded`・`detach_member_recorded_after_reboot` か手動回収
//!   （`docs/setup/network-reclaim-recovery.md`）が予約ごと解放する。飛ばすと
//!   手動回収が済むまでの間に予約が抜ける
//! - 登録しすぎは安全側（新規公開を余分に断るだけ）、足りないと二重投入になる。迷えば登録する側に倒す
//! - fail-closed: 読めない・食い違う記録、定義が壊れたネットワーク、別の持ち主が持つ同じ受け口、関数全体の失敗が
//!   あれば `PortRegistry` に「不完全」の印を立て、印がある間は受け口を伴う新規の予約を拒否する
//!   （`FailedPrecondition`）。解放系は止めない。完全に成功した呼び出しで印を外す
//!
//! ## 決めた契約（NET-3・REPAIR-4・REPAIR-5）
//! - 受け口を特定できない保持（`members-intent/*`・ルールの一覧が無い quarantine の請求書）は登録しない。
//!   `PortRegistryRebuild::unknown_port_holders` に数えるだけで不完全にもしない。残った DNAT は `fandhe_net_*`
//!   テーブルの静的なルールで、`PortRegistry::reserve` の製品の呼び出し元（attach・attach 後の公開）はどれも直前に
//!   カーネル dump の照合（`ensure_no_listener_conflict`）を通すため、同じ受け口の新規公開は `AlreadyExists` で断られる。
//!   不完全にすると 1 件の取り残しで状態ルートの `-p` をすべて断つ。新しい `reserve` の呼び出し元を足すときもこの照合を必須とする
//! - 不完全の印はプロセスごとの値で、他プロセスへ伝えない（共有ファイルにも載せない）。判定は記録だけで決まるため、
//!   `PortRegistry` を持つプロセスは、ストアを開いた後・最初の `reserve` より前に、自分の予約表でそれぞれ本関数を
//!   1 回呼ぶ。記録を直した後は各プロセスが組み直し直す（再起動を含む）。呼び出し側は
//!   `unknown_port_holders`・`broken`・`conflicts` を構造化ログに出す
//! - 本関数を呼ばない限り効果は無い（`PortRegistry::new()` の既定は未印のまま）
//!
//! ## 組み直す前の `reserve` の扱い（NET-3・REPAIR-4）
//! - 状態での拒否は opt-in の構築口で採る。`PortRegistry::awaiting_rebuild()` /
//!   `PortRegistry::with_shared_file_awaiting_rebuild()` で作った予約表は、本関数を 1 回通る（完全・不完全・`Err` の
//!   いずれでも。不完全なら印が拒否を続ける）まで、受け口を伴う `reserve` を `FailedPrecondition` で断る。
//!   plugin-net はこの構築口を使う。plugin-cri（#3075）は未結線（REPAIR-3）
//! - 型での拒否と既定（`new()`・`with_shared_file()`）の待ち状態化、印の共有ファイルへの記録（形式 v2）は採らない。
//!   判断と再評価の条件は `docs/design/network-wiring.md`「Issue #3477 の実装メモ」

use std::net::IpAddr;
use std::path::Path;
use std::time::Instant;

#[cfg(any(target_os = "linux", test))]
mod after_reboot;
#[cfg(any(target_os = "linux", test))]
pub(crate) use after_reboot::{check_detach_after_reboot_with, detach_member_after_reboot_with};

use super::attach_claim::{ClaimedRules, CreatedPin};
use super::{
    AttachedContainer, ContainerAttachError, ContainerAttachSpec, CreatedNetwork,
    FailedAttachClaim, NetnsDirRecord, NetworkCreateError, NetworkDeleteReport, StaticIpam,
    ensure_publish_time_left, host_owner_token, new_generation, ownership_token,
};
use crate::dns_helper::DnsName;
use crate::dns_helper::upstream::{MAX_UPSTREAMS_PER_CONTAINER, UpstreamServer};
use crate::error::{NetError, NetErrorCode};
use crate::etc_hosts::NameResolution;
use crate::instrument::{NetOpKind, record_net_op};
use crate::netlink_route::IpPrefix;
use crate::network_store::realized::check_gateway;
use crate::network_store::{GlobalLockGuard, MAX_MEMBERS_PER_NETWORK};
use crate::network_store::{
    HostGeneration, InstallMode, MemberId, MemberIntent, MemberRecord, NetworkDefinition,
    NetworkLockGuard, RealizedIntent, RealizedOp, RealizedRecord, RecordedPublish, rebuild_ipam,
};
use crate::nftables_batch::{NftBatchOutcome, NftName, TableInfo};
use crate::nftables_rules::NftRuleHandle;

use super::NftApplyFailure;
use super::delete::require_table_owned;
use super::reconcile::UnfinishedAttach;
use super::unpublish::{delete_published_rules_with, release_published_listener};
use super::{
    EndpointId, NetworkName, PortPublish, PortRegistry, PublishedPort, UnpublishPortError,
    UnpublishRules,
};
use crate::network_store::member::PublishState;

/// 記録つきの操作の失敗。
#[derive(Debug)]
#[non_exhaustive]
pub enum RecordedError<E, T> {
    /// 記録の読み書き・検査の失敗（カーネル操作は始めていない）。
    Store(NetError),
    /// カーネル操作の失敗（請求書は保存済み。意図記録の扱いはモジュール doc）。
    Op(E),
    /// カーネル操作は失敗し取り残しの請求書があるが、保存できなかった（意図記録は残してある）。
    ReclaimUnsaved {
        /// 請求書の保存の失敗。
        persist: NetError,
        /// 元のカーネル操作の失敗。
        op: E,
    },
    /// カーネル操作は成功したが、確定記録を書けなかった（意図記録は残してある）。
    Uncommitted {
        /// 記録の失敗。
        error: NetError,
        /// 成功した操作の結果。
        value: Box<T>,
    },
    /// attach は成功し確定記録も書けたが、起動済みの DNS ヘルパーが名前を読み込んだ ack（`Loaded`）を
    /// 期限内に返さなかった（D11・D15・NET-5・#3071）。メンバー記録は消さない（アドレスは使用中として数え続け、
    /// 呼び出し側は `value` を `detach_container_recorded` に渡して後始末できる）。
    DnsNotLoaded {
        /// 再読込の失敗（ack の時間切れ・世代の不一致・ヘルパーの `Error`・接続先の不一致など）。
        error: NetError,
        /// 成功した attach の結果。
        value: Box<T>,
    },
}

impl<E, T> RecordedError<E, T> {
    /// 記録側の失敗の分類。カーネル操作の失敗（`Op`）は `None`。
    pub fn store_code(&self) -> Option<NetErrorCode> {
        match self {
            Self::Store(e) => Some(e.code()),
            Self::Uncommitted { error, .. } => Some(error.code()),
            Self::DnsNotLoaded { error, .. } => Some(error.code()),
            Self::ReclaimUnsaved { persist, .. } => Some(persist.code()),
            Self::Op(_) => None,
        }
    }
}

/// attach の結果に、DNS ヘルパーへの再読込（`Reload` → `Loaded`）を合成する（OS 非依存。root なしで単体試験できる）。
///
/// attach が成功したときだけ `reload` を呼ぶ。`reload` が `Ok`（ヘルパー無し〔`NotRunning`〕または `Loaded`）なら
/// そのまま `Ok`、失敗なら [`RecordedError::DnsNotLoaded`] に成功の値を載せて返す（メンバー記録は消さない）。
/// attach 自体の失敗はそのまま返す（再読込しない）。
///
/// ヘルパーの起動・停止と、detach の後の再読込は、本モジュールでは行わない。plugin-net が同じ排他ロックの中で行う
/// （NET-5・#5837。attach の前に起動し、detach の後はメンバーが残れば読み直させ、残らなければ止める）。
/// detach の後の再読込に失敗すると、次の attach の再読込までは古い名前が残りうる。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn finish_attach_with_reload<E, T>(
    result: Result<T, RecordedError<E, T>>,
    reload: impl FnOnce() -> Result<crate::dns_helper::control::ReloadOutcome, NetError>,
) -> Result<T, RecordedError<E, T>> {
    let value = result?;
    match reload() {
        Ok(_) => Ok(value),
        Err(error) => Err(RecordedError::DnsNotLoaded {
            error,
            value: Box::new(value),
        }),
    }
}

fn precondition(msg: &'static str) -> NetError {
    NetError::new(NetErrorCode::FailedPrecondition, msg)
}

fn unreconciled() -> NetError {
    precondition("network has an unreconciled operation")
}

/// `endpoint` に回収待ちの請求書（`pending-reclaim/attach/`）が無いことを確かめる。読み取りだけで、何も変えない（NET-1・SEC-1）。
///
/// 請求書が残るまま接続すると、接続には成功し、以後の記録だけからの切り離しと削除が請求書を理由に断られ続ける。
/// 接続（`attach_container_recorded`）と切り離し（`detach_container_recorded`・`detach_member_recorded` と再起動後の版）は自分で確かめる。
/// 呼び出し側が使うのは、それより前に資源（netns の置き場など）を作るときか、記録の無い `NotFound` より先に断るときに限る。
///
/// - エラー: 残っていれば `FailedPrecondition`。記録を読めなければその分類
pub fn require_no_attach_claim(
    guard: &NetworkLockGuard<'_>,
    endpoint: &EndpointId,
) -> Result<(), NetError> {
    let reclaim = guard.reclaim_records()?;
    if reclaim.attach.iter().any(|c| c.endpoint() == endpoint) {
        return Err(precondition("endpoint has a pending reclaim record"));
    }
    Ok(())
}

/// `realized` を読み、未完了の操作が無いことを確かめる。
fn settled_realized(guard: &NetworkLockGuard<'_>) -> Result<RealizedRecord, NetError> {
    let realized = guard
        .realized()?
        .ok_or_else(|| precondition("network is not realized"))?;
    if guard.realized_intent()?.is_some() {
        return Err(unreconciled());
    }
    Ok(realized)
}

/// `realized` の世代（boot ID・network namespace）が現在と一致することを確かめる。
///
/// nft のテーブルハンドルは再起動や namespace の再作成後に同じ数値が再利用されうるため、世代を確認できない
/// 記録のハンドルは使わない（DELRULE 等の前に `FailedPrecondition` で断る。NET-3・SEC-1）。
/// `delete_recorded_with` には適用しない（再起動後の残骸の回収を妨げないため。所有はトークンで証明する）。
/// boot ID が違う記録の detach は、ハンドルを使わない別の入口（`detach_member_after_reboot_with`）が受ける。
fn check_generation(realized: &RealizedRecord, now: &HostGeneration) -> Result<(), NetError> {
    if realized.generation() != now {
        return Err(precondition(
            "recorded nft handles belong to another boot or network namespace",
        ));
    }
    Ok(())
}

/// [`settled_realized`] の `RecordedError` 版。
fn require_settled<E, T>(
    guard: &NetworkLockGuard<'_>,
) -> Result<RealizedRecord, RecordedError<E, T>> {
    settled_realized(guard).map_err(RecordedError::Store)
}

/// [`require_settled`] に世代の確認を足したもの（ルールハンドルを使う経路用）。
fn require_settled_current<E, T>(
    guard: &NetworkLockGuard<'_>,
    host: &HostGeneration,
) -> Result<RealizedRecord, RecordedError<E, T>> {
    let realized = require_settled(guard)?;
    check_generation(&realized, host).map_err(RecordedError::Store)?;
    Ok(realized)
}

/// 排他ロックのガードであることを、カーネル操作の前に確かめる。
fn require_exclusive_guard<E, T>(guard: &NetworkLockGuard<'_>) -> Result<(), RecordedError<E, T>> {
    if guard.is_exclusive() {
        Ok(())
    } else {
        Err(RecordedError::Store(precondition(
            "network operations need the exclusive network lock",
        )))
    }
}

/// `--dns` の上流を、意図記録とカーネル操作の前に検証する（`MemberRecord::new` と `rebuild_ipam` の規則と同じ）。
fn check_dns(dns: &[IpAddr], gateway: IpAddr) -> Result<(), NetError> {
    let invalid = |m: &'static str| NetError::new(NetErrorCode::InvalidArgument, m);
    if dns.len() > MAX_UPSTREAMS_PER_CONTAINER {
        return Err(invalid("too many dns servers for a member"));
    }
    for (i, ip) in dns.iter().enumerate() {
        UpstreamServer::new(*ip)?;
        if dns.iter().skip(i + 1).any(|o| o == ip) {
            return Err(invalid("duplicate dns server for a member"));
        }
        if *ip == gateway {
            return Err(invalid("dns server is the network gateway"));
        }
    }
    Ok(())
}

/// 意図記録に控える置き場の識別子。開けない・検査に通らない場合と Linux 以外は `None`
/// （掃除は置き場の同一性を証明できないものとして意図記録を残す。NET-1・#3346）。
fn intent_dir_id(dir: &Path) -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        crate::netns::pin_dir_identity(dir)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        None
    }
}

/// attach を記録つきで行う本体。`run` は払い出し済みの IPAM と接続の世代を受けて接続する。
///
/// 手順: 記録から IPAM を組み直す → 世代とアドレスを決める → 意図記録を書く → `run` → 成功なら確定記録、
/// 失敗なら請求書（取り残しがあるとき）と意図記録の後始末。`dns` は確定記録にだけ載せる（`--dns` の上流。NET-12）。
pub(crate) fn attach_recorded_with<N, G, F>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    spec: &ContainerAttachSpec,
    dns: &[IpAddr],
    table_info: G,
    run: F,
) -> Result<AttachedContainer<N>, RecordedError<Box<ContainerAttachError>, AttachedContainer<N>>>
where
    G: FnOnce(&NftName) -> Result<TableInfo, NetError>,
    F: FnOnce(&mut StaticIpam, &str) -> Result<AttachedContainer<N>, ContainerAttachError>,
{
    require_exclusive_guard(guard)?;
    let realized = require_settled_current(guard, host)?;
    check_dns(dns, realized.gateway().addr()).map_err(RecordedError::Store)?;
    if &spec.network != realized.name() || spec.bridge_token != realized.token() {
        return Err(RecordedError::Store(precondition(
            "attach spec does not belong to the network",
        )));
    }
    require_no_attach_claim(guard, spec.endpoint()).map_err(RecordedError::Store)?;
    // 生きたテーブルのハンドルが `realized` の記録と一致しなければ、カーネル資源を作る前に断る。食い違うまま
    // attach すると新しいルールに古いハンドルが束縛され、個別解除も detach も `StaleHandles` で拒否され続ける
    // （NET-3・SEC-1・#3068）。照会はテーブルの所有トークンの照合も兼ねる（読み取りのみ）。
    let table = realized.to_created(NameResolution::default()).table;
    let live =
        require_table_owned(table_info(&table), realized.token()).map_err(RecordedError::Store)?;
    if live != realized.table_handle() {
        return Err(RecordedError::Store(precondition(
            "nft table was recreated; recorded table handle is stale",
        )));
    }
    let store = RecordedError::Store;
    let members = guard.members().map_err(store)?;
    let intents = guard.member_intents().map_err(RecordedError::Store)?;
    if members.iter().any(|m| m.id() == member_id) || intents.iter().any(|i| i.id() == member_id) {
        return Err(RecordedError::Store(NetError::new(
            NetErrorCode::AlreadyExists,
            "member already exists",
        )));
    }
    // 名前は利用者が選ぶため、既存のメンバーの ID・名前と衝突する名前での接続を、意図記録とカーネル操作の前に断る
    // （読み込み時の drop-both だけでは既存コンテナの名前解決が消える。NET-5・SEC-1・#3531）。
    check_dns_names_free(member_id, spec.dns_name(), &members, &intents)
        .map_err(RecordedError::Store)?;
    let mut ipam = rebuild_ipam(&realized, &members, &intents).map_err(RecordedError::Store)?;
    // 上限はカーネル操作の前に検査する（超過で確定記録だけ書けず生きたコンテナが残るのを防ぐ）。
    // 確定記録を書いた後、意図記録を消す前に落ちた窓では同じメンバーが両方に残る。整合性の検証
    // （`rebuild_ipam`）の後に、重複を除いた数で判定する。
    let distinct = members.len()
        + intents
            .iter()
            .filter(|i| !members.iter().any(|m| m.id() == i.id()))
            .count();
    if distinct >= MAX_MEMBERS_PER_NETWORK {
        return Err(RecordedError::Store(NetError::new(
            NetErrorCode::ResourceExhausted,
            "too many members",
        )));
    }
    let generation = new_generation();
    let host_token = host_owner_token(realized.token(), spec.endpoint(), &generation);
    // 払い出しは決定的（最小の空き）なので、複製で先に決めた値を意図記録に書き、本番の ipam が同じ値を出す。
    let address = ipam
        .clone()
        .allocate(spec.endpoint())
        .map_err(RecordedError::Store)?;
    let intent = MemberIntent::new(
        member_id.clone(),
        spec.endpoint().clone(),
        address,
        &host_token,
    )
    .and_then(|i| i.with_netns_dir(spec.netns_dir()))
    .and_then(|i| match intent_dir_id(spec.netns_dir()) {
        Some(id) => i.with_netns_dir_id(id),
        None => Ok(i),
    })
    .map_err(RecordedError::Store)?;
    // 消したはずの確定記録・請求書が後で戻ると、同じアドレスと endpoint を新しい接続と取り合う（#6068）。
    guard.sync_removed_records().map_err(RecordedError::Store)?;
    guard
        .write_member_intent(&intent)
        .map_err(RecordedError::Store)?;

    match run(&mut ipam, &generation) {
        Ok(att) => commit_attached(
            guard,
            member_id,
            (dns, spec.dns_name()),
            &ipam,
            (address, &host_token),
            &realized,
            att,
        ),
        Err(e) => {
            let claim = e.reclaim_claim();
            if let Some(c) = &claim
                && let Err(persist) = guard.save_reclaim_attach(c)
            {
                return Err(RecordedError::ReclaimUnsaved {
                    persist,
                    op: Box::new(e),
                });
            }
            // quarantine（アドレス・DNAT・ポート予約）が残るときは、再割り当てしないよう意図記録を残す。
            if !claim.is_some_and(|c| c.includes_quarantine()) {
                // 消せなければ意図記録が残るだけ（アドレスを使用中として数え続ける安全側）。
                let _ = guard.remove_member_intent(member_id);
            }
            Err(RecordedError::Op(Box::new(e)))
        }
    }
}

/// 新しいメンバーが DNS ヘルパーに登録される名前（ID の正規化名と `dns_name`）が、既存の名前と衝突しないことを確かめる。
///
/// 照合するのは「新しい名前 ↔ 既存の ID・名前」と「新しい ID ↔ 既存の名前」だけで、ID どうしの大文字小文字だけの
/// 衝突は従来どおり受け付ける（読み込み時に両方を落とす。`dns_helper::load`）。既存側は確定記録の ID と名前、
/// 意図記録の ID。違反は `AlreadyExists`（名前そのものはメッセージに載せない）。
fn check_dns_names_free(
    member_id: &MemberId,
    dns_name: Option<&DnsName>,
    members: &[MemberRecord],
    intents: &[MemberIntent],
) -> Result<(), NetError> {
    let new_id_name = DnsName::new(member_id.as_str()).ok();
    // 新しい名前の、既存の名前（ID の名前と記録の名前）との照合。ID の名前どうしだけは照合しない。
    let clashes = |existing_id: Option<&DnsName>, existing_name: Option<&DnsName>| {
        let by_name = dns_name.is_some_and(|n| {
            existing_id.is_some_and(|e| e == n) || existing_name.is_some_and(|e| e == n)
        });
        let by_id = new_id_name
            .as_ref()
            .is_some_and(|n| existing_name.is_some_and(|e| e == n));
        by_name || by_id
    };
    let clash = members
        .iter()
        .any(|m| clashes(DnsName::new(m.id().as_str()).ok().as_ref(), m.dns_name()))
        || intents
            .iter()
            .any(|i| clashes(DnsName::new(i.id().as_str()).ok().as_ref(), None));
    if clash {
        return Err(NetError::new(
            NetErrorCode::AlreadyExists,
            "member dns name already in use",
        ));
    }
    Ok(())
}

type AttachResult<N> =
    Result<AttachedContainer<N>, RecordedError<Box<ContainerAttachError>, AttachedContainer<N>>>;

fn commit_attached<N>(
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    (dns, dns_name): (&[IpAddr], Option<&DnsName>),
    ipam: &StaticIpam,
    (address, host_token): (IpPrefix, &str),
    realized: &RealizedRecord,
    mut att: AttachedContainer<N>,
) -> AttachResult<N> {
    let uncommitted = |error: NetError, att: AttachedContainer<N>| RecordedError::Uncommitted {
        error,
        value: Box::new(att),
    };
    if att.address != address || att.host_token != host_token {
        return Err(uncommitted(
            NetError::new(
                NetErrorCode::Internal,
                "attach result differs from the recorded intent",
            ),
            att,
        ));
    }
    let Some(dir) = ipam.netns_dir_of(&att.endpoint) else {
        return Err(uncommitted(
            NetError::new(
                NetErrorCode::Internal,
                "attach did not record the netns directory",
            ),
            att,
        ));
    };
    // 公開は realized に記録したテーブルのハンドルに束縛する（返す値の個別解除も生きたテーブルと照合できる）。
    let table_handle = realized.table_handle();
    att.published_ports = std::mem::take(&mut att.published_ports)
        .into_iter()
        .map(|p| p.with_table_handle(table_handle))
        .collect();
    let recorded: Vec<RecordedPublish> = att
        .published_ports
        .iter()
        .map(|p| RecordedPublish::new(*p.publish(), p.prerouting_handle(), p.output_handle()))
        .collect();
    let rec = MemberRecord::new(
        member_id.clone(),
        att.endpoint.clone(),
        att.address,
        &att.host_token,
        dir.path(),
        dir.dir_id(),
        dns,
    )
    .and_then(|r| r.with_publishes(table_handle, recorded))
    // コンテナ名があれば DNS ヘルパーが ID に加えて引けるよう記録する（NET-5・#3531）。
    .map(|r| match dns_name {
        Some(n) => r.with_dns_name(n.clone()),
        None => r,
    })
    // pin の識別子も控える（再起動後の記録だけからの detach が三者照合に使う。#3347）。
    .map(|r| match &att.pin_identity {
        Some(pin) => r.with_pin(pin.id),
        None => r,
    });
    match rec.and_then(|r| guard.commit_member(&r)) {
        Ok(()) => Ok(att),
        Err(e) => Err(uncommitted(e, att)),
    }
}

/// detach を記録つきで行う本体。`run` は記録から復元した `CreatedNetwork` と IPAM を受けて切り離す。
///
/// 成功したらメンバー記録（と残っていれば意図記録）を消す。失敗して請求書があれば保存し、メンバー記録は残す
/// （切り離しが完了していないため）。`CreatedNetwork::name_resolution` は記録に無いので既定値で復元する
/// （切り離しは参照しない）。請求書を読めないか、同じ endpoint のものが残るときは
/// `run` を呼ばずに断る（NET-1）。`NotFound` は、前の切り離しが記録を消したことの永続化までは表さない。答えに使う前に
/// 呼び出し元が `NetworkLockGuard::sync_removed_records` を呼ぶ。
pub(crate) fn detach_recorded_with<E, F>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    container: ContainerIdentity<'_>,
    run: F,
) -> Result<NetworkDeleteReport, RecordedError<E, NetworkDeleteReport>>
where
    F: FnOnce(&CreatedNetwork, &mut StaticIpam) -> Result<NetworkDeleteReport, E>,
    E: DetachClaim,
{
    require_exclusive_guard(guard)?;
    let realized = require_settled_current(guard, host)?;
    let members = guard.members().map_err(RecordedError::Store)?;
    let intents = guard.member_intents().map_err(RecordedError::Store)?;
    let Some(recorded) = members.iter().find(|m| m.id() == member_id) else {
        return Err(RecordedError::Store(NetError::new(
            NetErrorCode::NotFound,
            "member not found",
        )));
    };
    // 別メンバーのハンドルで切り離して、記録だけ別のメンバーのものを消す事故を防ぐ（カーネル操作の前に照合する）。
    if recorded.endpoint() != container.endpoint
        || recorded.address() != container.address
        || recorded.token() != container.host_token
    {
        return Err(RecordedError::Store(precondition(
            "container does not match the member record",
        )));
    }
    // 確定記録だけを消すと、同じ接続の請求書が残って後の接続・削除を断り続ける。
    require_no_attach_claim(guard, recorded.endpoint()).map_err(RecordedError::Store)?;
    let mut ipam = rebuild_ipam(&realized, &members, &intents).map_err(RecordedError::Store)?;
    let created = realized.to_created(NameResolution::default());
    match run(&created, &mut ipam) {
        Ok(report) => {
            let removed = guard
                .remove_member(member_id)
                .and_then(|_| guard.remove_member_intent(member_id).map(|_| ()));
            match removed {
                Ok(()) => Ok(report),
                Err(error) => Err(RecordedError::Uncommitted {
                    error,
                    value: Box::new(report),
                }),
            }
        }
        Err(e) => {
            if let Some(c) = e.attach_claim()
                && let Err(persist) = guard.save_reclaim_attach(&c)
            {
                return Err(RecordedError::ReclaimUnsaved { persist, op: e });
            }
            Err(RecordedError::Op(e))
        }
    }
}

/// 記録だけから、メンバー 1 件を切り離す本体（OS 非依存。カーネル操作は `run` で差し替える。NET-1・NET-6・REPAIR-4）。
///
/// 再起動後は生きた `AttachedContainer` を持てない。`members/<id>` から請求書（`FailedAttachClaim`）を合成し、
/// `run` が既存の回収（DNAT ルール → host veth → netns の pin。所有はトークン・bridge への所属・pin の三者照合で
/// 証明する）で外す。成功したらポート予約を解放し、メンバー記録（と残っていれば意図記録）を消す。アドレスは
/// IPAM を記録から組み直すので、メンバー記録を消せば解放される。呼び出し元は plugin-net の切り離し。
///
/// カーネル操作の前に、次をすべて確かめ、満たさなければ何も変えずに断る（fail-closed）。
/// - 排他ロックのガード・未完了の操作（`realized.intent`）が無い・世代（boot ID と network namespace）の一致
///   （ホストの再起動をまたぐ回収は対象外で、`docs/setup/network-reclaim-recovery.md` の手動回収に回す）
/// - メンバー記録があり、所有トークンがこのネットワークのもの（`DataLoss`）
/// - 同じ endpoint の回収待ちの請求書（`pending-reclaim/attach`）が無い。切り離しの失敗で残る請求書は記録に無い
///   `extra_published` のルールを載せうるため、合成した請求書で代えない。先に `reclaim_failed_attach` で回収する
/// - `netns_dir`（呼び出し側の固定設定）が記録の置き場とバイト単位で一致する（実体の照合は `run` 側）
/// - 解除の印つきの公開が無い。ルールの回収が黙って省かれないよう、先に `unpublish_port_recorded` で回復する
///
/// `run` が失敗したらメンバー記録を残して [`RecordedError::Op`] を返す（請求書は保存しない。記録自体が回収の
/// 入力で、再実行は冪等に収束する）。成功したのに予約の解放・記録の削除に失敗したときは [`RecordedError::Uncommitted`]
/// （記録は残るので、再実行で収束する）。
/// 記録に pin の識別子が無い場合は、pin が無ければ回収済み、残っていれば `Unknown` の取り残しで手動回収になる。
///
/// 確定記録が無く意図記録だけがある（接続の途中で落ちた）ときは、`run_unfinished` で回収する（[`detach_unfinished`]）。
/// どちらの記録も無ければ `NotFound`（記録を消したことの永続化は [`detach_recorded_with`] と同じく呼び出し元が確かめる）。
// 実機の呼び出し（公開ラッパー）は Linux 限定。他 OS では試験だけが使う。
#[cfg(any(target_os = "linux", test))]
pub(crate) fn detach_member_recorded_with<E, F, U>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    netns_dir: &Path,
    ports: &mut PortRegistry,
    run: F,
    run_unfinished: U,
) -> Result<NetworkDeleteReport, RecordedError<E, NetworkDeleteReport>>
where
    F: FnOnce(&FailedAttachClaim, &NetnsDirRecord) -> Result<NetworkDeleteReport, E>,
    U: FnOnce(&RealizedRecord, UnfinishedAttach<'_>) -> Result<NetworkDeleteReport, E>,
{
    // 検証拒否・回収失敗・記録の削除失敗・成功のすべてを 1 件の操作として結果と所要時間を記録する（REPAIR-4）。
    record_net_op(
        guard.net_op_recorder(),
        NetOpKind::MemberDetachRecorded,
        || {
            detach_member_recorded_inner(
                host,
                guard,
                member_id,
                netns_dir,
                ports,
                run,
                run_unfinished,
            )
        },
    )
}

fn detach_member_recorded_inner<E, F, U>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    netns_dir: &Path,
    ports: &mut PortRegistry,
    run: F,
    run_unfinished: U,
) -> Result<NetworkDeleteReport, RecordedError<E, NetworkDeleteReport>>
where
    F: FnOnce(&FailedAttachClaim, &NetnsDirRecord) -> Result<NetworkDeleteReport, E>,
    U: FnOnce(&RealizedRecord, UnfinishedAttach<'_>) -> Result<NetworkDeleteReport, E>,
{
    require_exclusive_guard(guard)?;
    let realized = require_settled_current(guard, host)?;
    let members = guard.members().map_err(RecordedError::Store)?;
    let Some(rec) = members.iter().find(|m| m.id() == member_id) else {
        return detach_unfinished(
            guard,
            &realized,
            &members,
            member_id,
            netns_dir,
            ports,
            run_unfinished,
        );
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
    if rec.publishes().iter().any(RecordedPublish::unpublishing) {
        return Err(RecordedError::Store(precondition(
            "member has an unpublishing mark; recover it with unpublish first",
        )));
    }
    // 墓標（`unpublished`。ルールの削除を確かめ済みで予約だけが残る公開。#3343）は回収するルールが無いので除く。
    // 有効（Active）な公開だけを請求書のルールに載せ、墓標は記録の削除（と予約の解放）で片付く。
    let active: Vec<RecordedPublish> = rec
        .publishes()
        .iter()
        .filter(|p| !p.unpublished())
        .cloned()
        .collect();
    let rules = match rec.table_handle() {
        Some(th) if !active.is_empty() => {
            // 空・上限超過・整合違反は `None`。ルールの回収が黙って省かれるので断る。
            Some(ClaimedRules::new(th, active).ok_or_else(|| {
                RecordedError::Store(NetError::new(
                    NetErrorCode::DataLoss,
                    "member publish records are inconsistent",
                ))
            })?)
        }
        _ => None,
    };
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
        rules.is_some(),
        rules,
    )
    .ok_or_else(|| {
        RecordedError::Store(NetError::new(
            NetErrorCode::Internal,
            "cannot build a reclaim claim from the member record",
        ))
    })?;
    let report = run(&claim, &dir).map_err(RecordedError::Op)?;
    let endpoint = rec.endpoint().clone();
    let finished = ports
        .release(realized.name(), &endpoint)
        .map(|_| ())
        .and_then(|()| guard.remove_member(member_id))
        .and_then(|_| guard.remove_member_intent(member_id).map(|_| ()));
    match finished {
        Ok(()) => Ok(report),
        Err(error) => Err(RecordedError::Uncommitted {
            error,
            value: Box::new(report),
        }),
    }
}

/// 意図記録 `intent` と、そのアドレスをほかの記録が使っていないか（NET-3）。`members`・`intents` は全メンバーの分。
fn unfinished_attach<'a>(
    intent: &'a MemberIntent,
    members: &[MemberRecord],
    intents: &[MemberIntent],
) -> UnfinishedAttach<'a> {
    let others = intents.iter().filter(|i| i.id() != intent.id());
    let mut used = members
        .iter()
        .map(|m| m.address().addr())
        .chain(others.map(|i| i.address().addr()));
    UnfinishedAttach {
        intent,
        sole_address: used.all(|address| address != intent.address().addr()),
    }
}

/// 確定記録の無いメンバー `member_id` を、意図記録だけから回収する（NET-1・SEC-1・REPAIR-4）。
///
/// - 前提: 排他ロックと世代は確認済み。`members` は全メンバーの確定記録で、`member_id` を含まない
/// - 戻り値: `run`（所有の証明と、host veth・pin の削除）の後に、予約・意図記録（= アドレス）を解放した結果
/// - エラー: 意図記録も無ければ `NotFound`。意図記録かその置き場を読めない、請求書が残る、置き場が違う、ほかの記録が同じ endpoint を持つときは
///   `run` を呼ばずに `FailedPrecondition`。`run` が失敗したら意図記録を残す（再実行で収束する）
fn detach_unfinished<E, U>(
    guard: &NetworkLockGuard<'_>,
    realized: &RealizedRecord,
    members: &[MemberRecord],
    member_id: &MemberId,
    netns_dir: &Path,
    ports: &mut PortRegistry,
    run: U,
) -> Result<NetworkDeleteReport, RecordedError<E, NetworkDeleteReport>>
where
    U: FnOnce(&RealizedRecord, UnfinishedAttach<'_>) -> Result<NetworkDeleteReport, E>,
{
    let not_found =
        || RecordedError::Store(NetError::new(NetErrorCode::NotFound, "member not found"));
    // 記録を読めなければ所有を証明できない。
    let unreadable = |e: NetError| {
        RecordedError::Store(NetError::new(
            NetErrorCode::FailedPrecondition,
            format!(
                "unfinished attach record cannot be read ({}); manual reclaim required",
                e.code().as_str()
            ),
        ))
    };
    // ほかのメンバーの壊れた意図記録で、記録の無いメンバーの `NotFound` を変えない。
    if !guard.has_member_intent(member_id).map_err(unreadable)? {
        return Err(not_found());
    }
    let intents = guard.member_intents().map_err(unreadable)?;
    let intent = intents
        .iter()
        .find(|i| i.id() == member_id)
        .ok_or_else(not_found)?;
    let attach = unfinished_attach(intent, members, &intents);
    let endpoint = intent.endpoint();
    require_no_attach_claim(guard, endpoint).map_err(RecordedError::Store)?;
    if intent.netns_dir() != Some(netns_dir) {
        return Err(RecordedError::Store(precondition(
            "unfinished attach used another netns directory; manual reclaim required",
        )));
    }
    // 予約は endpoint 単位で解放するので、ほかのメンバーの分を巻き込まない。
    if members.iter().any(|m| m.endpoint() == endpoint)
        || intents
            .iter()
            .any(|i| i.id() != member_id && i.endpoint() == endpoint)
    {
        return Err(RecordedError::Store(precondition(
            "unfinished attach shares its endpoint with another member; manual reclaim required",
        )));
    }
    let report = run(realized, attach).map_err(RecordedError::Op)?;
    match ports
        .release(realized.name(), endpoint)
        .and_then(|_| guard.remove_member_intent(member_id))
    {
        Ok(_) => Ok(report),
        Err(error) => Err(RecordedError::Uncommitted {
            error,
            value: Box::new(report),
        }),
    }
}

/// `endpoint` に残った請求書（接続の失敗で残った回収待ちの記録）を回収する本体（OS 非依存。NET-1・SEC-1・REPAIR-4）。
///
/// - 前提: `run` は、残りの全部を請求書の接続のものと証明してから消す（`reconcile::reclaim_claimed_attach`）。隔離つきの
///   請求書のときだけ、同じ endpoint の意図記録（ちょうど 1 件あるとき）を受ける
/// - 戻り値: `run` の報告。請求書は消してある。意図記録が残っていれば触らず、記録だけからの切り離しに任せる
/// - エラー: 請求書が無ければ、置き場の同期をやり直してから `NotFound`（同期の失敗はその分類の `Store`）。排他ロックでない・
///   世代が違う・確定記録がある（稼働中の資源も証明に通る）ときは `run` を呼ばずに断る。`run` か請求書の削除に失敗したら
///   請求書を残す（再実行で収束する）。`Uncommitted` は資源を片付けた後の失敗で、削除の同期だけの失敗なら請求書はもう無い
///   （再実行の `NotFound` は、削除の永続化まで済んだ回収済み）
#[cfg(any(target_os = "linux", test))]
pub(crate) fn reclaim_attach_recorded_with<E, F>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    endpoint: &EndpointId,
    run: F,
) -> Result<NetworkDeleteReport, RecordedError<E, NetworkDeleteReport>>
where
    F: FnOnce(
        &RealizedRecord,
        &FailedAttachClaim,
        Option<UnfinishedAttach<'_>>,
    ) -> Result<NetworkDeleteReport, E>,
{
    // 検証拒否・回収失敗・請求書の削除失敗・成功のすべてを 1 件の操作として結果と所要時間を記録する（REPAIR-4）。
    record_net_op(
        guard.net_op_recorder(),
        NetOpKind::AttachReclaimRecorded,
        || reclaim_attach_recorded_inner(host, guard, endpoint, run),
    )
}

#[cfg(any(target_os = "linux", test))]
fn reclaim_attach_recorded_inner<E, F>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    endpoint: &EndpointId,
    run: F,
) -> Result<NetworkDeleteReport, RecordedError<E, NetworkDeleteReport>>
where
    F: FnOnce(
        &RealizedRecord,
        &FailedAttachClaim,
        Option<UnfinishedAttach<'_>>,
    ) -> Result<NetworkDeleteReport, E>,
{
    require_exclusive_guard(guard)?;
    let realized = require_settled_current(guard, host)?;
    let claims = guard.reclaim_records().map_err(RecordedError::Store)?;
    let Some(claim) = claims.attach.iter().find(|c| c.endpoint() == endpoint) else {
        // 前の呼び出しが、削除の同期だけに失敗していた可能性がある。
        guard.sync_reclaim_attach().map_err(RecordedError::Store)?;
        return Err(RecordedError::Store(NetError::new(
            NetErrorCode::NotFound,
            "endpoint has no pending reclaim record",
        )));
    };
    let members = guard.members().map_err(RecordedError::Store)?;
    if members.iter().any(|m| m.endpoint() == endpoint) {
        return Err(RecordedError::Store(precondition(
            "endpoint with a pending reclaim record is still a member; manual reclaim required",
        )));
    }
    let intents = if claim.includes_quarantine() {
        guard.member_intents().map_err(RecordedError::Store)?
    } else {
        Vec::new()
    };
    let mut same = intents.iter().filter(|i| i.endpoint() == endpoint);
    let attach = match (same.next(), same.next()) {
        (Some(intent), None) => Some(unfinished_attach(intent, &members, &intents)),
        _ => None,
    };
    let report = run(&realized, claim, attach).map_err(RecordedError::Op)?;
    let removed = guard.remove_reclaim_attach_if(claim).and_then(|removed| {
        // ロックを取らない書き手が途中で替えた。
        removed
            .then_some(())
            .ok_or_else(|| precondition("pending reclaim record changed during reclaim"))
    });
    match removed {
        Ok(()) => Ok(report),
        Err(error) => Err(RecordedError::Uncommitted {
            error,
            value: Box::new(report),
        }),
    }
}

/// detach に渡されたコンテナの同一性（メンバー記録との照合用）。
pub(crate) struct ContainerIdentity<'a> {
    pub(crate) endpoint: &'a super::EndpointId,
    pub(crate) address: IpPrefix,
    pub(crate) host_token: &'a str,
}

/// detach の失敗から請求書を取り出す口（`ContainerDetachError` と試験用の型を同じ手順で扱う）。
pub(crate) trait DetachClaim {
    /// 取り残しの請求書。無ければ `None`。
    fn attach_claim(&self) -> Option<super::FailedAttachClaim>;
}

impl<N> DetachClaim for Box<super::ContainerDetachError<N>> {
    fn attach_claim(&self) -> Option<super::FailedAttachClaim> {
        self.reclaim_claim()
    }
}

/// create を記録つきで行う本体。`run` は発行済みの所有トークンを受けて作成する。
///
/// 定義が `Bridge` でなければ `FailedPrecondition`。`gateway` は定義の subnet に属する必要がある
/// （カーネル操作の前に検査する）。`table_info` は `run` の成功後に専用テーブルを照会する（読み取りのみ）。
/// userdata が所有トークンと一致するテーブルのハンドルを確かめられなければ、`realized` を書かず
/// [`RecordedError::Uncommitted`] を返す（意図記録は残す。NET-3・#3068）。
pub(crate) fn create_recorded_with<F, G>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    definition: &NetworkDefinition,
    gateway: IpPrefix,
    run: F,
    table_info: G,
) -> Result<CreatedNetwork, RecordedError<Box<NetworkCreateError>, CreatedNetwork>>
where
    F: FnOnce(&str) -> Result<CreatedNetwork, NetworkCreateError>,
    G: FnOnce(&NftName) -> Result<TableInfo, NetError>,
{
    let InstallMode::Bridge { subnet } = *definition.install() else {
        return Err(RecordedError::Store(precondition(
            "only a bridge definition can be realized",
        )));
    };
    if definition.name() != guard.network() {
        return Err(RecordedError::Store(precondition(
            "definition does not belong to the locked network",
        )));
    }
    // ロック保持中の定義を読み直し、渡された定義（方式・subnet を含む）と一致することを確かめる（D10）。
    // 取得後・ロック前に同名のネットワークが削除・再作成された場合や、別方式の定義での呼び出しを拒否する。
    let stored = guard.definition().map_err(RecordedError::Store)?;
    if &stored != definition {
        return Err(RecordedError::Store(precondition(
            "definition differs from the stored definition",
        )));
    }
    check_gateway(&gateway, &subnet).map_err(|_| {
        RecordedError::Store(NetError::new(
            NetErrorCode::InvalidArgument,
            "gateway is outside the network subnet",
        ))
    })?;
    if guard.realized().map_err(RecordedError::Store)?.is_some() {
        return Err(RecordedError::Store(NetError::new(
            NetErrorCode::AlreadyExists,
            "network is already realized",
        )));
    }
    if guard
        .realized_intent()
        .map_err(RecordedError::Store)?
        .is_some()
    {
        return Err(RecordedError::Store(unreconciled()));
    }
    // 作成失敗の請求書が回収待ちで残る間は再作成しない（新しい所有トークンの bridge と古い請求書が併存し、
    // delete も reclaim も所有を証明できなくなる）。回収完了（請求書の削除）まで拒否する。
    let pending = guard.reclaim_records().map_err(RecordedError::Store)?;
    if pending.create.is_some() {
        return Err(RecordedError::Store(precondition(
            "network has a pending create reclaim record",
        )));
    }
    let token = ownership_token(definition.name());
    let intent = RealizedIntent::new(
        RealizedOp::Create,
        definition.name().clone(),
        &token,
        subnet,
        gateway,
        host.clone(),
    )
    .map_err(RecordedError::Store)?;
    guard
        .write_realized_intent(&intent)
        .map_err(RecordedError::Store)?;
    match run(&token) {
        Ok(created) => {
            let committed = require_table_owned(table_info(&created.table), &created.bridge_token)
                .and_then(|h| RealizedRecord::from_created(&created, subnet, h, host.clone()))
                .and_then(|r| guard.commit_realized(&r));
            match committed {
                Ok(()) => Ok(created),
                Err(error) => Err(RecordedError::Uncommitted {
                    error,
                    value: Box::new(created),
                }),
            }
        }
        Err(e) => {
            if let Some(c) = e.reclaim_claim()
                && let Err(persist) = guard.save_reclaim_create(&c)
            {
                return Err(RecordedError::ReclaimUnsaved {
                    persist,
                    op: Box::new(e),
                });
            }
            // 消せなければ意図記録が残り、次の操作が未完了として拒否される（安全側）。
            let _ = guard.remove_realized_intent();
            Err(RecordedError::Op(Box::new(e)))
        }
    }
}

/// delete を記録つきで行う本体。メンバー記録・意図記録が残っていれば `FailedPrecondition`。
///
/// `run` は記録から復元した `CreatedNetwork` と（空の）IPAM を受けて削除する。成功したら `realized` を消す。
/// 失敗したときは `realized.intent`（op=delete）を残す（どこまで消えたか不明なため。カーネル照合は後続）。
pub(crate) fn delete_recorded_with<T, E, F>(
    guard: &NetworkLockGuard<'_>,
    run: F,
) -> Result<T, RecordedError<E, T>>
where
    F: FnOnce(&CreatedNetwork, &mut StaticIpam) -> Result<T, E>,
{
    require_exclusive_guard(guard)?;
    let realized = require_settled(guard)?;
    let members = guard.members().map_err(RecordedError::Store)?;
    let intents = guard.member_intents().map_err(RecordedError::Store)?;
    // 回収待ちの請求書が残る間は削除しない（bridge が消えると、取り残しの所属を後から証明できなくなる）。
    let reclaim = guard.reclaim_records().map_err(RecordedError::Store)?;
    if reclaim.create.is_some() || !reclaim.attach.is_empty() {
        return Err(RecordedError::Store(precondition(
            "network has pending reclaim records",
        )));
    }
    if !members.is_empty() || !intents.is_empty() {
        return Err(RecordedError::Store(precondition(
            "network still has members",
        )));
    }
    let mut ipam = rebuild_ipam(&realized, &members, &intents).map_err(RecordedError::Store)?;
    let created = realized.to_created(NameResolution::default());
    let intent = RealizedIntent::new(
        RealizedOp::Delete,
        realized.name().clone(),
        realized.token(),
        realized.subnet(),
        realized.gateway(),
        realized.generation().clone(),
    )
    .map_err(RecordedError::Store)?;
    // 消したはずの記録が後で戻ると、bridge が無いので所有を証明できず、手動の回収しか残らない（#6068）。
    guard.sync_removed_records().map_err(RecordedError::Store)?;
    guard
        .write_realized_intent(&intent)
        .map_err(RecordedError::Store)?;
    match run(&created, &mut ipam) {
        Ok(v) => match guard.remove_realized() {
            Ok(()) => Ok(v),
            Err(error) => Err(RecordedError::Uncommitted {
                error,
                value: Box::new(v),
            }),
        },
        Err(e) => Err(RecordedError::Op(e)),
    }
}

/// メンバー記録の所有トークンがこのネットワークのものか照合する（`rebuild_ipam` と同じ `host_token_is_for`）。
/// 復元・解除は IPAM の組み直しを通らないため、ここで DataLoss として断る（NET-3・SEC-1・#3068）。
fn check_member_owned(
    realized: &RealizedRecord,
    rec: &crate::network_store::MemberRecord,
) -> Result<(), NetError> {
    if super::host_token_is_for(realized.token(), rec.endpoint(), rec.token()) {
        Ok(())
    } else {
        Err(NetError::new(
            NetErrorCode::DataLoss,
            "member token does not belong to the network",
        ))
    }
}

/// 記録から、メンバーの公開を [`PublishedPort`] として復元する（dump は使わない。再起動後の経路。NET-3）。
///
/// 読み取りだけなので共有ロックのガードでもよい。未完了の操作が残るネットワーク・`realized` の無いネットワーク・
/// 記録に無いメンバーは `FailedPrecondition` / `NotFound`。公開の無いメンバーは空の列を返す。復元した値は
/// 記録したテーブルハンドルを束縛しており、`unpublish_port_recorded_with` が解除の前に生きたテーブルと照合する。
/// 墓標（ルールの削除を確かめ済みで予約が残る公開）は含めない（`restore_unpublished_ports_recorded`）。
pub(crate) fn restore_published_ports_recorded(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
) -> Result<Vec<PublishedPort>, NetError> {
    restore_with(host, guard, member_id, |rec, realized| {
        rec.published_ports(realized)
    })
}

/// 記録から、メンバーの墓標（DELRULE で消えたことを確かめ済みで、予約の解放だけが残る公開）を復元する（#3343）。
///
/// 世代・所有の照合は `restore_published_ports_recorded` と同じ。返した値は `unpublish_port_recorded_with` にだけ
/// 渡す（カーネル操作なしで予約の解放を完了する）。`detach_container` の `extra_published` に渡してはならない
/// （消えたルールへ DELRULE する）。墓標の予約が残ったままの detach は、`held_by` が 1 以上になり quarantine される。
// 実機の呼び出し（公開ラッパー）は Linux 限定。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn restore_unpublished_ports_recorded(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
) -> Result<Vec<PublishedPort>, NetError> {
    restore_with(host, guard, member_id, |rec, realized| {
        rec.unpublished_ports(realized)
    })
}

fn restore_with(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    pick: impl FnOnce(&crate::network_store::MemberRecord, &RealizedRecord) -> Vec<PublishedPort>,
) -> Result<Vec<PublishedPort>, NetError> {
    let realized = settled_realized(guard)?;
    check_generation(&realized, host)?;
    let members = guard.members()?;
    let rec = members
        .iter()
        .find(|m| m.id() == member_id)
        .ok_or_else(|| NetError::new(NetErrorCode::NotFound, "member not found"))?;
    check_member_owned(&realized, rec)?;
    Ok(pick(rec, &realized))
}

/// 公開 1 件を記録つきで個別に解除する本体（OS 非依存。カーネル操作は呼び出し側が渡す。NET-3・SEC-1）。
///
/// 手順: 排他ロックと未完了の操作が無いことを確かめる → `published` が当該メンバーの記録の 1 件と完全に一致する
/// こと（受け口・rule handle・テーブルハンドル・ネットワーク・トークン）を照合する → 生きたテーブルのハンドルと
/// 照合したうえで DELRULE → 成功したらメンバー記録から該当の公開を外して書き直し、**その後に**受け口の予約を解放する。
/// 記録に受け口の行がある間は予約を解放しない（取り残しは `delete_network` と detach の quarantine が回収する安全側）。
/// 照合で拒否・失敗したときは記録を変えず、`published` を [`UnpublishPortError`] に入れて返す。
///
/// 記録の書き直しに失敗したときは記録を読み直す。行が残っていれば（rename の前の失敗）予約を解放せず
/// [`RecordedError::Uncommitted`]（ルールは消えており、記録には古い公開が残る）。行が消えていれば（rename 後の失敗）
/// 予約を解放したうえで `Uncommitted` を返す。予約の解放に失敗したときは、ルールの削除を確かめ済みの印として墓標
/// （`unpublished` 印）を書き戻し（失敗しても取り残しの向き）、`rules: Removed`・`reservation_held: true` を返す。
/// 墓標と完全に一致する値での再試行は、カーネル操作をせず（DELRULE を送らず）予約の解放だけを完了する。
///
/// DELRULE の直前に記録へ残す解除の意図の印でも回復できる: 再試行で DELRULE が `NotFound`（バッチは all-or-nothing で
/// 何も消えていない）になっても、印があり生きたテーブルのハンドルが一致していれば、2 本を `delete_one` で 1 本ずつ
/// 削除する（各 1 本の ENOENT はそのルールが既に無い確認とみなし、残っているルールは確実に消す）。どちらかが ENOENT
/// 以外で失敗すれば記録と予約を保つ。印が無い ENOENT は成功扱いにしない。記録に当該の公開が無い値は、解除済みを示す
/// 永続記録が無いので受け付けず、DELRULE も予約の解放も行わない（予約は `delete_network` まで保持する）。
/// `registry` が空（再起動直後で `rebuild_port_registry_recorded` を呼んでいない）なら予約の解放は 0 件で成功する
/// （組み直した予約表なら、記録した公開の予約を 1 件解放する）。
// 理由: 世代・ガード・メンバー・公開・予約表に、カーネル操作の 3 本の注入（照会・一括削除・1 本削除）と記録の書き込みを
// 足した形で、まとめる型を作ると借用の寿命が呼び出し側へ漏れるため引数で受ける。
#[allow(clippy::too_many_arguments)]
pub(crate) fn unpublish_port_recorded_with<G, D, S, W>(
    host: &HostGeneration,
    guard: &NetworkLockGuard<'_>,
    member_id: &MemberId,
    published: PublishedPort,
    registry: &mut PortRegistry,
    table_info: G,
    delete: D,
    mut delete_one: S,
    mut write_member: W,
) -> Result<(), RecordedError<Box<UnpublishPortError>, ()>>
where
    G: FnOnce(&NftName) -> Result<TableInfo, NetError>,
    D: FnOnce(&NftName, (NftRuleHandle, NftRuleHandle)) -> Result<(), NftApplyFailure>,
    S: FnMut(&NftName, &'static str, NftRuleHandle) -> Result<(), NftApplyFailure>,
    W: FnMut(&crate::network_store::MemberRecord) -> Result<(), NetError>,
{
    require_exclusive_guard(guard)?;
    let realized = require_settled_current(guard, host)?;
    let members = guard.members().map_err(RecordedError::Store)?;
    let Some(rec) = members.iter().find(|m| m.id() == member_id) else {
        return Err(RecordedError::Store(NetError::new(
            NetErrorCode::NotFound,
            "member not found",
        )));
    };
    // 別ネットワークのトークンを持つ記録は、DELRULE の前に DataLoss で断る（復元は `realized` のトークンで値を
    // 作るため、後段の完全一致では検出できない）。
    check_member_owned(&realized, rec).map_err(RecordedError::Store)?;
    // 記録に無い公開は、予約の存在だけでは解除済みと証明できない（recorded attach 後の `publish_container_ports` で
    // 足した公開や、古い値と再公開の取り違えを区別できない）。DELRULE も予約の解放もせず断る（予約は delete_network
    // まで保持する。fail-closed。NET-3・SEC-1）。記録と食い違う公開（別メンバーのもの・ハンドル違い）も同じ。
    let Some(state) = rec.publish_state_of(&realized, &published) else {
        return Err(RecordedError::Op(Box::new(UnpublishPortError {
            error: precondition("published port does not match the member record"),
            rules: UnpublishRules::Unknown,
            reservation_held: true,
            published: Some(Box::new(published)),
        })));
    };
    let publish = *published.publish();
    let created = realized.to_created(NameResolution::default());
    // 墓標: ルールの削除は確かめ済み。カーネル操作（照会・DELRULE）をせず、消えたルールの handle を再び使わない。
    let published = if state == PublishState::Unpublished {
        published
    } else {
        // 前回の試行が DELRULE の前に残した解除の意図の印（再起動をまたいで DELRULE 成功後の記録更新失敗から回復する根拠）。
        let was_marked = state == PublishState::Unpublishing;
        // 印は生きたテーブルのハンドルとの照合を通った後、DELRULE の直前に書く（照合で断る経路では記録を変えない）。
        // 印を書けなければ DELRULE を送らない。印があれば、DELRULE の ENOENT（失敗のバッチは all-or-nothing で何も
        // 消えていない）は、前回の DELRULE が成功した後に記録の更新だけが失敗した状態とみなして続行する。
        // 印が無い初回の ENOENT は外部要因なので成功扱いにせず断る（fail-closed）。
        let delete = |table: &NftName, handles| {
            if !was_marked {
                let marked = rec
                    .with_unpublishing(&publish)
                    .and_then(|next| write_member(&next))
                    .map_err(|error| NftApplyFailure {
                        error,
                        outcome: NftBatchOutcome::NotSent,
                    });
                marked?;
            }
            let is_absent = |f: &NftApplyFailure| {
                f.outcome == NftBatchOutcome::Aborted && f.error.code() == NetErrorCode::NotFound
            };
            match delete(table, handles) {
                // 2 本の一括削除は片方の ENOENT で全体が中止される。印があるときは 1 本ずつ削除し、各 ENOENT だけを
                // そのルールが既に無いこととみなす。残っているルールの削除に失敗すれば、記録と予約を保つ。
                Err(f) if was_marked && is_absent(&f) => {
                    for (chain, handle) in [("prerouting", handles.0), ("output", handles.1)] {
                        match delete_one(table, chain, handle) {
                            Err(f) if !is_absent(&f) => return Err(f),
                            _ => {}
                        }
                    }
                    Ok(())
                }
                other => other,
            }
        };
        delete_published_rules_with(table_info, delete, &created, published)
            .map_err(|e| RecordedError::Op(Box::new(e)))?
    };
    // ルールは消えた。記録から公開を外す（予約の解放より先。記録に行がある間は予約を解放しない。#3343）。
    let uncommitted = |error: NetError| RecordedError::Uncommitted {
        error,
        value: Box::new(()),
    };
    let next = rec.without_publish(&publish).map_err(uncommitted)?;
    let mut write_error = None;
    if let Err(error) = write_member(&next) {
        // 書き込みの失敗が rename の前か後か判らない。読み直し、行が見えている（または確かめられない）間は予約を
        // 解放せず、次の再試行（印または墓標の経路）に委ねる。
        match guard.members() {
            Ok(ms)
                if ms
                    .iter()
                    .any(|m| m.id() == member_id && !m.has_publish(&publish)) =>
            {
                write_error = Some(error);
            }
            _ => return Err(uncommitted(error)),
        }
    }
    if let Err(error) = release_published_listener(registry, &published) {
        // 予約は残っている。ルール削除の確認済みを墓標として残す（書き戻しに失敗しても取り残しの向きで安全）。
        if let Ok(tomb) = rec.with_unpublished(&publish) {
            let _ = write_member(&tomb);
        }
        return Err(RecordedError::Op(Box::new(UnpublishPortError {
            error,
            rules: UnpublishRules::Removed,
            reservation_held: true,
            published: None,
        })));
    }
    match write_error {
        Some(error) => Err(uncommitted(error)),
        None => Ok(()),
    }
}

/// [`rebuild_port_registry_recorded`] の診断レポート（REPAIR-4）。ログは出さない（net は葉 crate。呼び出し側が
/// 件数と分類を構造化ログに出す）。所有トークンは載せない。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct PortRegistryRebuild {
    /// 走査したネットワーク数（定義が壊れたものを含む）。
    pub networks: usize,
    /// 新たに登録した受け口の数。
    pub registered: usize,
    /// 同じ持ち主で既に予約済みだった受け口の数（再実行・共有ファイル）。
    pub already_held: usize,
    /// 別の持ち主が持っていたため登録しなかった受け口の数。
    pub conflicts: usize,
    /// 読めない・食い違ったネットワーク（名前順）と分類。
    pub broken: Vec<(String, NetErrorCode)>,
    /// 受け口を特定できない保持の数（`members-intent/*`・ルールの一覧が無い quarantine の請求書）。登録も不完全化も
    /// しない。残った DNAT は公開前のカーネル dump が検出する（モジュール doc「決めた契約」・#3433）。
    pub unknown_port_holders: usize,
    /// `realized.intent` が残る（未照合の）ネットワーク数。
    pub unreconciled_networks: usize,
    /// 名前として不正な項目の数（自分の記録ではない）。
    pub unrecognized: usize,
}

impl PortRegistryRebuild {
    /// 予約表が記録と矛盾なく組み直せたか。偽なら `PortRegistry` に不完全の印が立っている。
    /// `unknown_port_holders` は見ない（dump が防御する。#3433）。
    pub fn is_complete(&self) -> bool {
        self.broken.is_empty() && self.conflicts == 0
    }
}

/// 記録から、再起動後の `PortRegistry` を組み直す（NET-3・REPAIR-4。方針はモジュール doc）。
///
/// `global` は共有・排他のどちらでもよい（各ネットワークは共有ロックで順に読む）。どの失敗経路でも、`Err` を返す前に
/// `registry` へ不完全の印を立てる。組み直し待ち（`PortRegistry::awaiting_rebuild`）の予約表は、
/// どの結果でも待ちが解ける（不完全なら印が拒否を続ける）。読めないネットワークがあっても、他のネットワークの登録は続ける。
///
/// `publish_deadline` までに公開を始める時間（1 秒）が残らなくなれば、次のネットワークを読まずに `Timeout`（REPAIR-5）。
/// 見るのはネットワークを読む前だけなので、読み始めた 1 つと、読み終えた後の登録は止めない。
pub fn rebuild_port_registry_recorded(
    global: &GlobalLockGuard<'_>,
    registry: &mut PortRegistry,
    publish_deadline: Instant,
) -> Result<PortRegistryRebuild, NetError> {
    let mut report = PortRegistryRebuild::default();
    let ensure_time = || ensure_publish_time_left(publish_deadline);
    let result = collect_recorded_listeners(global, &mut report, ensure_time)
        .and_then(|entries| registry.adopt(&entries));
    match result {
        Ok(outcome) => {
            report.registered = outcome.registered;
            report.already_held = outcome.already_held;
            report.conflicts = outcome.conflicts;
            if report.is_complete() {
                registry.clear_incomplete();
            } else {
                registry.mark_incomplete();
            }
            Ok(report)
        }
        Err(e) => {
            registry.mark_incomplete();
            Err(e)
        }
    }
}

type RecordedListener = (NetworkName, EndpointId, PortPublish);

/// 全ネットワークの記録から登録すべき受け口を集める（レポートの診断欄も埋める）。
///
/// 1 ネットワークを読む前に毎回 `ensure_time` を呼び、`Err` ならそこで打ち切って返す。
fn collect_recorded_listeners(
    global: &GlobalLockGuard<'_>,
    report: &mut PortRegistryRebuild,
    mut ensure_time: impl FnMut() -> Result<(), NetError>,
) -> Result<Vec<RecordedListener>, NetError> {
    let listing = global.list()?;
    report.unrecognized = listing.unrecognized;
    report.networks = listing.definitions.len() + listing.broken.len();
    report.broken = listing.broken;
    let mut entries = Vec::new();
    for def in &listing.definitions {
        ensure_time()?;
        let name = def.name();
        let guard = match global.lock_network_shared(name) {
            Ok(g) => g,
            // 列挙から施錠までの間に消えた。`remove` はメンバーが残るネットワークを消さないので予約すべき行は無い。
            Err(e) if e.code() == NetErrorCode::NotFound => continue,
            Err(e) => {
                report.broken.push((name.as_str().to_owned(), e.code()));
                continue;
            }
        };
        if let Err(e) = collect_network(&guard, report, &mut entries) {
            report.broken.push((name.as_str().to_owned(), e.code()));
        }
    }
    report.broken.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries)
}

/// 1 ネットワークの記録から受け口を集める。登録した後に見つけた不整合（所有トークン）は `Err` で返し、
/// 集めた分は保つ（登録しすぎは安全側）。
fn collect_network(
    guard: &NetworkLockGuard<'_>,
    report: &mut PortRegistryRebuild,
    entries: &mut Vec<RecordedListener>,
) -> Result<(), NetError> {
    let name = guard.network().clone();
    let realized = guard.realized()?;
    if guard.realized_intent()?.is_some() {
        report.unreconciled_networks += 1;
    }
    let members = guard.members()?;
    let intents = guard.member_intents()?;
    let reclaim = guard.reclaim_records()?;
    report.unknown_port_holders += intents.len();
    for claim in &reclaim.attach {
        match claim.port_rules() {
            Some(rules) => {
                for rp in &rules.ports {
                    entries.push((
                        claim.network().clone(),
                        claim.endpoint().clone(),
                        *rp.publish(),
                    ));
                }
            }
            None if claim.includes_quarantine() => report.unknown_port_holders += 1,
            None => {}
        }
    }
    let mut mismatch = None;
    for rec in &members {
        for rp in rec.publishes() {
            entries.push((name.clone(), rec.endpoint().clone(), *rp.publish()));
        }
        if let Some(r) = &realized
            && let Err(e) = check_member_owned(r, rec)
        {
            mismatch.get_or_insert(e);
        }
    }
    match (&realized, members.is_empty(), mismatch) {
        (_, _, Some(e)) => Err(e),
        (None, false, None) => Err(precondition("network is not realized")),
        _ => Ok(()),
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::time::Duration;

    use super::*;
    use crate::netlink_route::NetlinkRouteSocket;
    use crate::netns::ContainerNetns;
    use crate::network::delete::member_after_reboot::reclaim_member_after_reboot;
    use crate::network::delete::member_detach::reclaim_member;
    use crate::network::delete::{
        ContainerDetachError, LinuxDeleteOps, NetworkDeleteError, delete_network_with,
    };
    use crate::network::reconcile::{
        delete_completed_by_reconcile, reclaim_claimed_attach, reclaim_pending_attach,
        reconcile_with_sockets,
    };
    use crate::network::unpublish::{linux_delete_rule, linux_delete_rules, linux_table_info};
    use crate::network::{
        LinuxAttachOps, LinuxNetworkOps, NetworkCreateSpec, PortRegistry, PublishedPort,
        attach_container_with_generation, create_network_with_token, detach_container,
    };
    use crate::nftables_batch::NetlinkNetfilterSocket;

    /// ネットワークを作って `realized` に記録する（`create_network` の記録つき版）。
    ///
    /// `spec` の名前と `definition` の名前、`spec` の gateway と定義の subnet が整合している必要がある。
    /// `CAP_NET_ADMIN` は呼び出し側の責務。失敗時の規則はモジュール doc。
    pub fn create_network_recorded(
        route: &NetlinkRouteSocket,
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        definition: &NetworkDefinition,
        spec: &NetworkCreateSpec,
        timeout: Duration,
    ) -> Result<CreatedNetwork, RecordedError<Box<NetworkCreateError>, CreatedNetwork>> {
        if spec.name() != definition.name() {
            return Err(RecordedError::Store(NetError::new(
                NetErrorCode::InvalidArgument,
                "spec and definition name differ",
            )));
        }
        let host = nft.host_generation().map_err(RecordedError::Store)?;
        // realized が無いので掃除の対象（members-intent）も無い。pin の置き場は要らない。
        reconcile_with_sockets(route, nft, guard, timeout).map_err(RecordedError::Store)?;
        create_recorded_with(
            &host,
            guard,
            definition,
            spec.gateway(),
            |token| {
                create_network_with_token(
                    &LinuxNetworkOps {
                        route,
                        nft,
                        timeout,
                    },
                    spec,
                    token.to_owned(),
                )
            },
            |table| linux_table_info(nft, table, timeout),
        )
    }

    /// 記録から、メンバーの公開を [`PublishedPort`] として復元する（再起動後の経路。dump は使わない）。
    ///
    /// 復元した値は [`unpublish_port_recorded`] に渡す。契約は `restore_published_ports_recorded`。
    pub fn restore_published_ports(
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        member_id: &MemberId,
    ) -> Result<Vec<PublishedPort>, NetError> {
        restore_published_ports_recorded(&nft.host_generation()?, guard, member_id)
    }

    /// 記録から、メンバーの墓標（ルールの削除を確かめ済みで予約が残る公開）を復元する（#3343）。
    ///
    /// 返した値は [`unpublish_port_recorded`] にだけ渡す（カーネル操作なしで予約の解放を完了する）。
    /// `detach_container_recorded` の前に片付ける。契約は `restore_unpublished_ports_recorded`。
    pub fn restore_unpublished_ports(
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        member_id: &MemberId,
    ) -> Result<Vec<PublishedPort>, NetError> {
        restore_unpublished_ports_recorded(&nft.host_generation()?, guard, member_id)
    }

    /// 公開 1 件を記録つきで個別に解除する（`unpublish_container_port` の記録つき版。NET-3・#3068）。
    ///
    /// `published` は同じメンバーの記録から復元した値（または同じプロセスで attach した結果）に限る。
    /// 生きたテーブルのハンドルが記録と食い違えば DELRULE を送らず断る。`CAP_NET_ADMIN` は呼び出し側の責務。
    /// 失敗時の規則は `unpublish_port_recorded_with`。
    pub fn unpublish_port_recorded(
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        member_id: &MemberId,
        published: PublishedPort,
        registry: &mut PortRegistry,
        timeout: Duration,
    ) -> Result<(), RecordedError<Box<UnpublishPortError>, ()>> {
        let host = nft.host_generation().map_err(RecordedError::Store)?;
        unpublish_port_recorded_with(
            &host,
            guard,
            member_id,
            published,
            registry,
            |table| linux_table_info(nft, table, timeout),
            |table, handles| linux_delete_rules(nft, timeout, table, handles),
            |table, chain, handle| linux_delete_rule(nft, timeout, table, chain, handle),
            |r| guard.replace_member(r),
        )
    }

    /// コンテナを接続して `members/<id>` に記録する（`attach_container` の記録つき版）。
    ///
    /// IPAM は記録から組み直すため、呼び出し側は `StaticIpam` を持たない。`ports` は呼び出し側の予約表
    /// （公開の記録は `members/<id>` に載る）。`CAP_NET_ADMIN`・`CAP_SYS_ADMIN` は呼び出し側の責務。
    ///
    /// 成功した attach の後で、起動済みの DNS ヘルパー（`dns-helper` の記録があるとき）へ `Reload` を送り、`Loaded` を
    /// 2 秒まで待つ（NET-5・D11・D15）。ack が来なければ [`RecordedError::DnsNotLoaded`] で失敗にする。
    /// この失敗ではメンバー記録を消さない（呼び出し側が返された値で `detach_container_recorded` を呼べる）。
    // 理由: 非記録版 `attach_container` と同じく、netlink の 2 本のソケット・ロードガード・要求 ID・仕様・DNS・
    // ポート予約表・期限は別の所有者のもので、まとめる型を作ると借用の寿命が呼び出し側へ漏れるため引数で受ける。
    #[allow(clippy::too_many_arguments)]
    pub fn attach_container_recorded(
        route: &NetlinkRouteSocket,
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        member_id: &MemberId,
        spec: &ContainerAttachSpec,
        dns: &[IpAddr],
        ports: &mut PortRegistry,
        timeout: Duration,
    ) -> Result<
        AttachedContainer<ContainerNetns>,
        RecordedError<Box<ContainerAttachError>, AttachedContainer<ContainerNetns>>,
    > {
        let host = nft.host_generation().map_err(RecordedError::Store)?;
        reconcile_with_sockets(route, nft, guard, timeout).map_err(RecordedError::Store)?;
        let attached = attach_recorded_with(
            &host,
            guard,
            member_id,
            spec,
            dns,
            |table| linux_table_info(nft, table, timeout),
            |ipam, generation| {
                attach_container_with_generation(
                    &LinuxAttachOps {
                        route,
                        nft,
                        timeout,
                        publish_deadline: spec.publish_deadline,
                    },
                    spec,
                    ipam,
                    ports,
                    generation,
                )
            },
        );
        // 確定記録を書いた後に、起動済みの DNS ヘルパーへ名前の再読込を頼み、ack（`Loaded`）を 2 秒まで待つ
        // （D11・D15・#3071）。ヘルパーが無ければ何もしない。ack が来なければ `DnsNotLoaded` で失敗にする。
        finish_attach_with_reload(attached, || {
            crate::dns_helper::control::reload_dns_helper(guard, guard.net_op_recorder())
        })
    }

    /// コンテナを切り離して `members/<id>` を消す（`detach_container` の記録つき版）。
    ///
    /// 記録の検証で拒否した場合、渡した `container` は破棄される（netns の pin・veth・DNAT は残る）。外さない理由、
    /// 見分け方、`detach_member_recorded` での回収はモジュール doc「検証で拒否した `detach_container_recorded`」と
    /// `docs/setup/network-reclaim-recovery.md`。
    /// `NotFound` は記録を消したことの永続化までは表さない。答えに使う前に [`NetworkLockGuard::sync_removed_records`] を呼ぶ。
    // 理由: 下位の `detach_container` の引数（ソケット 2 本・接続済みコンテナ・公開ポート・予約表・期限）に
    // ガードと ID を足した形で、所有者がばらばらの借用をまとめる型を作ると寿命が呼び出し側へ漏れるため引数で受ける。
    #[allow(clippy::too_many_arguments)]
    pub fn detach_container_recorded(
        route: &NetlinkRouteSocket,
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        member_id: &MemberId,
        container: AttachedContainer<ContainerNetns>,
        extra_published: Vec<PublishedPort>,
        ports: &mut PortRegistry,
        timeout: Duration,
    ) -> Result<
        NetworkDeleteReport,
        RecordedError<Box<ContainerDetachError<ContainerNetns>>, NetworkDeleteReport>,
    > {
        let (endpoint, host_token) = (container.endpoint.clone(), container.host_token.clone());
        let identity = ContainerIdentity {
            endpoint: &endpoint,
            address: container.address,
            host_token: &host_token,
        };
        let host = nft.host_generation().map_err(RecordedError::Store)?;
        reconcile_with_sockets(route, nft, guard, timeout).map_err(RecordedError::Store)?;
        detach_recorded_with(&host, guard, member_id, identity, |created, ipam| {
            detach_container(
                route,
                nft,
                created,
                container,
                extra_published,
                ipam,
                ports,
                timeout,
            )
        })
    }

    /// 記録だけからメンバー 1 件を切り離して `members/<id>` を消す（再起動後の detach の入口。NET-1・NET-6・REPAIR-4・#3347）。
    ///
    /// 生きた `AttachedContainer` を取らない。`netns_dir` は接続時と同じ呼び出し側の固定設定で、記録の置き場と
    /// 一致しなければ断る。手順・関門・失敗時の規則は `detach_member_recorded_with`（接続の途中で落ちて意図記録だけが
    /// 残ったメンバーの回収を含む）。`timeout` は切り離し全体の
    /// 1 つの期限（REPAIR-5）。`CAP_NET_ADMIN`・`CAP_SYS_ADMIN` は呼び出し側の責務。
    /// `NotFound` は記録を消したことの永続化までは表さない。答えに使う前に [`NetworkLockGuard::sync_removed_records`] を呼ぶ。
    pub fn detach_member_recorded(
        route: &NetlinkRouteSocket,
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        member_id: &MemberId,
        netns_dir: &Path,
        ports: &mut PortRegistry,
        timeout: Duration,
    ) -> Result<
        NetworkDeleteReport,
        RecordedError<Box<NetworkDeleteError<ContainerNetns>>, NetworkDeleteReport>,
    > {
        let host = nft.host_generation().map_err(RecordedError::Store)?;
        detach_member_recorded_with(
            &host,
            guard,
            member_id,
            netns_dir,
            ports,
            |claim, dir| reclaim_member(route, nft, claim, dir, timeout).map_err(Box::new),
            |realized, attach| {
                reclaim_pending_attach(route, nft, realized, attach, timeout).map_err(Box::new)
            },
        )
    }

    /// 接続の失敗で残った `endpoint` の請求書を、残りの全部を自分のものと証明してから回収する（NET-1・SEC-1・REPAIR-4・#5834）。
    ///
    /// 手順・関門・失敗時の規則は `reclaim_attach_recorded_with`、証明の条件は `docs/design/network-wiring.md` の D11。
    /// `netns_dir` は接続時と同じ呼び出し側の固定設定、`timeout` は回収全体の 1 つの期限（REPAIR-5）。
    /// `CAP_NET_ADMIN`・`CAP_SYS_ADMIN` は呼び出し側の責務。
    pub fn reclaim_attach_recorded(
        route: &NetlinkRouteSocket,
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        endpoint: &EndpointId,
        netns_dir: &Path,
        timeout: Duration,
    ) -> Result<
        NetworkDeleteReport,
        RecordedError<Box<NetworkDeleteError<ContainerNetns>>, NetworkDeleteReport>,
    > {
        let host = nft.host_generation().map_err(RecordedError::Store)?;
        reclaim_attach_recorded_with(&host, guard, endpoint, |realized, claim, attach| {
            reclaim_claimed_attach(route, nft, realized, claim, attach, netns_dir, timeout)
                .map_err(Box::new)
        })
    }

    /// メンバー 1 件の切り離しを [`detach_member_recorded_after_reboot`] へ回せるかを、記録だけで確かめる（NET-1・SEC-1・#5834）。
    ///
    /// `Err` なら [`detach_member_recorded`] へ回す。条件は `check_detach_after_reboot_with`。何も変えない。
    pub fn check_detach_after_reboot(
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        member_id: &MemberId,
        endpoint: &EndpointId,
        netns_dir: &Path,
    ) -> Result<(), NetError> {
        let host = nft.host_generation()?;
        check_detach_after_reboot_with(&host, guard, member_id, endpoint, netns_dir)
    }

    /// ホストの再起動（boot ID の違い）をまたいで、記録だけからメンバー 1 件を切り離す（NET-1・NET-3・SEC-1・REPAIR-4）。
    ///
    /// カーネル資源は消さない（照会だけ。DELRULE も送らない）。前の boot の資源が今の boot に無いと確かめられた
    /// ときだけ、残った pin・ポート予約・メンバー記録を片付ける。boot ID が同じ記録、カーネルに資源が残る場合、
    /// 回収待ちの請求書が残る場合は何も変えずに断る（手動回収）。手順・関門は `detach_member_after_reboot_with`。
    /// `timeout` は照会全体の 1 つの期限（REPAIR-5）。全メンバーを片付けた後は `delete_network_recorded` が
    /// `realized` を消す。
    ///
    /// 前提: `CAP_SYS_ADMIN` による umount は要らないが、nftables の照会は読み取りでも対象 netns の
    /// `CAP_NET_ADMIN` を要する（無いと `PermissionDenied`）。
    /// `NotFound` は記録を消したことの永続化までは表さない。答えに使う前に [`NetworkLockGuard::sync_removed_records`] を呼ぶ。
    pub fn detach_member_recorded_after_reboot(
        route: &NetlinkRouteSocket,
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        member_id: &MemberId,
        netns_dir: &Path,
        ports: &mut PortRegistry,
        timeout: Duration,
    ) -> Result<
        NetworkDeleteReport,
        RecordedError<Box<NetworkDeleteError<ContainerNetns>>, NetworkDeleteReport>,
    > {
        let host = nft.host_generation().map_err(RecordedError::Store)?;
        detach_member_after_reboot_with(&host, guard, member_id, netns_dir, ports, |claim, dir| {
            reclaim_member_after_reboot(route, nft, claim, dir, timeout).map_err(Box::new)
        })
    }

    /// メンバーのいないネットワークを削除して `realized` を消す（`delete_network` の記録つき版）。
    ///
    /// 先頭の照合が、実体の無い `members-intent` を掃除して「`network still has members`」で止まらないようにする
    /// （pin の置き場は各意図記録に記録済み。#3346）。照合が前回途中で落ちた削除を完了させたときは、
    /// それを成功として返す（`realized` が無く再実行できないため。再試行を失敗にしない）。
    pub fn delete_network_recorded(
        route: &NetlinkRouteSocket,
        nft: &NetlinkNetfilterSocket,
        guard: &NetworkLockGuard<'_>,
        ports: &mut PortRegistry,
        timeout: Duration,
    ) -> Result<
        NetworkDeleteReport,
        RecordedError<Box<NetworkDeleteError<ContainerNetns>>, NetworkDeleteReport>,
    > {
        let report =
            reconcile_with_sockets(route, nft, guard, timeout).map_err(RecordedError::Store)?;
        if delete_completed_by_reconcile(&report, guard).map_err(RecordedError::Store)? {
            return Ok(NetworkDeleteReport::default());
        }
        let host = nft.host_generation().map_err(RecordedError::Store)?;
        let realized = guard.realized().map_err(RecordedError::Store)?;
        let ops = LinuxDeleteOps {
            route,
            nft,
            timeout,
            deadline: None,
            rebooted: realized.is_some_and(|r| r.generation().boot_id() != host.boot_id()),
        };
        delete_recorded_with(guard, |created, ipam| {
            delete_network_with(&ops, created, Vec::new(), ipam, ports).map_err(Box::new)
        })
    }
}

#[cfg(target_os = "linux")]
pub use linux::{
    attach_container_recorded, check_detach_after_reboot, create_network_recorded,
    delete_network_recorded, detach_container_recorded, detach_member_recorded,
    detach_member_recorded_after_reboot, reclaim_attach_recorded, restore_published_ports,
    restore_unpublished_ports, unpublish_port_recorded,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink_route::{IfIndex, IfName};
    use crate::network::{
        AttachResource, AttachRollbackReport, AttachStep, CONTAINER_IFNAME, CreateStep, EndpointId,
        NetnsDirRecord, NetworkName, NetworkResource, NetworkResourceNames, ResourceState,
        RollbackReport, VethNames,
    };
    use crate::network::{PortProtocol, PortPublish};
    use crate::network_store::{NetworkStore, SyncFault, fail_syncs_of_for_test};
    use crate::nftables_batch::NftTableHandle;
    use std::net::Ipv4Addr;
    use std::path::{Path, PathBuf};

    const BRIDGE_TOKEN: &str = "fandhe-net:web:1:0:0";
    const NETNS_DIR: &str = "/run/fc-test-ns";

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "fc-netrecorded-{}-{}-{tag}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_nanos())
            ));
            std::fs::create_dir(&p).unwrap();
            std::fs::set_permissions(&p, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
            Tmp(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn pfx(a: [u8; 4], len: u8) -> IpPrefix {
        IpPrefix::new(IpAddr::V4(Ipv4Addr::from(a)), len).unwrap()
    }
    /// 試験用の世代（呼び出したスレッドの現在値）。
    fn host() -> HostGeneration {
        HostGeneration::current().unwrap()
    }

    fn name() -> NetworkName {
        NetworkName::new("web").unwrap()
    }
    fn def() -> NetworkDefinition {
        NetworkDefinition::bridge("web", pfx([10, 0, 0, 0], 24)).unwrap()
    }
    fn created() -> CreatedNetwork {
        let n = name();
        let names = NetworkResourceNames::derive(&n).unwrap();
        CreatedNetwork {
            bridge: names.bridge().clone(),
            bridge_index: IfIndex::new(7).unwrap(),
            bridge_token: BRIDGE_TOKEN.to_owned(),
            table: names.table().clone(),
            gateway: pfx([10, 0, 0, 1], 24),
            name_resolution: NameResolution::default(),
            name: n,
        }
    }
    fn setup(t: &Tmp) -> NetworkStore {
        let store = NetworkStore::open(&t.0).unwrap();
        store.create(&def()).unwrap();
        store
    }
    /// テーブルハンドル 42 で `realized` を書く。
    fn realize(guard: &NetworkLockGuard<'_>) {
        realize_in(guard, HostGeneration::current().unwrap());
    }
    /// 世代を指定して `realized` を書く。
    fn realize_in(guard: &NetworkLockGuard<'_>, generation: HostGeneration) {
        guard
            .commit_realized(
                &RealizedRecord::from_created(
                    &created(),
                    pfx([10, 0, 0, 0], 24),
                    NftTableHandle::new(42).unwrap(),
                    generation,
                )
                .unwrap(),
            )
            .unwrap();
    }

    /// GETTABLE の応答の代役（handle 属性 4 と userdata 属性 6）。
    fn table_info_reply(handle: u64, userdata: &str) -> Result<TableInfo, NetError> {
        let mut p = vec![2u8, 0, 0, 0];
        for (ty, data) in [(4u16, &handle.to_be_bytes()[..]), (6, userdata.as_bytes())] {
            p.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
            p.extend_from_slice(&ty.to_ne_bytes());
            p.extend_from_slice(data);
            while p.len() % 4 != 0 {
                p.push(0);
            }
        }
        TableInfo::decode(&p)
    }
    /// 生きたテーブルのハンドルが `handle` で、所有トークンが一致する照会の代役。
    fn live_table(handle: u64) -> impl FnOnce(&NftName) -> Result<TableInfo, NetError> {
        move |_| table_info_reply(handle, BRIDGE_TOKEN)
    }
    fn spec(ep: &str) -> ContainerAttachSpec {
        ContainerAttachSpec::new(
            EndpointId::new(ep).unwrap(),
            &created(),
            PathBuf::from(NETNS_DIR),
        )
        .unwrap()
    }
    /// 記録済みメンバーと同じ同一性（detach の照合を通す側）。
    fn own(n: &NetworkLockGuard<'_>, id: &str) -> (EndpointId, IpPrefix, String) {
        let m = n
            .members()
            .unwrap()
            .into_iter()
            .find(|m| m.id().as_str() == id)
            .unwrap();
        (m.endpoint().clone(), m.address(), m.token().to_owned())
    }
    fn ident(o: &(EndpointId, IpPrefix, String)) -> ContainerIdentity<'_> {
        ContainerIdentity {
            endpoint: &o.0,
            address: o.1,
            host_token: &o.2,
        }
    }
    fn mid(s: &str) -> MemberId {
        MemberId::new(s).unwrap()
    }

    /// 成功する attach の代役。IPAM に払い出して接続結果を返す。
    fn ok_run(
        spec: &ContainerAttachSpec,
    ) -> impl FnOnce(&mut StaticIpam, &str) -> Result<AttachedContainer<()>, ContainerAttachError> + '_
    {
        move |ipam, generation| {
            let ep = spec.endpoint().clone();
            let address = ipam
                .allocate_pinned(&ep, NetnsDirRecord::new(PathBuf::from(NETNS_DIR), (8, 90)))
                .unwrap();
            let names = VethNames::derive(&ep).unwrap();
            Ok(AttachedContainer {
                host_veth: names.host().clone(),
                host_index: IfIndex::new(10).unwrap(),
                host_token: host_owner_token(BRIDGE_TOKEN, &ep, generation),
                peer_veth: names.peer().clone(),
                container_ifname: IfName::new(CONTAINER_IFNAME).unwrap(),
                netns_path: Path::new(NETNS_DIR).join(ep.as_str()),
                address,
                netns: (),
                published_ports: Vec::new(),
                pin_identity: None,
                endpoint: ep,
            })
        }
    }

    /// 取り残し（host veth）つきで失敗する attach の代役。
    fn failing_run(
        spec: &ContainerAttachSpec,
        leftover: Vec<(AttachResource, ResourceState)>,
    ) -> impl FnOnce(&mut StaticIpam, &str) -> Result<AttachedContainer<()>, ContainerAttachError> + '_
    {
        move |_ipam, generation| {
            let names = VethNames::derive(spec.endpoint()).unwrap();
            let leftover = leftover
                .into_iter()
                .map(|(r, s)| match r {
                    AttachResource::Veth(_) => (AttachResource::Veth(names.host().clone()), s),
                    other => (other, s),
                })
                .collect();
            Err(ContainerAttachError {
                error: NetError::new(NetErrorCode::Internal, "injected attach failure"),
                step: AttachStep::SetMaster,
                rollback: AttachRollbackReport {
                    removed: Vec::new(),
                    leftover,
                },
                owner: Some(Box::new(super::super::AttachOwner {
                    network: name(),
                    token: BRIDGE_TOKEN.to_owned(),
                    endpoint: spec.endpoint().clone(),
                    generation: generation.to_owned(),
                    pin: None,
                })),
            })
        }
    }

    fn veth_leftover() -> Vec<(AttachResource, ResourceState)> {
        vec![(
            AttachResource::Veth(IfName::new("placeholder").unwrap()),
            ResourceState::Present,
        )]
    }

    /// NET-1・#3067: attach の成功後にメンバー記録が具体値で読め、意図記録は残らない。
    #[test]
    fn net1_3067_attach_writes_member_after_success() {
        let t = Tmp::new("attach-ok");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = spec("c1");
        let dns: Vec<IpAddr> = vec!["1.1.1.1".parse().unwrap()];
        let att = attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s,
            &dns,
            live_table(42),
            ok_run(&s),
        )
        .unwrap();
        assert_eq!(att.address, pfx([10, 0, 0, 2], 24));
        let members = n.members().unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].address(), pfx([10, 0, 0, 2], 24));
        assert_eq!(members[0].endpoint().as_str(), "c1");
        assert_eq!(members[0].dns(), dns.as_slice());
        assert_eq!(members[0].token(), att.host_token);
        assert!(n.member_intents().unwrap().is_empty());
        // 二重の attach は拒否される。
        let again =
            attach_recorded_with(&host(), &n, &mid("c1"), &s, &[], live_table(42), ok_run(&s));
        assert_eq!(
            again.unwrap_err().store_code(),
            Some(NetErrorCode::AlreadyExists)
        );
    }

    /// NET-1・SEC-1・#5834: 回収待ちの請求書が残る endpoint の接続は、カーネルの照会も接続もせずに断り、意図記録を書かず
    /// 請求書を残す。ほかの endpoint の接続は断らない。
    #[test]
    fn net1_5834_attach_is_refused_while_its_claim_is_pending() {
        let t = Tmp::new("attach-claim");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let claim = FailedAttachClaim::from_record(
            "fandhe-net-attach-claim v1\nnetwork=web\nendpoint=c1\n\
             token=fandhe-net:web:1:0:0\ngeneration=00000000000000000000000000000001\n\
             veth=0\nnetns=1\npin=-\nquarantine=0\n",
        )
        .unwrap();
        n.save_reclaim_attach(&claim).unwrap();

        let refused = attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &spec("c1"),
            &[],
            |_| panic!("the table must not be queried while a claim is pending"),
            ok_run(&spec("c1")),
        );
        let Err(RecordedError::Store(e)) = refused else {
            panic!("expected Store error");
        };
        assert_eq!(
            (e.code(), e.message()),
            (
                NetErrorCode::FailedPrecondition,
                "endpoint has a pending reclaim record"
            )
        );
        assert!(n.member_intents().unwrap().is_empty());
        assert!(n.members().unwrap().is_empty());

        let other = attach_recorded_with(
            &host(),
            &n,
            &mid("c2"),
            &spec("c2"),
            &[],
            live_table(42),
            ok_run(&spec("c2")),
        );
        assert_eq!(other.unwrap().address, pfx([10, 0, 0, 2], 24));
        assert_eq!(n.reclaim_records().unwrap().attach, [claim]);
    }

    /// 名前つきの spec（NET-5・#3531）。
    fn named_spec(ep: &str, dns_name: &str) -> ContainerAttachSpec {
        spec(ep).with_dns_name(DnsName::new(dns_name).unwrap())
    }

    /// run が呼ばれたら失敗する代役（事前検査がカーネル操作の前に断ることの確認）。
    fn never_run(
        _: &mut StaticIpam,
        _: &str,
    ) -> Result<AttachedContainer<()>, ContainerAttachError> {
        panic!("run must not be called when the dns name is taken");
    }

    /// NET-5・#3531: コンテナ名が確定記録に載る。
    #[test]
    fn net5_3531_attach_records_dns_name() {
        let t = Tmp::new("dnsname-rec");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = named_spec("c1", "Web");
        attach_recorded_with(&host(), &n, &mid("c1"), &s, &[], live_table(42), ok_run(&s)).unwrap();
        let members = n.members().unwrap();
        assert_eq!(members[0].dns_name().map(DnsName::as_str), Some("web"));
    }

    /// NET-5・SEC-1・#3531: 既存メンバーの ID・名前、意図記録の ID と衝突する名前は、run も意図記録も作らず断る。
    #[test]
    fn net5_3531_attach_rejects_name_taken() {
        let t = Tmp::new("dnsname-taken");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s1 = named_spec("c1", "web");
        attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s1,
            &[],
            live_table(42),
            ok_run(&s1),
        )
        .unwrap();
        // 既存の名前 `web`・既存の ID `c1`（大文字小文字違い）を名乗る。
        for (id, taken) in [("c2", "WEB"), ("c3", "C1")] {
            let s = named_spec(id, taken);
            let r = attach_recorded_with(&host(), &n, &mid(id), &s, &[], live_table(42), never_run);
            assert_eq!(
                r.unwrap_err().store_code(),
                Some(NetErrorCode::AlreadyExists),
                "{taken}"
            );
            assert_eq!(n.members().unwrap().len(), 1);
            assert!(n.member_intents().unwrap().is_empty());
        }
        // 意図記録の ID と衝突する名前。
        let intent = MemberIntent::new(
            mid("pending"),
            EndpointId::new("pending").unwrap(),
            pfx([10, 0, 0, 9], 24),
            &host_owner_token(BRIDGE_TOKEN, &EndpointId::new("pending").unwrap(), "g"),
        )
        .unwrap();
        n.write_member_intent(&intent).unwrap();
        let s = named_spec("c4", "pending");
        let r = attach_recorded_with(&host(), &n, &mid("c4"), &s, &[], live_table(42), never_run);
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::AlreadyExists)
        );
        assert_eq!(n.member_intents().unwrap().len(), 1);
    }

    /// NET-5・SEC-1・#3531: 新しい ID が既存メンバーの名前と同じ正規化名なら断る（名前なしでも）。
    #[test]
    fn net5_3531_attach_rejects_id_taken_by_member_name() {
        let t = Tmp::new("dnsname-idtaken");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s1 = named_spec("c1", "c2");
        attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s1,
            &[],
            live_table(42),
            ok_run(&s1),
        )
        .unwrap();
        let s2 = spec("c2");
        let r = attach_recorded_with(&host(), &n, &mid("C2"), &s2, &[], live_table(42), never_run);
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::AlreadyExists)
        );
    }

    /// NET-5・#3553: `_` を含む名前は DNS に載らないが、attach は失敗しない。
    #[test]
    fn net5_3553_underscore_name_attaches_without_dns_registration() {
        let t = Tmp::new("dnsname-underscore");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        assert_eq!(
            DnsName::new("my_app").unwrap_err().code(),
            NetErrorCode::InvalidArgument
        );
        let s = spec("c1");
        attach_recorded_with(
            &host(),
            &n,
            &mid("my_app"),
            &s,
            &[],
            live_table(42),
            ok_run(&s),
        )
        .unwrap();
        let members = n.members().unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].dns_name(), None);
        let l = crate::dns_helper::load::names_from_members(&members);
        assert_eq!((l.entries.len(), l.skipped_invalid), (0, 1));
    }

    /// NET-5: 名前を使わない ID どうしの大文字小文字だけの衝突は受け付ける。
    #[test]
    fn net5_3531_attach_allows_case_only_id_collision_without_names() {
        let t = Tmp::new("dnsname-idcase");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s1 = spec("c1");
        attach_recorded_with(
            &host(),
            &n,
            &mid("Web"),
            &s1,
            &[],
            live_table(42),
            ok_run(&s1),
        )
        .unwrap();
        let s2 = spec("c2");
        attach_recorded_with(
            &host(),
            &n,
            &mid("web"),
            &s2,
            &[],
            live_table(42),
            ok_run(&s2),
        )
        .unwrap();
        assert_eq!(n.members().unwrap().len(), 2);
    }

    /// 取り残しつきの失敗: メンバー記録は無く、請求書が保存される。取り残しだけなら意図記録は消える。
    #[test]
    fn net1_3067_attach_failure_keeps_no_member_and_saves_claim() {
        let t = Tmp::new("attach-fail");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = spec("c1");
        let r = attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s,
            &[],
            live_table(42),
            failing_run(&s, veth_leftover()),
        );
        assert!(matches!(r, Err(RecordedError::Op(_))));
        assert!(n.members().unwrap().is_empty());
        assert!(n.member_intents().unwrap().is_empty());
        let claims = n.reclaim_records().unwrap();
        assert_eq!(claims.attach.len(), 1);
        assert_eq!(claims.attach[0].endpoint().as_str(), "c1");
        assert!(claims.attach[0].includes_veth());
        // 取り残しが無い失敗は請求書を作らない。
        let s2 = spec("c2");
        let r = attach_recorded_with(
            &host(),
            &n,
            &mid("c2"),
            &s2,
            &[],
            live_table(42),
            failing_run(&s2, Vec::new()),
        );
        assert!(matches!(r, Err(RecordedError::Op(_))));
        assert_eq!(n.reclaim_records().unwrap().attach.len(), 1);
        assert!(n.member_intents().unwrap().is_empty());
    }

    /// quarantine つきの失敗では意図記録を残し、そのアドレスを再割り当てしない。
    #[test]
    fn net1_3067_attach_quarantine_keeps_intent_and_address() {
        let t = Tmp::new("attach-quar");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = spec("c1");
        let leftover = vec![(
            AttachResource::Address(pfx([10, 0, 0, 2], 24)),
            ResourceState::Unknown,
        )];
        let _ = attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s,
            &[],
            live_table(42),
            failing_run(&s, leftover),
        );
        assert_eq!(n.member_intents().unwrap().len(), 1);
        let s2 = spec("c2");
        let att = attach_recorded_with(
            &host(),
            &n,
            &mid("c2"),
            &s2,
            &[],
            live_table(42),
            ok_run(&s2),
        )
        .unwrap();
        assert_eq!(att.address, pfx([10, 0, 0, 3], 24));
    }

    /// 意図記録だけが残った（落ちた）後の attach は、そのアドレスを避ける。
    #[test]
    fn net1_3067_crash_after_intent_counts_address() {
        let t = Tmp::new("crash");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let host_token = host_owner_token(
            BRIDGE_TOKEN,
            &EndpointId::new("c1").unwrap(),
            "00000000000000000000000000000001",
        );
        n.write_member_intent(
            &MemberIntent::new(
                mid("c1"),
                EndpointId::new("c1").unwrap(),
                pfx([10, 0, 0, 2], 24),
                &host_token,
            )
            .unwrap(),
        )
        .unwrap();
        let s = spec("c2");
        let att =
            attach_recorded_with(&host(), &n, &mid("c2"), &s, &[], live_table(42), ok_run(&s))
                .unwrap();
        assert_eq!(att.address, pfx([10, 0, 0, 3], 24));
    }

    /// 確定記録の永続化に失敗しても成功した接続の値は返り、意図記録は残る。
    #[test]
    fn net1_3067_attach_result_mismatch_keeps_intent() {
        let t = Tmp::new("mismatch");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = spec("c1");
        let r = attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s,
            &[],
            live_table(42),
            |ipam, generation| {
                let mut att = ok_run(&s)(ipam, generation)?;
                att.address = pfx([10, 0, 0, 9], 24);
                Ok(att)
            },
        );
        assert!(matches!(r, Err(RecordedError::Uncommitted { .. })));
        assert_eq!(n.member_intents().unwrap().len(), 1);
        assert!(n.members().unwrap().is_empty());
    }

    /// NET-1・SEC-1・#5834: 請求書と確定記録の両方があるメンバーの切り離しは、カーネル操作を始めずに断り、両方を残す。
    /// 請求書が無くなれば切り離せる。
    #[test]
    fn net1_5834_detach_is_refused_while_its_claim_is_pending() {
        let t = Tmp::new("detach-claim");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = spec("c1");
        attach_recorded_with(&host(), &n, &mid("c1"), &s, &[], live_table(42), ok_run(&s)).unwrap();
        let generation = "00000000000000000000000000000001";
        let endpoint = EndpointId::new("c1").unwrap();
        let claim = FailedAttachClaim::for_test(
            name(),
            endpoint,
            BRIDGE_TOKEN,
            generation,
            true,
            false,
            false,
        );
        n.save_reclaim_attach(&claim).unwrap();

        let ran = std::cell::Cell::new(0usize);
        let o = own(&n, "c1");
        let detach = || {
            detach_recorded_with::<Box<ContainerDetachErrorUnit>, _>(
                &host(),
                &n,
                &mid("c1"),
                ident(&o),
                |_, _| {
                    ran.set(ran.get() + 1);
                    Ok(NetworkDeleteReport::default())
                },
            )
        };
        let Err(RecordedError::Store(e)) = detach() else {
            panic!("expected Store error");
        };
        assert_eq!(
            (e.code(), e.message()),
            (
                NetErrorCode::FailedPrecondition,
                "endpoint has a pending reclaim record"
            )
        );
        assert_eq!((ran.get(), n.members().unwrap().len()), (0, 1));
        assert_eq!(
            n.reclaim_records().unwrap().attach,
            std::slice::from_ref(&claim)
        );

        assert!(n.remove_reclaim_attach_if(&claim).unwrap());
        assert!(detach().is_ok());
        assert_eq!((ran.get(), n.members().unwrap().len()), (1, 0));
    }

    /// detach の成功後にメンバー記録が消え、次の attach が同じアドレスを再び払い出す。
    #[test]
    fn net1_3067_detach_removes_member_and_frees_address() {
        let t = Tmp::new("detach");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s1 = spec("c1");
        attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s1,
            &[],
            live_table(42),
            ok_run(&s1),
        )
        .unwrap();
        let s2 = spec("c2");
        attach_recorded_with(
            &host(),
            &n,
            &mid("c2"),
            &s2,
            &[],
            live_table(42),
            ok_run(&s2),
        )
        .unwrap();
        assert_eq!(n.rebuild_ipam().unwrap().allocated_count(), 2);
        let seen = std::cell::Cell::new(0usize);
        let o1 = own(&n, "c1");
        let r = detach_recorded_with::<Box<ContainerDetachErrorUnit>, _>(
            &host(),
            &n,
            &mid("c1"),
            ident(&o1),
            |_c, ipam: &mut StaticIpam| {
                seen.set(ipam.allocated_count());
                Ok(NetworkDeleteReport::default())
            },
        );
        assert!(r.is_ok());
        assert_eq!(seen.get(), 2, "run には組み直した IPAM が渡る");
        assert_eq!(n.members().unwrap().len(), 1);
        assert_eq!(n.rebuild_ipam().unwrap().allocated_count(), 1);
        let s3 = spec("c3");
        let att = attach_recorded_with(
            &host(),
            &n,
            &mid("c3"),
            &s3,
            &[],
            live_table(42),
            ok_run(&s3),
        )
        .unwrap();
        assert_eq!(att.address, pfx([10, 0, 0, 2], 24));
        // 記録に無いメンバーの detach は NotFound。
        let o3 = own(&n, "c3");
        let r = detach_recorded_with::<Box<ContainerDetachErrorUnit>, _>(
            &host(),
            &n,
            &mid("zz"),
            ident(&o3),
            |_c, _i| Ok(NetworkDeleteReport::default()),
        );
        assert_eq!(r.unwrap_err().store_code(), Some(NetErrorCode::NotFound));
    }

    /// NET-1・#3067: 別メンバーの同一性での detach はカーネル操作の前に拒否され、記録は残る。
    #[test]
    fn net1_3067_detach_rejects_foreign_container() {
        let t = Tmp::new("detach-foreign");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let (s1, s2) = (spec("c1"), spec("c2"));
        attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s1,
            &[],
            live_table(42),
            ok_run(&s1),
        )
        .unwrap();
        attach_recorded_with(
            &host(),
            &n,
            &mid("c2"),
            &s2,
            &[],
            live_table(42),
            ok_run(&s2),
        )
        .unwrap();
        let o2 = own(&n, "c2");
        let ran = std::cell::Cell::new(false);
        let r = detach_recorded_with::<Box<ContainerDetachErrorUnit>, _>(
            &host(),
            &n,
            &mid("c1"),
            ident(&o2),
            |_c, _i| {
                ran.set(true);
                Ok(NetworkDeleteReport::default())
            },
        );
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
        assert!(!ran.get(), "カーネル操作は始めない");
        assert_eq!(n.members().unwrap().len(), 2);
    }

    /// NET-1・#3067: 共有ガードでは detach / attach / delete をカーネル操作の前に拒否する。
    #[test]
    fn net1_3067_shared_guard_rejected_before_kernel_ops() {
        let t = Tmp::new("shared-guard");
        let store = setup(&t);
        {
            let g = store.lock_global_exclusive().unwrap();
            let n = g.lock_network(&name()).unwrap();
            realize(&n);
            let s1 = spec("c1");
            attach_recorded_with(
                &host(),
                &n,
                &mid("c1"),
                &s1,
                &[],
                live_table(42),
                ok_run(&s1),
            )
            .unwrap();
        }
        let g = store.lock_global_shared().unwrap();
        let n = g.lock_network_shared(&name()).unwrap();
        let o1 = own(&n, "c1");
        let ran = std::cell::Cell::new(false);
        let r = detach_recorded_with::<Box<ContainerDetachErrorUnit>, _>(
            &host(),
            &n,
            &mid("c1"),
            ident(&o1),
            |_c, _i| {
                ran.set(true);
                Ok(NetworkDeleteReport::default())
            },
        );
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
        let r = delete_recorded_with::<(), (), _>(&n, |_c, _i| {
            ran.set(true);
            Ok(())
        });
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
        assert!(!ran.get());
    }

    /// NET-1・#3067: gateway と同じ DNS・重複 DNS の attach は意図記録もカーネル操作も無しで拒否する。
    #[test]
    fn net1_3067_attach_rejects_bad_dns_before_intent() {
        let t = Tmp::new("attach-bad-dns");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s1 = spec("c1");
        let gw = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ext = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        for dns in [vec![gw], vec![ext, ext]] {
            let r = attach_recorded_with::<(), _, _>(
                &host(),
                &n,
                &mid("c1"),
                &s1,
                &dns,
                live_table(42),
                |_i, _g| panic!("カーネル操作は始めない"),
            );
            assert_eq!(
                r.unwrap_err().store_code(),
                Some(NetErrorCode::InvalidArgument)
            );
            assert!(n.member_intents().unwrap().is_empty());
        }
    }

    /// NET-1・REPAIR-4・#6068: 消した記録の置き場のどれかを同期できない間は、意図記録も書かず、接続も削除も始めない。
    #[test]
    fn net1_6068_attach_and_delete_wait_for_removed_records() {
        let _fault = SyncFault::on_this_thread();
        let t = Tmp::new("unsynced-removals");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let (s1, s2) = (spec("c1"), spec("c2"));
        // 3 つの置き場を作ってから、記録を空にする。
        let failed = failing_run(&s1, veth_leftover());
        attach_recorded_with(&host(), &n, &mid("c1"), &s1, &[], live_table(42), failed)
            .unwrap_err();
        let claim = n.reclaim_records().unwrap().attach.remove(0);
        n.remove_reclaim_attach_if(&claim).unwrap();
        attach_recorded_with(
            &host(),
            &n,
            &mid("c2"),
            &s2,
            &[],
            live_table(42),
            ok_run(&s2),
        )
        .unwrap();
        n.remove_member(&mid("c2")).unwrap();

        let internal = Some(NetErrorCode::Internal);
        for dir in [
            &["members"] as &'static [&'static str],
            &["members-intent"],
            &["pending-reclaim/attach"],
        ] {
            fail_syncs_of_for_test(dir);
            let attached =
                attach_recorded_with(&host(), &n, &mid("c1"), &s1, &[], live_table(42), never_run);
            assert_eq!(attached.unwrap_err().store_code(), internal, "{dir:?}");
            let deleted = delete_recorded_with::<(), (), _>(&n, |_, _| panic!("{dir:?}"));
            assert_eq!(deleted.unwrap_err().store_code(), internal, "{dir:?}");
            fail_syncs_of_for_test(&[]);
            assert!(n.member_intents().unwrap().is_empty(), "{dir:?}");
            assert!(n.realized_intent().unwrap().is_none(), "{dir:?}");
        }
        delete_recorded_with::<(), (), _>(&n, |_, _| Ok(())).unwrap();
    }

    /// NET-1・#3067: 回収待ちの請求書が残るネットワークは削除しない。
    #[test]
    fn net1_3067_delete_rejects_pending_reclaim() {
        let t = Tmp::new("delete-reclaim");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s1 = spec("c1");
        let r = attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s1,
            &[],
            live_table(42),
            failing_run(&s1, veth_leftover()),
        );
        assert!(matches!(r, Err(RecordedError::Op(_))));
        assert!(!n.reclaim_records().unwrap().attach.is_empty());
        let r = delete_recorded_with::<(), (), _>(&n, |_c, _i| panic!("カーネル操作は始めない"));
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
    }

    /// detach が失敗してもメンバー記録は残る。
    #[test]
    fn net1_3067_detach_failure_keeps_member() {
        let t = Tmp::new("detach-fail");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s1 = spec("c1");
        attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s1,
            &[],
            live_table(42),
            ok_run(&s1),
        )
        .unwrap();
        let o1 = own(&n, "c1");
        let r = detach_recorded_with(&host(), &n, &mid("c1"), ident(&o1), |_c, _i| {
            Err::<NetworkDeleteReport, _>(Box::new(ContainerDetachErrorUnit))
        });
        assert!(matches!(r, Err(RecordedError::Op(_))));
        assert_eq!(n.members().unwrap().len(), 1);
    }

    /// 試験用の切り離し失敗（請求書なし）。
    #[derive(Debug)]
    struct ContainerDetachErrorUnit;
    impl DetachClaim for Box<ContainerDetachErrorUnit> {
        fn attach_claim(&self) -> Option<super::super::FailedAttachClaim> {
            None
        }
    }

    fn create_err(leftover: Vec<(NetworkResource, ResourceState)>) -> NetworkCreateError {
        NetworkCreateError {
            error: NetError::new(NetErrorCode::Internal, "injected create failure"),
            step: CreateStep::CreateNftTable,
            rollback: RollbackReport {
                removed: Vec::new(),
                leftover,
            },
            owner_token: Some(Box::new((name(), BRIDGE_TOKEN.to_owned()))),
        }
    }

    /// create の成功で `realized` が書かれ、意図記録は消える。二重の create は拒否される。
    #[test]
    fn net1_3067_create_success_writes_realized() {
        let t = Tmp::new("create-ok");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let seen = std::cell::RefCell::new(String::new());
        let out = create_recorded_with(
            &host(),
            &n,
            &def(),
            pfx([10, 0, 0, 1], 24),
            |token| {
                *seen.borrow_mut() = token.to_owned();
                // 実行中は意図記録が読める。
                assert_eq!(
                    n.realized_intent().unwrap().unwrap().token(),
                    token,
                    "カーネル操作の前に意図記録がある"
                );
                let mut c = created();
                c.bridge_token = token.to_owned();
                Ok(c)
            },
            |_| table_info_reply(42, &seen.borrow()),
        )
        .unwrap();
        assert_eq!(out.bridge_token, *seen.borrow());
        let rec = n.realized().unwrap().unwrap();
        assert_eq!(
            rec.table_handle().get(),
            42,
            "作成直後に照会したハンドルを記録する"
        );
        assert_eq!(rec.gateway(), pfx([10, 0, 0, 1], 24));
        assert_eq!(rec.subnet(), pfx([10, 0, 0, 0], 24));
        assert_eq!(n.realized_intent().unwrap(), None);
        let again = create_recorded_with(
            &host(),
            &n,
            &def(),
            pfx([10, 0, 0, 1], 24),
            |_| Ok(created()),
            |_| table_info_reply(42, BRIDGE_TOKEN),
        );
        assert_eq!(
            again.unwrap_err().store_code(),
            Some(NetErrorCode::AlreadyExists)
        );
    }

    /// 保存済みの定義と方式・subnet が違う定義での create は、意図記録もカーネル操作も無しで拒否する（D10）。
    #[test]
    fn net1_3067_create_rejects_definition_differing_from_stored() {
        let t = Tmp::new("create-def-mismatch");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let other_subnet = NetworkDefinition::bridge("web", pfx([10, 1, 0, 0], 24)).unwrap();
        let pasta = NetworkDefinition::pasta("web").unwrap();
        for d in [other_subnet, pasta] {
            let r = create_recorded_with(
                &host(),
                &n,
                &d,
                pfx([10, 1, 0, 1], 24),
                |_| panic!("カーネル操作は始めない"),
                |_| panic!("照会も始めない"),
            );
            assert_eq!(
                r.unwrap_err().store_code(),
                Some(NetErrorCode::FailedPrecondition)
            );
            assert_eq!(n.realized_intent().unwrap(), None);
        }
    }

    /// create が取り残しつきで失敗したら請求書を残し、意図記録は消える。保存できなければ意図記録が残る。
    #[test]
    fn net1_3067_create_failure_leaves_claim() {
        let t = Tmp::new("create-fail");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let leftover = vec![(
            NetworkResource::Bridge(IfName::new("fcbr0").unwrap()),
            ResourceState::Unknown,
        )];
        let r = create_recorded_with(
            &host(),
            &n,
            &def(),
            pfx([10, 0, 0, 1], 24),
            |_| Err(create_err(leftover)),
            |_| panic!("失敗した作成では照会しない"),
        );
        assert!(matches!(r, Err(RecordedError::Op(_))));
        assert_eq!(n.realized().unwrap(), None);
        assert_eq!(n.realized_intent().unwrap(), None);
        let claim = n.reclaim_records().unwrap().create.unwrap();
        assert!(claim.includes_bridge());
        assert!(!claim.includes_table());
        // gateway が subnet の外なら、カーネル操作の前に拒否する。
        let r = create_recorded_with(
            &host(),
            &n,
            &def(),
            pfx([10, 9, 0, 1], 24),
            |_| panic!("must not run"),
            |_| panic!("must not run"),
        );
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::InvalidArgument)
        );
    }

    /// 残った `realized.intent` は次の操作を拒否する（未照合の fail-closed）。
    #[test]
    fn net1_3067_unreconciled_intent_is_fail_closed() {
        let t = Tmp::new("unreconciled");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        n.write_realized_intent(
            &RealizedIntent::new(
                RealizedOp::Delete,
                name(),
                BRIDGE_TOKEN,
                pfx([10, 0, 0, 0], 24),
                pfx([10, 0, 0, 1], 24),
                host(),
            )
            .unwrap(),
        )
        .unwrap();
        let s = spec("c1");
        let r = attach_recorded_with(&host(), &n, &mid("c1"), &s, &[], live_table(42), ok_run(&s));
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
        assert!(n.member_intents().unwrap().is_empty());
    }

    /// delete: メンバーがいれば拒否、いなければ成功して `realized` が消える。失敗なら意図記録が残る。
    #[test]
    fn net1_3067_delete_removes_realized() {
        let t = Tmp::new("delete");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = spec("c1");
        attach_recorded_with(&host(), &n, &mid("c1"), &s, &[], live_table(42), ok_run(&s)).unwrap();
        let r = delete_recorded_with::<(), (), _>(&n, |_c, _i| Ok(()));
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
        n.remove_member(&mid("c1")).unwrap();
        let failed = delete_recorded_with::<(), &str, _>(&n, |_c, _i| Err("boom"));
        assert!(matches!(failed, Err(RecordedError::Op("boom"))));
        assert!(n.realized_intent().unwrap().is_some());
        // 未完了の操作が残っていれば、次の delete も拒否される。
        let blocked = delete_recorded_with::<(), (), _>(&n, |_c, _i| Ok(()));
        assert_eq!(
            blocked.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
        n.remove_realized_intent().unwrap();
        delete_recorded_with::<(), (), _>(&n, |c, ipam| {
            assert_eq!(c.name.as_str(), "web");
            assert_eq!(ipam.allocated_count(), 0);
            Ok(())
        })
        .unwrap();
        assert_eq!(n.realized().unwrap(), None);
        assert_eq!(n.realized_intent().unwrap(), None);
    }

    // ---- #3068: 公開ハンドルとテーブルハンドルの記録・再起動後の個別解除 ----

    fn rule(n: u64) -> NftRuleHandle {
        NftRuleHandle::new(n).unwrap()
    }

    fn web_publish() -> PortPublish {
        PortPublish::new(PortProtocol::Tcp, Ipv4Addr::new(192, 0, 2, 10), 8080, 80).unwrap()
    }

    /// 公開 1 件（handle 2・3）を返す attach の代役。
    fn run_with_publish(
        spec: &ContainerAttachSpec,
    ) -> impl FnOnce(&mut StaticIpam, &str) -> Result<AttachedContainer<()>, ContainerAttachError> + '_
    {
        move |ipam, generation| {
            let mut att = ok_run(spec)(ipam, generation)?;
            att.published_ports = vec![PublishedPort::new(
                &name(),
                BRIDGE_TOKEN,
                spec.endpoint(),
                web_publish(),
                (rule(2), rule(3)),
            )];
            Ok(att)
        }
    }

    /// 解除の試験の結果: (結果, DELRULE に渡った (table, pre, out), delete の回数)。
    type UnpubOut = (
        Result<(), RecordedError<Box<UnpublishPortError>, ()>>,
        Vec<String>,
        u32,
    );

    fn unpublish_with(
        n: &NetworkLockGuard<'_>,
        published: PublishedPort,
        reg: &mut PortRegistry,
        live_handle: u64,
    ) -> UnpubOut {
        let calls = std::cell::RefCell::new(Vec::new());
        let count = std::cell::Cell::new(0u32);
        let r = unpublish_port_recorded_with(
            &host(),
            n,
            &mid("c1"),
            published,
            reg,
            |_| table_info_reply(live_handle, BRIDGE_TOKEN),
            |t, (a, b)| {
                count.set(count.get() + 1);
                calls
                    .borrow_mut()
                    .push(format!("{} {} {}", t.as_str(), a.get(), b.get()));
                Ok(())
            },
            |_, _, _| unreachable!("delete_one must not be called"),
            |r| n.replace_member(r),
        );
        (r, calls.into_inner(), count.get())
    }

    /// 公開 1 件つきで attach し、ストアを閉じて開き直す（再起動の模擬）ための準備。
    fn attach_published(t: &Tmp) {
        let store = setup(t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = spec("c1");
        let att = attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s,
            &[],
            live_table(42),
            run_with_publish(&s),
        )
        .unwrap();
        // 同じプロセスで返す値にも、記録したテーブルハンドルが束縛される。
        assert_eq!(att.published_ports.len(), 1);
        assert_eq!(
            att.published_ports[0]
                .table_handle()
                .map(NftTableHandle::get),
            Some(42)
        );
        let m = n.members().unwrap();
        assert_eq!(m[0].table_handle().map(NftTableHandle::get), Some(42));
        assert_eq!(m[0].publishes().len(), 1);
        assert_eq!(m[0].publishes()[0].prerouting().get(), 2);
        assert_eq!(m[0].publishes()[0].output().get(), 3);
        assert_eq!(*m[0].publishes()[0].publish(), web_publish());
    }

    /// NET-3・#3068: create は作成直後に照会したテーブルハンドルを記録する。userdata が他者のもの・照会失敗なら
    /// `realized` を書かず `Uncommitted`（意図記録は残る）。
    #[test]
    fn net3_3068_create_requires_owned_table_handle() {
        for reply in [
            table_info_reply(42, "someone-else"),
            Err(NetError::new(NetErrorCode::Timeout, "slow")),
        ] {
            let t = Tmp::new("create-handle");
            let store = setup(&t);
            let g = store.lock_global_exclusive().unwrap();
            let n = g.lock_network(&name()).unwrap();
            let r = create_recorded_with(
                &host(),
                &n,
                &def(),
                pfx([10, 0, 0, 1], 24),
                |token| {
                    let mut c = created();
                    c.bridge_token = token.to_owned();
                    Ok(c)
                },
                |_| reply,
            );
            assert!(matches!(r, Err(RecordedError::Uncommitted { .. })));
            assert_eq!(n.realized().unwrap(), None);
            assert!(n.realized_intent().unwrap().is_some());
        }
    }

    /// NET-3・#3068: attach の成功で公開（受け口と rule handle 2 本）とテーブルハンドルがメンバー記録に載る。
    #[test]
    fn net3_3068_attach_records_publish_and_table_handle() {
        let t = Tmp::new("attach-publish");
        attach_published(&t);
    }

    /// NET-3・#3068（受け入れ条件 2）: 再起動を模して（ストアを開き直し）記録から公開を復元し、空の `PortRegistry` で
    /// 個別解除が成功する。DELRULE に記録した handle（2・3）が渡り、メンバー記録から公開が消える。
    #[test]
    fn net3_3068_restart_restore_then_unpublish_succeeds() {
        let t = Tmp::new("restart-ok");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let mut restored = restore_published_ports_recorded(&host(), &n, &mid("c1")).unwrap();
        assert_eq!(restored.len(), 1);
        let p = restored.remove(0);
        assert_eq!(p.table_handle().map(NftTableHandle::get), Some(42));
        assert_eq!(*p.publish(), web_publish());
        assert_eq!(p.endpoint().as_str(), "c1");
        let mut reg = PortRegistry::new();
        let (r, calls, count) = unpublish_with(&n, p, &mut reg, 42);
        r.unwrap();
        assert_eq!(count, 1);
        assert_eq!(calls, vec![format!("{} 2 3", created().table.as_str())]);
        // 空の予約表では解放が 0 件で、それでも成功する。記録からは公開とテーブルハンドルが消える。
        assert_eq!(reg.len(), 0);
        let m = n.members().unwrap();
        assert_eq!((m[0].table_handle(), m[0].publishes().len()), (None, 0));
        assert!(
            restore_published_ports_recorded(&host(), &n, &mid("c1"))
                .unwrap()
                .is_empty()
        );
    }

    /// NET-3・SEC-1・#3068（受け入れ条件 1）: 再起動後、テーブルが作り直されて生きたハンドルが 77 になっていれば、
    /// userdata が一致していても DELRULE を送らず `StaleHandles` で断り、メンバー記録は変わらない。
    #[test]
    fn net3_3068_restart_recreated_table_refuses_without_deleting() {
        let t = Tmp::new("restart-stale");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let before = std::fs::read(t.0.join("@networks/web/members/c1")).unwrap();
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let mut reg = PortRegistry::new();
        let (r, calls, count) = unpublish_with(&n, p, &mut reg, 77);
        assert_eq!(count, 0, "他者のルールを消さない");
        assert!(calls.is_empty());
        let Err(RecordedError::Op(e)) = r else {
            panic!("expected Op error");
        };
        assert_eq!(e.error.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(e.rules, UnpublishRules::StaleHandles);
        assert!(e.published.is_some());
        let after = std::fs::read(t.0.join("@networks/web/members/c1")).unwrap();
        assert_eq!(before, after, "記録は書き換えない");
    }

    /// NET-3・SEC-1・#3068: テーブルが作り直されて生きたハンドルが記録と違うとき、attach はカーネル資源を作る前
    /// （`run` と意図記録の前）に断り、メンバー記録を書かない。
    #[test]
    fn net3_3068_attach_refuses_recreated_table_before_kernel_ops() {
        let t = Tmp::new("attach-stale-table");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = spec("c1");
        let ran = std::cell::Cell::new(false);
        let r = attach_recorded_with::<(), _, _>(
            &host(),
            &n,
            &mid("c1"),
            &s,
            &[],
            live_table(77),
            |_, _| {
                ran.set(true);
                unreachable!("run must not be called")
            },
        );
        let Err(RecordedError::Store(e)) = r else {
            panic!("expected Store error");
        };
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(!ran.get());
        assert!(n.members().unwrap().is_empty());
        assert!(n.member_intents().unwrap().is_empty());
    }

    /// NET-3・SEC-1・#3068: 他者のテーブル（userdata 不一致）でも attach を断る。
    #[test]
    fn net3_3068_attach_refuses_foreign_table() {
        let t = Tmp::new("attach-foreign-table");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s = spec("c1");
        let r = attach_recorded_with::<(), _, _>(
            &host(),
            &n,
            &mid("c1"),
            &s,
            &[],
            |_| table_info_reply(42, "someone-else"),
            |_, _| unreachable!("run must not be called"),
        );
        assert!(matches!(r, Err(RecordedError::Store(_))));
        assert!(n.member_intents().unwrap().is_empty());
    }

    /// NET-3・REPAIR-1・#3068: DELRULE の成功後に記録の更新が済まないまま再起動した状態（意図の印が残り、ルールは
    /// 既に無い）から、DELRULE の ENOENT を許して記録の更新だけを再開できる。印の無い初回の ENOENT は断る。
    #[test]
    fn net3_3068_unpublish_recovers_after_delrule_succeeded_but_record_stale() {
        let t = Tmp::new("unpublish-recover");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let enoent = || NftApplyFailure {
            error: NetError::new(NetErrorCode::NotFound, "no such rule"),
            outcome: NftBatchOutcome::Aborted,
        };
        let run = |reg: &mut PortRegistry, fail: Option<NftApplyFailure>| {
            let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
                .unwrap()
                .remove(0);
            unpublish_port_recorded_with(
                &host(),
                &n,
                &mid("c1"),
                p,
                reg,
                |_| table_info_reply(42, BRIDGE_TOKEN),
                |_, _| fail.map_or(Ok(()), Err),
                // 1 本ずつの削除では 2 本とも既に無い（ENOENT）。
                |_, _, _| Err(enoent()),
                |r| n.replace_member(r),
            )
        };
        let mut reg = PortRegistry::new();
        // 初回: 印を書いてから DELRULE を送る。ENOENT は断り、公開と印が記録に残る。
        let Err(RecordedError::Op(e)) = run(&mut reg, Some(enoent())) else {
            panic!("expected Op error");
        };
        assert_eq!(e.error.code(), NetErrorCode::NotFound);
        assert_eq!(e.rules, UnpublishRules::Present);
        let m = n.members().unwrap();
        assert_eq!(m[0].publishes().len(), 1);
        assert!(m[0].is_unpublishing(&web_publish()));
        // 再起動後の再試行: 印があるので ENOENT でも記録の更新だけが進む。
        run(&mut reg, Some(enoent())).unwrap();
        let m = n.members().unwrap();
        assert_eq!((m[0].table_handle(), m[0].publishes().len()), (None, 0));
    }

    /// NET-3・REPAIR-1・#3068: 印があっても、ENOENT 以外の失敗（結果不明など）は成功扱いにしない。
    #[test]
    fn net3_3068_unpublish_marked_non_enoent_failure_stays_refused() {
        let t = Tmp::new("unpublish-marked-fail");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let rec = n.members().unwrap().remove(0);
        n.replace_member(&rec.with_unpublishing(&web_publish()).unwrap())
            .unwrap();
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let mut reg = PortRegistry::new();
        let r = unpublish_port_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            p,
            &mut reg,
            |_| table_info_reply(42, BRIDGE_TOKEN),
            |_, _| {
                Err(NftApplyFailure {
                    error: NetError::new(NetErrorCode::Internal, "timeout"),
                    outcome: NftBatchOutcome::Unknown,
                })
            },
            |_, _, _| unreachable!("delete_one must not be called"),
            |r| n.replace_member(r),
        );
        let Err(RecordedError::Op(e)) = r else {
            panic!("expected Op error");
        };
        assert_eq!(e.rules, UnpublishRules::Unknown);
        assert_eq!(n.members().unwrap()[0].publishes().len(), 1);
    }

    /// NET-3・SEC-1・#3068: 印があり一括削除が ENOENT で中止されても、片方のルールだけが残っていればそれを 1 本ずつ
    /// 確実に消す。残りの削除が失敗すれば記録（公開と印）を保ち、成功なら記録を更新する。
    #[test]
    fn net3_3068_unpublish_marked_enoent_deletes_remaining_rule_individually() {
        let t = Tmp::new("unpublish-partial");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let rec = n.members().unwrap().remove(0);
        n.replace_member(&rec.with_unpublishing(&web_publish()).unwrap())
            .unwrap();
        let enoent = || NftApplyFailure {
            error: NetError::new(NetErrorCode::NotFound, "no such rule"),
            outcome: NftBatchOutcome::Aborted,
        };
        let run = |one_out: Result<(), NftApplyFailure>| {
            let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
                .unwrap()
                .remove(0);
            let calls = std::cell::RefCell::new(Vec::new());
            let r = unpublish_port_recorded_with(
                &host(),
                &n,
                &mid("c1"),
                p,
                &mut PortRegistry::new(),
                |_| table_info_reply(42, BRIDGE_TOKEN),
                |_, _| Err(enoent()),
                |_, chain, h| {
                    calls.borrow_mut().push(format!("{chain} {}", h.get()));
                    if chain == "prerouting" {
                        Err(enoent())
                    } else {
                        one_out.clone()
                    }
                },
                |r| n.replace_member(r),
            );
            (r, calls.into_inner())
        };
        // 残った output の削除が失敗: 記録と印を保ち、予約も保つ。
        let (r, calls) = run(Err(NftApplyFailure {
            error: NetError::new(NetErrorCode::Internal, "timeout"),
            outcome: NftBatchOutcome::Unknown,
        }));
        assert!(matches!(r, Err(RecordedError::Op(_))));
        assert_eq!(calls, ["prerouting 2", "output 3"]);
        let m = n.members().unwrap();
        assert_eq!(m[0].publishes().len(), 1);
        assert!(m[0].is_unpublishing(&web_publish()));
        // output の削除が成功: 記録から公開が外れる。
        let (r, _) = run(Ok(()));
        r.unwrap();
        assert_eq!(n.members().unwrap()[0].publishes().len(), 0);
    }

    /// NET-3・SEC-1・#3068: 記録に無い公開は、予約があっても解除済みとは証明できないので、DELRULE も予約の解放もせず
    /// 断る（recorded attach 後の追加公開や古い値での再試行が、別の公開の予約を外さない）。
    #[test]
    fn net3_3068_unpublish_not_in_record_keeps_reservation() {
        let t = Tmp::new("unpublish-rewritten");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let rec = n.members().unwrap().remove(0);
        n.replace_member(&rec.without_publish(&web_publish()).unwrap())
            .unwrap();
        let mut reg = PortRegistry::new();
        reg.reserve(&name(), p.endpoint(), &[*p.publish()]).unwrap();
        let r = unpublish_port_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            p,
            &mut reg,
            |_| unreachable!("table_info must not be called"),
            |_, _| unreachable!("delete must not be called"),
            |_, _, _| unreachable!("delete_one must not be called"),
            |r| n.replace_member(r),
        );
        let Err(RecordedError::Op(e)) = r else {
            panic!("expected Op error");
        };
        assert_eq!(e.error.code(), NetErrorCode::FailedPrecondition);
        assert!(e.reservation_held && e.published.is_some());
        // 予約は 1 件のまま残る。
        assert_eq!(reg.held_by(&name(), &EndpointId::new("c1").unwrap()), Ok(1));
    }

    /// NET-3・SEC-1・#3068: 別の boot ID・network namespace の世代で採ったハンドルの記録は、復元・解除・attach の
    /// いずれもカーネル操作の前に FailedPrecondition で断る（再起動後にハンドルが偶然一致しても別のルールを消さない）。
    #[test]
    fn net3_3068_foreign_generation_refused_before_kernel_ops() {
        let t = Tmp::new("foreign-generation");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let now = HostGeneration::current().unwrap();
        let other_boot = HostGeneration::new(
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            crate::network_store::NetnsIdentity::new(5, 1),
        )
        .unwrap();
        assert_ne!(now, other_boot);
        realize_in(&n, other_boot);
        let msg = "recorded nft handles belong to another boot or network namespace";
        let r = restore_published_ports_recorded(&host(), &n, &mid("c1"));
        assert_eq!(r.unwrap_err().message(), msg);
        let p = PublishedPort::new(
            &name(),
            BRIDGE_TOKEN,
            &EndpointId::new("c1").unwrap(),
            web_publish(),
            (rule(2), rule(3)),
        )
        .with_table_handle(NftTableHandle::new(42).unwrap());
        let mut reg = PortRegistry::new();
        let r = unpublish_port_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            p,
            &mut reg,
            |_| unreachable!("table_info must not be called"),
            |_, _| unreachable!("delete must not be called"),
            |_, _, _| unreachable!("delete_one must not be called"),
            |r| n.replace_member(r),
        );
        let Err(RecordedError::Store(e)) = r else {
            panic!("expected Store error");
        };
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(e.message(), msg);
        let s = spec("c1");
        let r = attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s,
            &[],
            live_table(42),
            run_with_publish(&s),
        );
        assert!(matches!(r, Err(RecordedError::Store(ref e)) if e.message() == msg));
        // 拒否は意図記録の前: メンバー記録は作られない。
        assert!(n.members().unwrap().is_empty());
    }

    /// NET-3・SEC-1・#3068: 世代の照合は、呼び出し側が渡す（操作対象のソケットの）世代と行う。boot ID が同じでも
    /// network namespace の同一性が違えば、プロセス既定の値が記録と一致していても断る。
    #[test]
    fn net3_3068_same_boot_other_netns_refused() {
        let t = Tmp::new("other-netns");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        // 記録はこのスレッドの現在値で書く。
        realize(&n);
        let cur = host();
        assert!(
            restore_published_ports_recorded(&cur, &n, &mid("c1"))
                .is_err_and(|e| e.code() == NetErrorCode::NotFound)
        );
        let other = HostGeneration::new(
            cur.boot_id(),
            crate::network_store::NetnsIdentity::new(
                cur.netns().dev().wrapping_add(1),
                cur.netns().ino(),
            ),
        )
        .unwrap();
        let e = restore_published_ports_recorded(&other, &n, &mid("c1")).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "recorded nft handles belong to another boot or network namespace"
        );
    }

    /// NET-3・SEC-1・#3068: 記録と一致しない公開（テーブルハンドル違い・受け口違い）は、カーネル操作の前に断る。
    #[test]
    fn net3_3068_unpublish_rejects_port_not_in_record() {
        let t = Tmp::new("unpublish-mismatch");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let good = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let other_handle = PublishedPort::new(
            &name(),
            BRIDGE_TOKEN,
            good.endpoint(),
            *good.publish(),
            (good.prerouting_handle(), good.output_handle()),
        )
        .with_table_handle(NftTableHandle::new(41).unwrap());
        let other_port = PublishedPort::new(
            &name(),
            BRIDGE_TOKEN,
            good.endpoint(),
            PortPublish::new(PortProtocol::Tcp, Ipv4Addr::new(192, 0, 2, 10), 9090, 80).unwrap(),
            (rule(2), rule(3)),
        )
        .with_table_handle(NftTableHandle::new(42).unwrap());
        let unbound = PublishedPort::new(
            &name(),
            BRIDGE_TOKEN,
            good.endpoint(),
            *good.publish(),
            (rule(2), rule(3)),
        );
        for p in [other_handle, other_port, unbound] {
            let mut reg = PortRegistry::new();
            let (r, _, count) = unpublish_with(&n, p, &mut reg, 42);
            assert_eq!(count, 0);
            let Err(RecordedError::Op(e)) = r else {
                panic!("expected Op error");
            };
            assert_eq!(e.error.code(), NetErrorCode::FailedPrecondition);
            assert!(e.reservation_held && e.published.is_some());
        }
        assert_eq!(n.members().unwrap()[0].publishes().len(), 1);
    }

    /// NET-3・SEC-1・#3068: 別ネットワークのトークンを持つメンバー記録は、復元も解除も DataLoss で断り、
    /// DELRULE を送らず記録も変えない。
    #[test]
    fn net3_3068_foreign_token_record_refused_on_restore_and_unpublish() {
        let t = Tmp::new("foreign-token");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let good = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let path = t.0.join("@networks/web/members/c1");
        let bytes = std::fs::read(&path).unwrap();
        let alt: String = BRIDGE_TOKEN
            .chars()
            .map(|c| if c == 'a' { 'b' } else { 'a' })
            .collect();
        assert_ne!(alt, BRIDGE_TOKEN);
        let mut text = String::from_utf8(bytes).unwrap();
        text = text.replace(BRIDGE_TOKEN, &alt);
        std::fs::write(&path, text.as_bytes()).unwrap();
        let before = std::fs::read(&path).unwrap();
        let e = restore_published_ports_recorded(&host(), &n, &mid("c1")).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        let mut reg = PortRegistry::new();
        let (r, calls, count) = unpublish_with(&n, good, &mut reg, 42);
        assert_eq!(count, 0, "他者のルールを消さない");
        assert!(calls.is_empty());
        let Err(RecordedError::Store(e)) = r else {
            panic!("expected Store error");
        };
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(before, std::fs::read(&path).unwrap());
    }

    /// NET-3・#3068: 共有ロックのガードでは解除せず（カーネル操作の前に拒否）、復元（読み取り）はできる。
    #[test]
    fn net3_3068_shared_guard_restores_but_cannot_unpublish() {
        let t = Tmp::new("unpublish-shared");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_shared().unwrap();
        let n = g.lock_network_shared(&name()).unwrap();
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let mut reg = PortRegistry::new();
        let (r, _, count) = unpublish_with(&n, p, &mut reg, 42);
        assert_eq!(count, 0);
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
        assert_eq!(
            restore_published_ports_recorded(&host(), &n, &mid("zz"))
                .unwrap_err()
                .code(),
            NetErrorCode::NotFound
        );
    }
    // ---- #3343: 解除済みを示す墓標（`unpublished` 印）と、記録を先に書いて予約を後に解放する順序 ----

    use crate::network_store::MemberRecord;

    type TombOut = (Result<(), RecordedError<Box<UnpublishPortError>, ()>>, u32);

    /// 記録つきの解除を、カーネル操作の回数を数え `write_member` を差し込んで実行する。
    /// `forbid_kernel` が真なら照会・削除の呼び出しで panic する（墓標の経路はカーネル操作をしない）。
    fn unpublish_writing(
        n: &NetworkLockGuard<'_>,
        host: &HostGeneration,
        published: PublishedPort,
        reg: &mut PortRegistry,
        forbid_kernel: bool,
        write: impl FnMut(&MemberRecord) -> Result<(), NetError>,
    ) -> TombOut {
        let count = std::cell::Cell::new(0u32);
        let enoent = || NftApplyFailure {
            error: NetError::new(NetErrorCode::NotFound, "no such rule"),
            outcome: NftBatchOutcome::Aborted,
        };
        let r = unpublish_port_recorded_with(
            host,
            n,
            &mid("c1"),
            published,
            reg,
            |_| {
                assert!(!forbid_kernel, "table_info must not be called");
                table_info_reply(42, BRIDGE_TOKEN)
            },
            |_, _| {
                assert!(!forbid_kernel, "delete must not be called");
                count.set(count.get() + 1);
                Ok(())
            },
            |_, _, _| {
                assert!(!forbid_kernel, "delete_one must not be called");
                count.set(count.get() + 1);
                Err(enoent())
            },
            write,
        );
        (r, count.get())
    }

    fn held(reg: &mut PortRegistry) -> usize {
        reg.held_by(&name(), &EndpointId::new("c1").unwrap())
            .unwrap()
    }

    /// 共有ファイルの予約表（予約済み）と、その正しい内容・壊した内容を返す。
    fn shared_reg(t: &Tmp) -> (PortRegistry, PathBuf, Vec<u8>) {
        let path = t.0.join("ports.reg");
        let mut reg = PortRegistry::with_shared_file(path.clone());
        reg.reserve(&name(), &EndpointId::new("c1").unwrap(), &[web_publish()])
            .unwrap();
        let good = std::fs::read(&path).unwrap();
        (reg, path, good)
    }

    /// 予約の解放を失敗させ（共有ファイルを壊す）、墓標を残した状態にする。再試行用の復元値と共有ファイルの正しい内容を返す。
    fn leave_tombstone(t: &Tmp) -> (PortRegistry, PathBuf, Vec<u8>, Vec<PublishedPort>) {
        attach_published(t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let (mut reg, path, good) = shared_reg(t);
        let retry = restore_published_ports_recorded(&host(), &n, &mid("c1")).unwrap();
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        std::fs::write(&path, b"garbage\n").unwrap();
        let (r, count) =
            unpublish_writing(&n, &host(), p, &mut reg, false, |r| n.replace_member(r));
        assert_eq!(count, 1);
        let Err(RecordedError::Op(e)) = r else {
            panic!("expected Op error");
        };
        assert_eq!(e.rules, UnpublishRules::Removed);
        assert!(e.reservation_held && e.published.is_none());
        std::fs::write(&path, &good).unwrap();
        (reg, path, good, retry)
    }

    /// NET-3・SEC-1・#3343: DELRULE の成功後に予約の解放が失敗しても、墓標が永続化され、復元は墓標を
    /// 通常の公開として返さない（detach に渡すと消えたルールへ DELRULE するため）。
    #[test]
    fn net3_3343_release_failure_leaves_tombstone_and_keeps_reservation() {
        let t = Tmp::new("tomb-leave");
        let (mut reg, _path, _good, _retry) = leave_tombstone(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let m = n.members().unwrap();
        assert_eq!(m[0].publishes().len(), 1);
        assert!(m[0].is_unpublished(&web_publish()));
        assert!(!m[0].is_unpublishing(&web_publish()));
        assert!(
            restore_published_ports_recorded(&host(), &n, &mid("c1"))
                .unwrap()
                .is_empty()
        );
        let tomb = restore_unpublished_ports_recorded(&host(), &n, &mid("c1")).unwrap();
        assert_eq!(tomb.len(), 1);
        assert_eq!(
            (
                tomb[0].prerouting_handle().get(),
                tomb[0].output_handle().get(),
                tomb[0].table_handle().map(NftTableHandle::get)
            ),
            (2, 3, Some(42))
        );
        assert_eq!(held(&mut reg), 1);
    }

    /// NET-3・SEC-1・#3343: 墓標と完全に一致する値での再試行は、カーネル操作をせずに予約を解放して完了する。
    #[test]
    fn net3_3343_tombstone_retry_releases_without_kernel_ops() {
        let t = Tmp::new("tomb-retry");
        let (mut reg, _path, _good, mut retry) = leave_tombstone(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        assert_eq!(held(&mut reg), 1);
        let tomb = restore_unpublished_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let (r, count) =
            unpublish_writing(&n, &host(), tomb, &mut reg, true, |r| n.replace_member(r));
        r.unwrap();
        assert_eq!(count, 0);
        assert_eq!(held(&mut reg), 0);
        let m = n.members().unwrap();
        assert_eq!((m[0].table_handle(), m[0].publishes().len()), (None, 0));
        // 通常の公開として復元した値（記録の外れた古い値）は断る。
        let stale = retry.remove(0);
        let (r, count) =
            unpublish_writing(&n, &host(), stale, &mut reg, true, |r| n.replace_member(r));
        assert_eq!(count, 0);
        assert!(matches!(r, Err(RecordedError::Op(_))));
    }

    /// NET-3・SEC-1・#3343: 墓標と一致しない値（別の rule handle・別のテーブルハンドル・別の受け口）は、
    /// 記録も予約も変えず `FailedPrecondition` で断る。
    #[test]
    fn net3_3343_tombstone_mismatch_refused_keeps_reservation() {
        let t = Tmp::new("tomb-mismatch");
        let (mut reg, _path, _good, _retry) = leave_tombstone(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let before = n.members().unwrap();
        let other_listener =
            PortPublish::new(PortProtocol::Tcp, Ipv4Addr::new(192, 0, 2, 10), 9090, 80).unwrap();
        let mk = |publish: PortPublish, h: (u64, u64), table: u64| {
            PublishedPort::new(
                &name(),
                BRIDGE_TOKEN,
                &EndpointId::new("c1").unwrap(),
                publish,
                (rule(h.0), rule(h.1)),
            )
            .with_table_handle(NftTableHandle::new(table).unwrap())
        };
        for p in [
            mk(web_publish(), (2, 9), 42),
            mk(web_publish(), (9, 3), 42),
            mk(web_publish(), (2, 3), 43),
            mk(other_listener, (2, 3), 42),
        ] {
            let (r, count) =
                unpublish_writing(&n, &host(), p, &mut reg, true, |r| n.replace_member(r));
            assert_eq!(count, 0);
            let Err(RecordedError::Op(e)) = r else {
                panic!("expected Op error");
            };
            assert_eq!(e.error.code(), NetErrorCode::FailedPrecondition);
            assert!(e.reservation_held);
            assert_eq!(n.members().unwrap(), before);
            assert_eq!(held(&mut reg), 1);
        }
    }

    /// NET-3・SEC-1・#3343: 行を外す書き込みが rename の前に失敗したら予約を解放せず `Uncommitted`。記録は印のまま残り、
    /// その後の再試行（印の経路）で完了する。
    #[test]
    fn net3_3343_removal_write_failed_before_rename_keeps_reservation() {
        let t = Tmp::new("removal-before-rename");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let mut reg = PortRegistry::new();
        reg.reserve(&name(), &EndpointId::new("c1").unwrap(), &[web_publish()])
            .unwrap();
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let calls = std::cell::Cell::new(0u32);
        let (r, count) = unpublish_writing(&n, &host(), p, &mut reg, false, |r| {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                n.replace_member(r)
            } else {
                Err(NetError::new(NetErrorCode::Internal, "write failed"))
            }
        });
        assert_eq!(count, 1);
        assert!(matches!(r, Err(RecordedError::Uncommitted { .. })));
        assert_eq!(held(&mut reg), 1);
        let m = n.members().unwrap();
        assert!(m[0].is_unpublishing(&web_publish()));
        // 再試行: 印の経路（一括削除は ENOENT、1 本ずつの削除も ENOENT）。
        let enoent = || NftApplyFailure {
            error: NetError::new(NetErrorCode::NotFound, "no such rule"),
            outcome: NftBatchOutcome::Aborted,
        };
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        unpublish_port_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            p,
            &mut reg,
            |_| table_info_reply(42, BRIDGE_TOKEN),
            |_, _| Err(enoent()),
            |_, _, _| Err(enoent()),
            |r| n.replace_member(r),
        )
        .unwrap();
        assert_eq!(held(&mut reg), 0);
        assert_eq!(n.members().unwrap()[0].publishes().len(), 0);
    }

    /// NET-3・SEC-1・#3343: 行を外す書き込みが rename の後に失敗した（行は消えている）なら、予約は解放し、
    /// 永続化を確認できていないので `Uncommitted` を返す。
    #[test]
    fn net3_3343_removal_renamed_then_failed_releases_and_reports_uncommitted() {
        let t = Tmp::new("removal-after-rename");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let mut reg = PortRegistry::new();
        reg.reserve(&name(), &EndpointId::new("c1").unwrap(), &[web_publish()])
            .unwrap();
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let calls = std::cell::Cell::new(0u32);
        let (r, _) = unpublish_writing(&n, &host(), p, &mut reg, false, |r| {
            calls.set(calls.get() + 1);
            n.replace_member(r)?;
            if calls.get() == 2 {
                Err(NetError::new(NetErrorCode::Internal, "fsync failed"))
            } else {
                Ok(())
            }
        });
        assert!(matches!(r, Err(RecordedError::Uncommitted { .. })));
        assert_eq!(held(&mut reg), 0);
        assert_eq!(n.members().unwrap()[0].publishes().len(), 0);
    }

    /// NET-3・SEC-1・#3343: 予約の解放も墓標の書き戻しも失敗したら、記録に行は無く予約が残る（取り残しの向き）。
    /// その後の再試行は記録に無い値として断り、予約を外さない。
    #[test]
    fn net3_3343_tombstone_writeback_failure_keeps_reservation_fail_closed() {
        let t = Tmp::new("tomb-writeback-fail");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let (mut reg, path, good) = shared_reg(&t);
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let again = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        std::fs::write(&path, b"garbage\n").unwrap();
        let calls = std::cell::Cell::new(0u32);
        let (r, _) = unpublish_writing(&n, &host(), p, &mut reg, false, |r| {
            calls.set(calls.get() + 1);
            if calls.get() <= 2 {
                n.replace_member(r)
            } else {
                Err(NetError::new(NetErrorCode::Internal, "write failed"))
            }
        });
        let Err(RecordedError::Op(e)) = r else {
            panic!("expected Op error");
        };
        assert_eq!(
            (e.rules, e.reservation_held),
            (UnpublishRules::Removed, true)
        );
        assert_eq!(n.members().unwrap()[0].publishes().len(), 0);
        std::fs::write(&path, &good).unwrap();
        assert_eq!(held(&mut reg), 1);
        let (r, count) =
            unpublish_writing(&n, &host(), again, &mut reg, true, |r| n.replace_member(r));
        assert_eq!(count, 0);
        let Err(RecordedError::Op(e)) = r else {
            panic!("expected Op error");
        };
        assert_eq!(e.error.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(held(&mut reg), 1);
    }

    /// NET-3・SEC-1・#3343: 別の世代で見た墓標は、カーネル操作も予約の解放もせずに断る。
    #[test]
    fn net3_3343_tombstone_foreign_generation_refused() {
        let t = Tmp::new("tomb-foreign-gen");
        let (mut reg, _path, _good, _retry) = leave_tombstone(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let tomb = restore_unpublished_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let other = HostGeneration::new(
            "ffffffff-ffff-ffff-ffff-ffffffffffff",
            crate::network_store::NetnsIdentity::new(5, 1),
        )
        .unwrap();
        assert!(restore_unpublished_ports_recorded(&other, &n, &mid("c1")).is_err());
        let (r, count) =
            unpublish_writing(&n, &other, tomb, &mut reg, true, |r| n.replace_member(r));
        assert_eq!(count, 0);
        let Err(RecordedError::Store(e)) = r else {
            panic!("expected Store error");
        };
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(held(&mut reg), 1);
        assert!(n.members().unwrap()[0].is_unpublished(&web_publish()));
    }

    /// NET-3・SEC-1・#3343: `published_ports` は墓標を返さず、`unpublished_ports` は墓標だけを返す（handle・テーブルハンドルは
    /// 記録の値）。最後の墓標を外すと `table-handle` も外れる。
    #[test]
    fn net3_3343_member_published_ports_excludes_tombstone() {
        let t = Tmp::new("tomb-member-ports");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let realized = settled_realized(&n).unwrap();
        let rec = n.members().unwrap().remove(0);
        assert_eq!(rec.published_ports(&realized).len(), 1);
        assert!(rec.unpublished_ports(&realized).is_empty());
        let tomb = rec.with_unpublished(&web_publish()).unwrap();
        assert!(tomb.published_ports(&realized).is_empty());
        let ports = tomb.unpublished_ports(&realized);
        assert_eq!(ports.len(), 1);
        assert_eq!(
            (
                ports[0].prerouting_handle().get(),
                ports[0].output_handle().get(),
                ports[0].table_handle().map(NftTableHandle::get)
            ),
            (2, 3, Some(42))
        );
        let gone = tomb.without_publish(&web_publish()).unwrap();
        assert_eq!((gone.table_handle(), gone.publishes().len()), (None, 0));
    }

    const PIN: crate::network::attach_claim::PinIdentity =
        crate::network::attach_claim::PinIdentity {
            dev: 8,
            ino: 9,
            serial: 77,
        };

    /// 公開 1 件と pin の識別子を返す attach の代役（#3347）。
    fn run_with_publish_and_pin(
        spec: &ContainerAttachSpec,
    ) -> impl FnOnce(&mut StaticIpam, &str) -> Result<AttachedContainer<()>, ContainerAttachError> + '_
    {
        move |ipam, generation| {
            let mut att = run_with_publish(spec)(ipam, generation)?;
            att.pin_identity = Some(CreatedPin {
                id: PIN,
                dir: (8, 90),
                boot: None,
            });
            Ok(att)
        }
    }

    /// c1（公開 1 件・pin つき）と c2（公開なし・pin なし）を attach したストアを用意する。
    fn attach_two(t: &Tmp) {
        let store = setup(t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s1 = spec("c1");
        attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s1,
            &[],
            live_table(42),
            run_with_publish_and_pin(&s1),
        )
        .unwrap();
        let s2 = spec("c2");
        attach_recorded_with(
            &host(),
            &n,
            &mid("c2"),
            &s2,
            &[],
            live_table(42),
            ok_run(&s2),
        )
        .unwrap();
    }

    type DetachOut = Result<NetworkDeleteReport, RecordedError<(), NetworkDeleteReport>>;

    /// 記録だけからの detach を、`run` に渡った請求書を控えて実行する。
    fn detach_member(
        n: &NetworkLockGuard<'_>,
        id: &str,
        dir: &str,
        reg: &mut PortRegistry,
        run_result: Result<(), ()>,
    ) -> (DetachOut, Option<super::super::FailedAttachClaim>) {
        let seen = std::cell::RefCell::new(None);
        let r = detach_member_recorded_with(
            &host(),
            n,
            &mid(id),
            Path::new(dir),
            reg,
            |c, d| {
                assert_eq!(d.path(), Path::new(NETNS_DIR));
                assert_eq!(d.dir_id(), (8, 90));
                *seen.borrow_mut() = Some(c.clone());
                run_result.map(|()| NetworkDeleteReport::default())
            },
            |_, _| panic!("a committed member must not take the unfinished path"),
        );
        (r, seen.into_inner())
    }

    /// 意図記録だけの `c1`（10.0.0.2・ポート予約つき）を残し、`dir` で切り離す。回収の結果は `run_result`。
    /// 戻り値の 2 つ目は、回収が呼ばれたか。
    fn detach_unfinished_c1(
        n: &NetworkLockGuard<'_>,
        dir: &str,
        reg: &mut PortRegistry,
        run_result: Result<(), ()>,
    ) -> (DetachOut, bool) {
        let ran = std::cell::Cell::new(false);
        let r = detach_member_recorded_with(
            &host(),
            n,
            &mid("c1"),
            Path::new(dir),
            reg,
            |_, _| panic!("no committed member"),
            |realized, attach| {
                ran.set(true);
                assert_eq!(realized.token(), BRIDGE_TOKEN);
                assert_eq!(attach.intent.address(), pfx([10, 0, 0, 2], 24));
                run_result.map(|()| NetworkDeleteReport::default())
            },
        );
        (r, ran.get())
    }

    fn unfinished(n: &NetworkLockGuard<'_>, id: &str, endpoint: &str, last: u8) {
        let ep = EndpointId::new(endpoint).unwrap();
        let token = host_owner_token(BRIDGE_TOKEN, &ep, &new_generation());
        let intent = MemberIntent::new(mid(id), ep, pfx([10, 0, 0, last], 24), &token)
            .and_then(|i| i.with_netns_dir(Path::new(NETNS_DIR)))
            .and_then(|i| i.with_netns_dir_id((8, 90)))
            .unwrap();
        n.write_member_intent(&intent).unwrap();
    }

    fn chmod_intents(t: &Tmp, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = t.0.join("@networks/web/members-intent");
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// NET-1・REPAIR-4・#5833: 回収の後に意図記録を消せなければ `Uncommitted`。記録は残り、再実行で収束する。
    #[test]
    fn net1_5833_unfinished_detach_reports_an_uncommitted_record() {
        let t = Tmp::new("unf-uncommitted");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        unfinished(&n, "c1", "c1", 2);
        let r: DetachOut = detach_member_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            Path::new(NETNS_DIR),
            &mut PortRegistry::new(),
            |_, _| panic!("no committed member"),
            |_, _| {
                chmod_intents(&t, 0o755);
                Ok(NetworkDeleteReport::default())
            },
        );
        assert!(matches!(r, Err(RecordedError::Uncommitted { .. })));
        chmod_intents(&t, 0o700);
        assert_eq!(n.member_intents().unwrap().len(), 1);
        let (r, ran) = detach_unfinished_c1(&n, NETNS_DIR, &mut PortRegistry::new(), Ok(()));
        assert!(r.is_ok() && ran);
        assert!(n.member_intents().unwrap().is_empty());
    }

    /// NET-1・REPAIR-4・#5833: 意図記録だけが残って断られる接続は、切り離しの後に同じアドレスでやり直せる。
    /// 回収が失敗したときは意図記録と予約を残し、再実行で収束する。
    #[test]
    fn net1_5833_unfinished_attach_can_be_detached_and_retried() {
        let t = Tmp::new("unfinished");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        unfinished(&n, "c1", "c1", 2);
        let c1 = EndpointId::new("c1").unwrap();
        let mut reg = PortRegistry::new();
        reg.reserve(&name(), &c1, &[web_publish()]).unwrap();
        let s = spec("c1");
        let attach =
            || attach_recorded_with(&host(), &n, &mid("c1"), &s, &[], live_table(42), ok_run(&s));
        assert_eq!(
            attach().unwrap_err().store_code(),
            Some(NetErrorCode::AlreadyExists)
        );

        let (r, ran) = detach_unfinished_c1(&n, NETNS_DIR, &mut reg, Err(()));
        assert!(matches!(r, Err(RecordedError::Op(()))) && ran);
        assert_eq!(n.member_intents().unwrap().len(), 1);
        let other = EndpointId::new("c9").unwrap();
        assert_eq!(
            reg.reserve(&name(), &other, &[web_publish()])
                .unwrap_err()
                .code(),
            NetErrorCode::AlreadyExists
        );

        let (r, ran) = detach_unfinished_c1(&n, NETNS_DIR, &mut reg, Ok(()));
        assert!(r.is_ok() && ran);
        assert!(n.member_intents().unwrap().is_empty());
        reg.reserve(&name(), &other, &[web_publish()]).unwrap();
        assert_eq!(attach().unwrap().address, pfx([10, 0, 0, 2], 24));
        assert_eq!(n.members().unwrap().len(), 1);
    }

    /// NET-1・SEC-1・#5833: 共有ロック・請求書が残る・置き場が違う・ほかのメンバーが同じ endpoint を持つ、のどれでも、
    /// 回収を呼ばずに断り、意図記録を残す。
    #[test]
    fn net1_5833_unfinished_attach_is_refused_before_reclaim() {
        let refuse = |tag: &str, dir: &str, message: &str, prepare: &dyn Fn(&NetworkLockGuard)| {
            let t = Tmp::new(tag);
            let store = setup(&t);
            let g = store.lock_global_exclusive().unwrap();
            let n = g.lock_network(&name()).unwrap();
            realize(&n);
            prepare(&n);
            unfinished(&n, "c1", "c1", 2);
            let intents = n.member_intents().unwrap();
            let (r, ran) = detach_unfinished_c1(&n, dir, &mut PortRegistry::new(), Ok(()));
            let Err(RecordedError::Store(e)) = r else {
                panic!("{tag}: expected Store error");
            };
            assert_eq!(
                (e.code(), e.message()),
                (NetErrorCode::FailedPrecondition, message),
                "{tag}"
            );
            assert!(!ran, "{tag}");
            assert_eq!(n.member_intents().unwrap(), intents, "{tag}");
        };
        refuse(
            "unf-claim",
            NETNS_DIR,
            "endpoint has a pending reclaim record",
            &|n| {
                let claim = FailedAttachClaim::from_record(
                    "fandhe-net-attach-claim v1\nnetwork=web\nendpoint=c1\n\
                     token=fandhe-net:web:1:0:0\ngeneration=00000000000000000000000000000001\n\
                     veth=0\nnetns=1\npin=-\nquarantine=0\n",
                )
                .unwrap();
                n.save_reclaim_attach(&claim).unwrap();
            },
        );
        refuse(
            "unf-dir",
            "/run/other-ns",
            "unfinished attach used another netns directory; manual reclaim required",
            &|_| {},
        );
        refuse(
            "unf-endpoint",
            NETNS_DIR,
            "unfinished attach shares its endpoint with another member; manual reclaim required",
            &|n| unfinished(n, "c2", "c1", 3),
        );
        refuse(
            "unf-endpoint-committed",
            NETNS_DIR,
            "unfinished attach shares its endpoint with another member; manual reclaim required",
            &|n| {
                let s = spec("c1");
                attach_recorded_with(&host(), n, &mid("c2"), &s, &[], live_table(42), ok_run(&s))
                    .unwrap();
            },
        );

        let t = Tmp::new("unf-shared");
        let store = setup(&t);
        {
            let g = store.lock_global_exclusive().unwrap();
            let n = g.lock_network(&name()).unwrap();
            realize(&n);
            unfinished(&n, "c1", "c1", 2);
        }
        let g = store.lock_global_shared().unwrap();
        let n = g.lock_network_shared(&name()).unwrap();
        let (r, ran) = detach_unfinished_c1(&n, NETNS_DIR, &mut PortRegistry::new(), Ok(()));
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
        assert!(!ran);
        assert_eq!(n.member_intents().unwrap().len(), 1);
    }

    /// NET-1・SEC-1・#5833: 記録が無いと分かるメンバーは、ほかのメンバーの意図記録が壊れていても `NotFound`。
    #[test]
    fn net1_5833_unreadable_intents_are_refused_unless_the_member_has_none() {
        let t = Tmp::new("unf-broken");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        unfinished(&n, "c2", "c2", 3);
        std::fs::write(t.0.join("@networks/web/members-intent/c2"), b"broken").unwrap();
        assert_eq!(
            n.member_intents().unwrap_err().code(),
            NetErrorCode::DataLoss
        );
        let (r, ran) = detach_unfinished_c1(&n, NETNS_DIR, &mut PortRegistry::new(), Ok(()));
        assert_eq!(r.unwrap_err().store_code(), Some(NetErrorCode::NotFound));
        assert!(!ran);

        // 置き場を開けないときは記録の有無が分からないので、無いとは答えずに断る。
        chmod_intents(&t, 0o755);
        let (r, ran) = detach_unfinished_c1(&n, NETNS_DIR, &mut PortRegistry::new(), Ok(()));
        let Err(RecordedError::Store(e)) = r else {
            panic!("expected Store error");
        };
        assert_eq!(
            (e.code(), e.message()),
            (
                NetErrorCode::FailedPrecondition,
                "unfinished attach record cannot be read (PERMISSION_DENIED); manual reclaim required"
            )
        );
        assert!(!ran);
        chmod_intents(&t, 0o700);

        // 自分の意図記録があれば、自分のものとほかのもののどちらが壊れていても、証明できないので断る。
        unfinished(&n, "c1", "c1", 2);
        for broken in ["c2", "c1"] {
            std::fs::write(
                t.0.join("@networks/web/members-intent").join(broken),
                b"broken",
            )
            .unwrap();
            let (r, ran) = detach_unfinished_c1(&n, NETNS_DIR, &mut PortRegistry::new(), Ok(()));
            let Err(RecordedError::Store(e)) = r else {
                panic!("{broken}: expected Store error");
            };
            assert_eq!(
                (e.code(), e.message()),
                (
                    NetErrorCode::FailedPrecondition,
                    "unfinished attach record cannot be read (DATA_LOSS); manual reclaim required"
                ),
                "{broken}"
            );
            assert!(!ran && n.has_member_intent(&mid("c1")).unwrap(), "{broken}");
        }
    }

    /// NET-1・SEC-1・#5833: 確定記録があれば、意図記録が残っていても通常の切り離しだけを通る。
    #[test]
    fn net1_5833_committed_member_never_takes_the_unfinished_path() {
        let t = Tmp::new("unf-committed");
        attach_two(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        unfinished(&n, "c1", "c1", 2);
        let r: DetachOut = detach_member_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            Path::new(NETNS_DIR),
            &mut PortRegistry::new(),
            |claim, _| {
                assert_eq!(claim.endpoint().as_str(), "c1");
                Err(())
            },
            |_, _| panic!("a committed member is not unfinished"),
        );
        assert!(matches!(r, Err(RecordedError::Op(()))));
        assert_eq!(n.members().unwrap().len(), 2);
        assert_eq!(n.member_intents().unwrap().len(), 1);
    }

    /// NET-1・NET-6・REPAIR-4・#3347: 再起動後（開き直したストア）でも、記録だけから請求書を合成し、成功したら
    /// メンバー記録・アドレス・ポート予約を解放する。兄弟の記録は変わらない。
    #[test]
    fn net1_3347_detach_member_synthesizes_claim_and_releases() {
        let t = Tmp::new("member-detach");
        attach_two(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        assert_eq!(n.rebuild_ipam().unwrap().allocated_count(), 2);
        let mut reg = PortRegistry::new();
        reg.reserve(&name(), &EndpointId::new("c1").unwrap(), &[web_publish()])
            .unwrap();
        let other =
            PortPublish::new(PortProtocol::Tcp, Ipv4Addr::new(192, 0, 2, 10), 9090, 80).unwrap();
        reg.reserve(&name(), &EndpointId::new("c2").unwrap(), &[other])
            .unwrap();
        let (r, claim) = detach_member(&n, "c1", NETNS_DIR, &mut reg, Ok(()));
        assert!(r.is_ok());
        let claim = claim.expect("run was called");
        assert_eq!(claim.network(), &name());
        assert_eq!(claim.endpoint().as_str(), "c1");
        assert_eq!(claim.token(), BRIDGE_TOKEN);
        assert!(claim.includes_veth() && claim.includes_netns() && claim.includes_quarantine());
        assert_eq!(claim.pin(), Some(PIN));
        assert!(
            claim.to_record().contains("v2"),
            "ルールつきなら v2 の記録: {}",
            claim.to_record()
        );
        let rules = claim.port_rules().expect("rules from the member record");
        assert_eq!(rules.table.get(), 42);
        assert_eq!(rules.ports.len(), 1);
        assert_eq!(*rules.ports[0].publish(), web_publish());
        assert_eq!(
            (
                rules.ports[0].prerouting().get(),
                rules.ports[0].output().get()
            ),
            (2, 3)
        );
        // 記録・アドレス・予約: c1 だけが消え、c2 は残る。
        let ids: Vec<String> = n
            .members()
            .unwrap()
            .iter()
            .map(|m| m.id().as_str().to_owned())
            .collect();
        assert_eq!(ids, vec!["c2".to_owned()]);
        assert_eq!(n.rebuild_ipam().unwrap().allocated_count(), 1);
        assert_eq!(reg.len(), 1);
        // 同じ endpoint を再 attach できる（アドレスが解放されている）。
        let s = spec("c1");
        let att =
            attach_recorded_with(&host(), &n, &mid("c1"), &s, &[], live_table(42), ok_run(&s))
                .unwrap();
        assert_eq!(att.address, pfx([10, 0, 0, 2], 24));
    }

    /// NET-1・#3347: 公開も pin の識別子も無いメンバーは、ルール無し・pin 無しの請求書になる。
    #[test]
    fn net1_3347_detach_member_without_publish_or_pin() {
        let t = Tmp::new("member-detach-plain");
        attach_two(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let (r, claim) = detach_member(&n, "c2", NETNS_DIR, &mut PortRegistry::new(), Ok(()));
        assert!(r.is_ok());
        let claim = claim.unwrap();
        assert_eq!(claim.pin(), None);
        assert!(claim.port_rules().is_none());
        assert!(!claim.includes_quarantine());
    }

    /// NET-1・REPAIR-4・#3347: `run` が失敗したらメンバー記録を残し、請求書は保存せず、アドレスは使用中のまま。
    #[test]
    fn net1_3347_detach_member_failure_keeps_record() {
        let t = Tmp::new("member-detach-fail");
        attach_two(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let mut reg = PortRegistry::new();
        reg.reserve(&name(), &EndpointId::new("c1").unwrap(), &[web_publish()])
            .unwrap();
        let (r, claim) = detach_member(&n, "c1", NETNS_DIR, &mut reg, Err(()));
        assert!(matches!(r, Err(RecordedError::Op(()))));
        assert!(claim.is_some());
        assert_eq!(n.members().unwrap().len(), 2);
        assert_eq!(n.rebuild_ipam().unwrap().allocated_count(), 2);
        assert!(n.reclaim_records().unwrap().attach.is_empty());
        assert_eq!(reg.len(), 1, "予約は成功するまで解放しない");
    }

    /// NET-1・SEC-1・REPAIR-4・#3347: 関門を満たさないときは `run` を呼ばず、記録も変えずに断る。
    #[test]
    fn net1_3347_detach_member_gates_refuse_before_kernel_ops() {
        let t = Tmp::new("member-detach-gates");
        attach_two(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        {
            // 共有ロックのガードでは断る。
            let g = store.lock_global_shared().unwrap();
            let n = g.lock_network_shared(&name()).unwrap();
            let (r, claim) = detach_member(&n, "c1", NETNS_DIR, &mut PortRegistry::new(), Ok(()));
            assert_eq!(
                r.unwrap_err().store_code(),
                Some(NetErrorCode::FailedPrecondition)
            );
            assert!(claim.is_none());
        }
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let refuse = |id: &str, dir: &str, code: NetErrorCode, msg: &str| {
            let (r, claim) = detach_member(&n, id, dir, &mut PortRegistry::new(), Ok(()));
            let Err(RecordedError::Store(e)) = r else {
                panic!("expected Store error for {id} {dir}");
            };
            assert_eq!((e.code(), e.message()), (code, msg), "{id} {dir}");
            assert!(claim.is_none(), "run must not be called: {id} {dir}");
            assert_eq!(n.members().unwrap().len(), 2);
        };
        // 記録に無いメンバー。
        refuse("zz", NETNS_DIR, NetErrorCode::NotFound, "member not found");
        // 置き場が記録と違う。
        refuse(
            "c1",
            "/run/other-ns",
            NetErrorCode::InvalidArgument,
            "netns directory does not match the member record",
        );
        // 同じ endpoint の回収待ちの請求書。
        n.save_reclaim_attach(&super::super::FailedAttachClaim::for_test(
            name(),
            EndpointId::new("c1").unwrap(),
            BRIDGE_TOKEN,
            "0123456789abcdef0123456789abcdef",
            true,
            false,
            false,
        ))
        .unwrap();
        refuse(
            "c1",
            NETNS_DIR,
            NetErrorCode::FailedPrecondition,
            "endpoint has a pending reclaim record",
        );
        // 別 endpoint の請求書は妨げない。
        let (r, claim) = detach_member(&n, "c2", NETNS_DIR, &mut PortRegistry::new(), Ok(()));
        assert!(r.is_ok() && claim.is_some());
    }

    fn api_publish() -> PortPublish {
        PortPublish::new(PortProtocol::Tcp, Ipv4Addr::new(192, 0, 2, 10), 9090, 81).unwrap()
    }

    /// 墓標のみのメンバー（ルールは回収済み）でも detach でき、請求書にルールを載せず記録を落とす。
    #[test]
    fn net1_3347_detach_member_with_tombstone_only_has_no_rules() {
        let t = Tmp::new("member-detach-tomb-only");
        attach_two(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let rec = n
            .members()
            .unwrap()
            .into_iter()
            .find(|m| m.id().as_str() == "c1")
            .unwrap();
        n.replace_member(&rec.with_unpublished(&web_publish()).unwrap())
            .unwrap();
        let mut reg = PortRegistry::new();
        reg.reserve(&name(), &EndpointId::new("c1").unwrap(), &[web_publish()])
            .unwrap();
        let (r, claim) = detach_member(&n, "c1", NETNS_DIR, &mut reg, Ok(()));
        assert!(r.is_ok());
        let claim = claim.expect("run was called");
        assert!(claim.port_rules().is_none());
        // pin と、確定記録の置き場が組で載る（NET-1・SEC-1・#5834）。
        assert!(claim.to_record().contains("\npin=8:9:"));
        assert!(claim.to_record().ends_with("\npin-dir=8:90\n"));
        assert_eq!(n.members().unwrap().len(), 1);
        assert_eq!(reg.len(), 0);
    }

    /// Active と墓標が混在するメンバーは、Active のルールだけを請求書に載せる。
    #[test]
    fn net1_3347_detach_member_with_active_and_tombstone_claims_only_active() {
        let t = Tmp::new("member-detach-mixed");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        let s1 = spec("c1");
        attach_recorded_with(
            &host(),
            &n,
            &mid("c1"),
            &s1,
            &[],
            live_table(42),
            |ipam, generation| {
                let mut att = run_with_publish_and_pin(&s1)(ipam, generation)?;
                att.published_ports.push(PublishedPort::new(
                    &name(),
                    BRIDGE_TOKEN,
                    s1.endpoint(),
                    api_publish(),
                    (rule(4), rule(5)),
                ));
                Ok(att)
            },
        )
        .unwrap();
        let rec = n.members().unwrap().remove(0);
        n.replace_member(&rec.with_unpublished(&api_publish()).unwrap())
            .unwrap();
        let mut reg = PortRegistry::new();
        reg.reserve(
            &name(),
            &EndpointId::new("c1").unwrap(),
            &[web_publish(), api_publish()],
        )
        .unwrap();
        let (r, claim) = detach_member(&n, "c1", NETNS_DIR, &mut reg, Ok(()));
        assert!(r.is_ok());
        let claim = claim.expect("run was called");
        let rules = claim.port_rules().expect("active rule remains");
        assert_eq!(rules.ports.len(), 1);
        assert_eq!(*rules.ports[0].publish(), web_publish());
        assert!(n.members().unwrap().is_empty());
        assert_eq!(reg.len(), 0);
    }

    /// REPAIR-4・#3347: 成功・検証拒否・回収失敗のどれでも操作 1 件が記録される。
    #[test]
    fn repair4_3347_detach_member_records_every_outcome() {
        use crate::instrument::NetOpOutcome;
        use crate::instrument::testing::Collect;
        let t = Tmp::new("member-detach-instr");
        attach_two(&t);
        let c = std::sync::Arc::new(Collect::default());
        let store = NetworkStore::open_with_recorder(&t.0, c.clone()).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let count = |c: &Collect| {
            c.kinds()
                .into_iter()
                .filter(|(k, _)| *k == NetOpKind::MemberDetachRecorded)
                .map(|(_, o)| o)
                .collect::<Vec<_>>()
        };
        let mut reg = PortRegistry::new();
        let (r, _) = detach_member(&n, "nope", NETNS_DIR, &mut reg, Ok(()));
        assert!(r.is_err());
        let (r, _) = detach_member(&n, "c1", NETNS_DIR, &mut reg, Err(()));
        assert!(r.is_err());
        let (r, _) = detach_member(&n, "c1", NETNS_DIR, &mut reg, Ok(()));
        assert!(r.is_ok());
        assert_eq!(
            count(&c),
            vec![
                NetOpOutcome::Failure,
                NetOpOutcome::Failure,
                NetOpOutcome::Success
            ]
        );
    }

    /// NET-3・SEC-1・#3347: 解除の印つきの公開が残るメンバーは、ルールの回収が黙って省かれないよう断る。
    #[test]
    fn net1_3347_detach_member_refuses_unpublishing_mark() {
        let t = Tmp::new("member-detach-mark");
        attach_two(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        let rec = n
            .members()
            .unwrap()
            .into_iter()
            .find(|m| m.id().as_str() == "c1")
            .unwrap();
        n.replace_member(&rec.with_unpublishing(&web_publish()).unwrap())
            .unwrap();
        let (r, claim) = detach_member(&n, "c1", NETNS_DIR, &mut PortRegistry::new(), Ok(()));
        let Err(RecordedError::Store(e)) = r else {
            panic!("expected Store error");
        };
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "member has an unpublishing mark; recover it with unpublish first"
        );
        assert!(claim.is_none());
        assert_eq!(n.members().unwrap().len(), 2);
    }

    /// NET-3・SEC-1・#3347: 別 netns の世代・別ネットワークのトークン・未完了の操作（`realized.intent`）では断る。
    #[test]
    fn net1_3347_detach_member_refuses_other_generation_foreign_token_and_unsettled() {
        let t = Tmp::new("member-detach-gen");
        attach_two(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let n = g.lock_network(&name()).unwrap();
        // 別 netns の世代。
        let cur = host();
        let other = HostGeneration::new(
            cur.boot_id(),
            crate::network_store::NetnsIdentity::new(
                cur.netns().dev().wrapping_add(1),
                cur.netns().ino(),
            ),
        )
        .unwrap();
        let ran = std::cell::Cell::new(false);
        let r = detach_member_recorded_with::<(), _, _>(
            &other,
            &n,
            &mid("c1"),
            Path::new(NETNS_DIR),
            &mut PortRegistry::new(),
            |_, _| {
                ran.set(true);
                Ok(NetworkDeleteReport::default())
            },
            |_, _| panic!("generation is checked first"),
        );
        let Err(RecordedError::Store(e)) = r else {
            panic!("expected Store error");
        };
        assert_eq!(
            e.message(),
            "recorded nft handles belong to another boot or network namespace"
        );
        // 別ネットワークのトークン。
        let path = t.0.join("@networks/web/members/c1");
        let alt: String = BRIDGE_TOKEN
            .chars()
            .map(|c| if c == 'a' { 'b' } else { 'a' })
            .collect();
        let good = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        std::fs::write(&path, good.replace(BRIDGE_TOKEN, &alt).as_bytes()).unwrap();
        let (r, claim) = detach_member(&n, "c1", NETNS_DIR, &mut PortRegistry::new(), Ok(()));
        assert!(claim.is_none());
        let Err(RecordedError::Store(e)) = r else {
            panic!("expected Store error");
        };
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        // 未完了の操作。
        std::fs::write(&path, good.as_bytes()).unwrap();
        n.write_realized_intent(
            &RealizedIntent::new(
                RealizedOp::Delete,
                name(),
                BRIDGE_TOKEN,
                pfx([10, 0, 0, 0], 24),
                pfx([10, 0, 0, 1], 24),
                host(),
            )
            .unwrap(),
        )
        .unwrap();
        let (r, claim) = detach_member(&n, "c1", NETNS_DIR, &mut PortRegistry::new(), Ok(()));
        assert!(claim.is_none() && !ran.get());
        assert_eq!(
            r.unwrap_err().store_code(),
            Some(NetErrorCode::FailedPrecondition)
        );
    }

    // ---- #3362: 再起動後の PortRegistry の組み直し ----

    fn c2() -> EndpointId {
        EndpointId::new("c2").unwrap()
    }

    fn port_8081() -> PortPublish {
        PortPublish::new(PortProtocol::Tcp, Ipv4Addr::new(192, 0, 2, 10), 8081, 80).unwrap()
    }

    /// `ports` を c2 から公開する試験。カーネル側の dump は空（予約表だけが検出する状況）で、公開の呼び出し回数を返す。
    fn publish_from_c2(
        ports: &[PortPublish],
        reg: &mut PortRegistry,
    ) -> (
        Result<Vec<PublishedPort>, crate::network::PublishPortsError>,
        u32,
    ) {
        publish_from_c2_with_dump(
            ports,
            reg,
            crate::network::listener_dump::PublishedListeners::default(),
        )
    }

    /// [`publish_from_c2`] のカーネル側の dump を指定する版（#3433。残った DNAT を dump が検出する状況）。
    fn publish_from_c2_with_dump(
        ports: &[PortPublish],
        reg: &mut PortRegistry,
        dump: crate::network::listener_dump::PublishedListeners,
    ) -> (
        Result<Vec<PublishedPort>, crate::network::PublishPortsError>,
        u32,
    ) {
        let calls = std::cell::Cell::new(0u32);
        let r = crate::network::publish_ports_with(
            |_, _, _| {
                calls.set(calls.get() + 1);
                Ok(vec![(rule(5), rule(6))])
            },
            || {
                let host = crate::network::host_addr::HostIpv4Addrs::documentation_host();
                Ok((host, dump, false))
            },
            &created(),
            &c2(),
            pfx([10, 0, 0, 3], 24),
            ports,
            reg,
        );
        (r, calls.get())
    }

    /// 期限に掛からない組み直し（期限の試験は `repair5_6138_*`）。
    fn rebuild_port_registry_recorded(
        global: &GlobalLockGuard<'_>,
        registry: &mut PortRegistry,
    ) -> Result<PortRegistryRebuild, NetError> {
        let far = Instant::now() + std::time::Duration::from_secs(600);
        super::rebuild_port_registry_recorded(global, registry, far)
    }

    /// NET-3・REPAIR-5・#6138: 期限を過ぎた組み直しは `Timeout` で、受け口を登録せず、予約も断り続ける。
    #[test]
    fn repair5_6138_rebuild_past_the_deadline_times_out() {
        let t = Tmp::new("rebuild-late");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut reg = PortRegistry::awaiting_rebuild();
        let e = super::rebuild_port_registry_recorded(&g, &mut reg, Instant::now()).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert!(reg.is_empty() && reg.is_incomplete());
        let e = reg.reserve(&name(), &c2(), &[port_8081()]).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
    }

    /// NET-3・REPAIR-5・#6138: 残り時間はネットワークごとに見る。1 つ目を読んだ後に時間が切れれば、2 つ目は読まない。
    #[test]
    fn repair5_6138_rebuild_stops_between_networks() {
        let t = Tmp::new("rebuild-midway");
        let store = NetworkStore::open(&t.0).unwrap();
        for (name, third) in [("a", 1), ("b", 2)] {
            let subnet = pfx([10, 89, third, 0], 24);
            store
                .create(&NetworkDefinition::bridge(name, subnet).unwrap())
                .unwrap();
            // 読めば `broken` に入るので、どこまで読んだかが分かる。
            std::fs::write(t.0.join(format!("@networks/{name}/realized")), "broken").unwrap();
        }
        let g = store.lock_global_exclusive().unwrap();
        let mut report = PortRegistryRebuild::default();
        let mut left = 1;
        let e = collect_recorded_listeners(&g, &mut report, || {
            if left == 0 {
                return Err(NetError::new(NetErrorCode::Timeout, "late"));
            }
            left -= 1;
            Ok(())
        })
        .unwrap_err();
        assert_eq!(e.code(), NetErrorCode::Timeout);
        let read: Vec<_> = report
            .broken
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!((report.networks, read), (2, vec!["a"]));
    }

    /// NET-3・REPAIR-4・#3362（受け入れ条件 2）: 再起動を模して（ストアを開き直し）組み直すと、記録済みの公開と同じ
    /// 受け口の新しい公開は `AlreadyExists` で拒否され、投入されない。無関係な受け口（8081）は通る。
    #[test]
    fn net3_3362_restart_rebuild_rejects_same_host_port() {
        let t = Tmp::new("rebuild-reject");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        // 全体の排他ロックの下で呼べる（`GlobalLockGuard::list` を使うため自分のロックを待たない）。
        let g = store.lock_global_exclusive().unwrap();
        let mut reg = PortRegistry::new();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!(
            report,
            PortRegistryRebuild {
                networks: 1,
                registered: 1,
                ..Default::default()
            }
        );
        assert!(report.is_complete() && !reg.is_incomplete());
        assert_eq!(reg.len(), 1);
        let (r, calls) = publish_from_c2(&[web_publish()], &mut reg);
        assert_eq!(r.unwrap_err().error.code(), NetErrorCode::AlreadyExists);
        assert_eq!(calls, 0, "重複は投入前に拒否する");
        assert_eq!(reg.len(), 1);
        let (r, calls) = publish_from_c2(&[port_8081()], &mut reg);
        r.unwrap();
        assert_eq!(calls, 1);
        assert_eq!(reg.len(), 2);
        // 再実行は冪等（同じ持ち主の予約は already_held）。
        let again = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!((again.registered, again.already_held), (0, 1));
    }

    /// NET-3・#3362: 組み直した予約表で復元 → 個別解除すると予約が 1 件解放され（1 → 0）、同じ受け口を別の
    /// endpoint が予約できる。
    #[test]
    fn net3_3362_rebuild_then_restore_unpublish_releases_reservation() {
        let t = Tmp::new("rebuild-release");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut reg = PortRegistry::new();
        rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!(reg.len(), 1);
        let n = g.lock_network(&name()).unwrap();
        let p = restore_published_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let (r, _, count) = unpublish_with(&n, p, &mut reg, 42);
        r.unwrap();
        assert_eq!(count, 1);
        assert_eq!(reg.len(), 0);
        reg.reserve(&name(), &c2(), &[web_publish()]).unwrap();
    }

    /// NET-3: 墓標（ルールは消えたが予約が残る公開）も登録し、墓標の解除で予約が解放される。
    #[test]
    fn net3_3362_rebuild_registers_tombstone() {
        let t = Tmp::new("rebuild-tomb");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        {
            let n = g.lock_network(&name()).unwrap();
            let rec = n.members().unwrap().remove(0);
            n.replace_member(&rec.with_unpublished(&web_publish()).unwrap())
                .unwrap();
        }
        let mut reg = PortRegistry::new();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!((report.registered, reg.len()), (1, 1));
        let n = g.lock_network(&name()).unwrap();
        let p = restore_unpublished_ports_recorded(&host(), &n, &mid("c1"))
            .unwrap()
            .remove(0);
        let (r, _, count) = unpublish_with(&n, p, &mut reg, 42);
        r.unwrap();
        assert_eq!((count, reg.len()), (0, 0));
    }

    /// NET-3・REPAIR-4・REPAIR-5・#3362（受け入れ条件 3）: メンバー記録が壊れていれば `broken` に分類つきで載せ、
    /// 予約表は不完全の印を持ち、受け口を伴う予約を `FailedPrecondition` で拒否する（空の予約と解放は通る）。
    /// 記録を直して組み直すと印が外れる。
    #[test]
    fn net3_3362_rebuild_corrupt_member_is_fail_closed() {
        let t = Tmp::new("rebuild-corrupt");
        attach_published(&t);
        let path = t.0.join("@networks/web/members/c1");
        let good = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"garbage").unwrap();
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut reg = PortRegistry::new();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!(
            report.broken,
            vec![("web".to_owned(), NetErrorCode::DataLoss)]
        );
        assert!(!report.is_complete() && reg.is_incomplete());
        let e = reg.reserve(&name(), &c2(), &[port_8081()]).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(reg.len(), 0);
        reg.reserve(&name(), &c2(), &[]).unwrap();
        assert_eq!(reg.release(&name(), &c2()).unwrap(), 0);
        std::fs::write(&path, &good).unwrap();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert!(report.is_complete() && !reg.is_incomplete());
        reg.reserve(&name(), &c2(), &[port_8081()]).unwrap();
    }

    /// NET-3・SEC-1・#3362: 所有トークンが別ネットワークのものになっているメンバー記録は、行を登録したうえで
    /// `DataLoss` として不完全にする。
    #[test]
    fn net3_3362_rebuild_foreign_token_registers_and_marks_incomplete() {
        let t = Tmp::new("rebuild-token");
        attach_published(&t);
        let path = t.0.join("@networks/web/members/c1");
        let alt: String = BRIDGE_TOKEN
            .chars()
            .map(|c| if c == 'a' { 'b' } else { 'a' })
            .collect();
        let good = String::from_utf8(std::fs::read(&path).unwrap()).unwrap();
        std::fs::write(&path, good.replace(BRIDGE_TOKEN, &alt).as_bytes()).unwrap();
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut reg = PortRegistry::new();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!(
            report.broken,
            vec![("web".to_owned(), NetErrorCode::DataLoss)]
        );
        assert_eq!((report.registered, reg.len()), (1, 1));
        assert!(reg.is_incomplete());
    }

    /// NET-3・#3362: 別の持ち主が先に予約していた受け口は `conflicts` に数え、持ち主を書き換えず不完全にする。
    #[test]
    fn net3_3362_rebuild_conflict_marks_incomplete() {
        let t = Tmp::new("rebuild-conflict");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut reg = PortRegistry::new();
        reg.reserve(&name(), &c2(), &[web_publish()]).unwrap();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!((report.registered, report.conflicts), (0, 1));
        assert!(reg.is_incomplete());
        assert_eq!(reg.release(&name(), &c2()).unwrap(), 1);
    }

    /// NET-3・#3362: 共有ファイルの失敗（破損）は `Err` で返し、その前に不完全の印を立てる。
    #[test]
    fn net3_3362_rebuild_shared_file_failure_marks_incomplete() {
        let t = Tmp::new("rebuild-shared-bad");
        attach_published(&t);
        let shared = t.0.join("ports.reg");
        std::fs::write(&shared, b"junk").unwrap();
        std::fs::set_permissions(&shared, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut reg = PortRegistry::with_shared_file(shared);
        assert!(rebuild_port_registry_recorded(&g, &mut reg).is_err());
        assert!(reg.is_incomplete());
    }

    /// NET-3・REPAIR-4・#3362: 受け口を特定できない保持（`members-intent`）は登録せず `unknown_port_holders` に数え、
    /// 不完全にはしない。
    #[test]
    fn net3_3362_rebuild_member_intent_is_counted_not_registered() {
        let t = Tmp::new("rebuild-intent");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        {
            let n = g.lock_network(&name()).unwrap();
            realize(&n);
            let host_token = host_owner_token(
                BRIDGE_TOKEN,
                &EndpointId::new("c1").unwrap(),
                "00000000000000000000000000000001",
            );
            n.write_member_intent(
                &MemberIntent::new(
                    mid("c1"),
                    EndpointId::new("c1").unwrap(),
                    pfx([10, 0, 0, 2], 24),
                    &host_token,
                )
                .unwrap(),
            )
            .unwrap();
        }
        let mut reg = PortRegistry::new();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!(
            (report.unknown_port_holders, report.registered, reg.len()),
            (1, 0, 0)
        );
        assert!(report.is_complete() && !reg.is_incomplete());
    }

    /// NET-3・NET-1: ルールの一覧を持つ回収待ちの請求書の受け口を、請求書の endpoint の持ち主で登録する。
    #[test]
    fn net3_3362_rebuild_registers_claimed_rules() {
        let t = Tmp::new("rebuild-claim");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        {
            let n = g.lock_network(&name()).unwrap();
            realize(&n);
            let rules = ClaimedRules::new(
                NftTableHandle::new(42).unwrap(),
                vec![RecordedPublish::new(web_publish(), rule(2), rule(3))],
            )
            .unwrap();
            n.save_reclaim_attach(
                &super::super::FailedAttachClaim::for_test(
                    name(),
                    EndpointId::new("c1").unwrap(),
                    BRIDGE_TOKEN,
                    "0123456789abcdef0123456789abcdef",
                    true,
                    false,
                    false,
                )
                .with_rules_for_test(rules),
            )
            .unwrap();
        }
        let mut reg = PortRegistry::new();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!((report.registered, report.unknown_port_holders), (1, 0));
        assert_eq!(
            reg.reserve(&name(), &c2(), &[web_publish()])
                .unwrap_err()
                .code(),
            NetErrorCode::AlreadyExists
        );
        assert_eq!(
            reg.release(&name(), &EndpointId::new("c1").unwrap())
                .unwrap(),
            1
        );
    }

    /// NET-3・#3362: 残った `realized.intent`（未照合）のネットワークも、メンバー記録は有効なので登録し、
    /// `unreconciled_networks` に数える。
    #[test]
    fn net3_3362_rebuild_counts_unreconciled_network() {
        let t = Tmp::new("rebuild-unreconciled");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        {
            let n = g.lock_network(&name()).unwrap();
            n.write_realized_intent(
                &RealizedIntent::new(
                    RealizedOp::Delete,
                    name(),
                    BRIDGE_TOKEN,
                    pfx([10, 0, 0, 0], 24),
                    pfx([10, 0, 0, 1], 24),
                    host(),
                )
                .unwrap(),
            )
            .unwrap();
        }
        let mut reg = PortRegistry::new();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!(
            (report.registered, report.unreconciled_networks, reg.len()),
            (1, 1, 1)
        );
        assert!(report.is_complete());
    }

    /// 回収待ちの請求書（ルールの一覧なし）を 1 件保存する（#3433）。
    fn save_quarantine_claim(g: &GlobalLockGuard<'_>, quarantine: bool) {
        let n = g.lock_network(&name()).unwrap();
        realize(&n);
        n.save_reclaim_attach(&super::super::FailedAttachClaim::for_test(
            name(),
            EndpointId::new("c1").unwrap(),
            BRIDGE_TOKEN,
            "0123456789abcdef0123456789abcdef",
            true,
            false,
            quarantine,
        ))
        .unwrap();
    }

    /// NET-3・REPAIR-4・#3433（判断 1）: ルールの一覧を持たない quarantine の請求書は登録せず
    /// `unknown_port_holders` に数えるだけで、不完全にしない。quarantine でない請求書は数えない（加算条件の固定）。
    #[test]
    fn net3_3433_rebuild_quarantine_claim_without_rules_is_counted_not_registered() {
        for (quarantine, expected_unknown) in [(true, 1usize), (false, 0usize)] {
            let t = Tmp::new("rebuild-quarantine");
            let store = setup(&t);
            let g = store.lock_global_exclusive().unwrap();
            save_quarantine_claim(&g, quarantine);
            let mut reg = PortRegistry::new();
            let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
            assert_eq!(
                (
                    report.unknown_port_holders,
                    report.registered,
                    report.conflicts,
                    reg.len()
                ),
                (expected_unknown, 0, 0, 0),
                "quarantine={quarantine}"
            );
            assert!(report.is_complete() && !reg.is_incomplete());
        }
    }

    /// NET-3・REPAIR-4・REPAIR-5・#3433（判断 1 の前提と fail-closed の向き）: 受け口不明の保持は予約表に載らないが、
    /// 残った DNAT は公開前のカーネル dump が `AlreadyExists` で断り、投入しない。dump が空なら予約表だけでは検出しない。
    /// `reserve` の前の dump を外す変更が入ると本試験が落ちる。
    #[test]
    fn net3_3433_unknown_holder_leftover_dnat_is_rejected_by_kernel_dump() {
        let t = Tmp::new("unknown-holder-dump");
        let store = setup(&t);
        let g = store.lock_global_exclusive().unwrap();
        save_quarantine_claim(&g, true);
        let mut reg = PortRegistry::new();
        let report = rebuild_port_registry_recorded(&g, &mut reg).unwrap();
        assert_eq!((report.unknown_port_holders, reg.len()), (1, 0));
        assert!(report.is_complete() && !reg.is_incomplete());
        // 残った DNAT がカーネルに見える場合。
        let (r, calls) = publish_from_c2_with_dump(
            &[web_publish()],
            &mut reg,
            crate::network::listener_dump::PublishedListeners::from_ports_for_test(
                &[web_publish()],
            ),
        );
        let e = r.unwrap_err().error;
        assert_eq!(e.code(), NetErrorCode::AlreadyExists);
        assert!(
            e.to_string()
                .contains("port listener is already published by a fandhe_net table in the kernel"),
            "{e}"
        );
        assert_eq!((calls, reg.len()), (0, 0));
        // 対照: dump が空なら予約表だけでは検出できず通る（防御は dump の層に依る）。
        let (r, calls) = publish_from_c2(&[web_publish()], &mut reg);
        r.unwrap();
        assert_eq!((calls, reg.len()), (1, 1));
    }

    /// NET-3・REPAIR-4・REPAIR-5・#3433（判断 2）: 不完全の印はプロセスごとで、共有ファイルにも他プロセスの予約表にも
    /// 伝わらない。印のあるプロセスは受け口を伴う予約を断ち続け、解放系は止まらない。各プロセスが自分で組み直すと
    /// 同じ記録から同じ判定になる。
    #[test]
    fn net3_3433_incomplete_mark_is_per_process_and_not_shared() {
        let t = Tmp::new("incomplete-per-process");
        attach_published(&t);
        let shared = t.0.join("ports.reg");
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut b = PortRegistry::with_shared_file(shared.clone());
        assert!(
            rebuild_port_registry_recorded(&g, &mut b)
                .unwrap()
                .is_complete()
        );
        assert!(!b.is_incomplete());
        // メンバー記録を壊して A が組み直す。
        let path = t.0.join("@networks/web/members/c1");
        std::fs::write(&path, b"garbage").unwrap();
        let mut a = PortRegistry::with_shared_file(shared.clone());
        let report = rebuild_port_registry_recorded(&g, &mut a).unwrap();
        assert_eq!(
            report.broken,
            vec![("web".to_owned(), NetErrorCode::DataLoss)]
        );
        assert!(a.is_incomplete());
        assert_eq!(
            a.reserve(&name(), &c2(), &[port_8081()])
                .unwrap_err()
                .code(),
            NetErrorCode::FailedPrecondition
        );
        // 印は B に伝わらず、共有の予約は B が通す。
        assert!(!b.is_incomplete());
        b.reserve(&name(), &c2(), &[port_8081()]).unwrap();
        // その後も A は印が先に効いて断る。
        assert_eq!(
            a.reserve(&name(), &c2(), &[port_8081()])
                .unwrap_err()
                .code(),
            NetErrorCode::FailedPrecondition
        );
        // 共有ファイルの形式は変えていない。
        let text = std::fs::read_to_string(&shared).unwrap();
        assert_eq!(text.lines().next(), Some("fandhe-portreg v1"));
        // 解放系は印があっても止まらない（共有ファイルの c2 の 8081 の 1 件）。
        assert_eq!(a.release(&name(), &c2()).unwrap(), 1);
        // B 自身が組み直しても同じ記録から同じ判定になる。
        let report = rebuild_port_registry_recorded(&g, &mut b).unwrap();
        assert_eq!(
            report.broken,
            vec![("web".to_owned(), NetErrorCode::DataLoss)]
        );
        assert!(b.is_incomplete());
    }

    /// NET-3・REPAIR-4・#3477: 組み直し待ちの予約表は、完全な組み直しで待ちが解け、記録済みの受け口は
    /// `AlreadyExists`、それ以外の予約は通る。
    #[test]
    fn net3_3477_rebuild_releases_awaiting_registry() {
        let t = Tmp::new("awaiting-release");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut reg = PortRegistry::awaiting_rebuild();
        assert_eq!(
            reg.reserve(&name(), &c2(), &[port_8081()])
                .unwrap_err()
                .code(),
            NetErrorCode::FailedPrecondition
        );
        assert!(
            rebuild_port_registry_recorded(&g, &mut reg)
                .unwrap()
                .is_complete()
        );
        assert!(!reg.is_awaiting_rebuild());
        assert!(!reg.is_incomplete());
        assert_eq!(
            reg.reserve(&name(), &c2(), &[web_publish()])
                .unwrap_err()
                .code(),
            NetErrorCode::AlreadyExists
        );
        reg.reserve(&name(), &c2(), &[port_8081()]).unwrap();
    }

    /// NET-3・REPAIR-4・#3477: 不完全な組み直しでも待ちは解けるが、不完全の印が拒否を続ける。記録を直して
    /// 組み直し直すと通る。
    #[test]
    fn net3_3477_incomplete_rebuild_keeps_awaiting_registry_rejecting() {
        let t = Tmp::new("awaiting-incomplete");
        attach_published(&t);
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let path = t.0.join("@networks/web/members/c1");
        let good = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"garbage").unwrap();
        let mut reg = PortRegistry::awaiting_rebuild();
        assert!(
            !rebuild_port_registry_recorded(&g, &mut reg)
                .unwrap()
                .is_complete()
        );
        assert!(!reg.is_awaiting_rebuild());
        assert!(reg.is_incomplete());
        let e = reg.reserve(&name(), &c2(), &[port_8081()]).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "port registry is incomplete; rebuild from records failed"
        );
        std::fs::write(&path, good).unwrap();
        assert!(
            rebuild_port_registry_recorded(&g, &mut reg)
                .unwrap()
                .is_complete()
        );
        reg.reserve(&name(), &c2(), &[port_8081()]).unwrap();
    }

    /// NET-3・REPAIR-4・#3477: 共有ファイル上で他プロセスが組み直し済みでも、待ち状態のプロセスは自分で組み直すまで
    /// 断られ、判定は自分の組み直しで決まる。共有ファイルの形式は v1 のまま（形式 v2 を採らない）。
    #[test]
    fn net3_3477_awaiting_registry_needs_own_rebuild_even_if_shared_file_rebuilt() {
        let t = Tmp::new("awaiting-own-rebuild");
        attach_published(&t);
        let shared = t.0.join("ports.reg");
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut b = PortRegistry::with_shared_file(shared.clone());
        assert!(
            rebuild_port_registry_recorded(&g, &mut b)
                .unwrap()
                .is_complete()
        );
        let mut a = PortRegistry::with_shared_file_awaiting_rebuild(shared.clone());
        assert_eq!(
            a.reserve(&name(), &c2(), &[port_8081()])
                .unwrap_err()
                .code(),
            NetErrorCode::FailedPrecondition
        );
        std::fs::write(t.0.join("@networks/web/members/c1"), b"garbage").unwrap();
        let report = rebuild_port_registry_recorded(&g, &mut a).unwrap();
        assert_eq!(
            report.broken,
            vec![("web".to_owned(), NetErrorCode::DataLoss)]
        );
        assert!(a.is_incomplete());
        assert!(!b.is_incomplete());
        let text = std::fs::read_to_string(&shared).unwrap();
        assert_eq!(text.lines().next(), Some("fandhe-portreg v1"));
    }

    /// NET-3・REPAIR-4・#3477: 組み直しが `Err`（共有ファイルの破損）でも待ちは解け、不完全の印で拒否が続く。
    #[test]
    fn net3_3477_rebuild_error_clears_awaiting_and_marks_incomplete() {
        let t = Tmp::new("awaiting-rebuild-err");
        attach_published(&t);
        let shared = t.0.join("ports.reg");
        std::fs::write(&shared, b"junk").unwrap();
        std::fs::set_permissions(&shared, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
        let store = NetworkStore::open(&t.0).unwrap();
        let g = store.lock_global_exclusive().unwrap();
        let mut reg = PortRegistry::with_shared_file_awaiting_rebuild(shared);
        assert!(rebuild_port_registry_recorded(&g, &mut reg).is_err());
        assert!(!reg.is_awaiting_rebuild());
        assert!(reg.is_incomplete());
        let e = reg.reserve(&name(), &c2(), &[port_8081()]).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(
            e.message(),
            "port registry is incomplete; rebuild from records failed"
        );
    }

    /// NET-5・D11・D15・#3071: attach 成功の後の再読込が失敗したら `DnsNotLoaded`（成功の値を返す）。
    /// ヘルパー無し・`Loaded` ならそのまま成功。attach の失敗では再読込を呼ばない。
    #[test]
    fn net5_3071_finish_attach_with_reload_maps_ack_failures() {
        use crate::dns_helper::control::ReloadOutcome;
        type R = Result<u32, RecordedError<(), u32>>;
        let timeout = || Err(NetError::new(NetErrorCode::Timeout, "no ack"));
        let r: R = finish_attach_with_reload(Ok(7), timeout);
        match r {
            Err(RecordedError::DnsNotLoaded { error, value }) => {
                assert_eq!(error.code(), NetErrorCode::Timeout);
                assert_eq!(*value, 7);
            }
            other => panic!("unexpected: {other:?}"),
        }
        let e: RecordedError<(), u32> = RecordedError::DnsNotLoaded {
            error: NetError::new(NetErrorCode::Timeout, "x"),
            value: Box::new(1),
        };
        assert_eq!(e.store_code(), Some(NetErrorCode::Timeout));
        for outcome in [ReloadOutcome::NotRunning, ReloadOutcome::Loaded] {
            let r: R = finish_attach_with_reload(Ok(9), || Ok(outcome));
            assert_eq!(r.expect("ok"), 9);
        }
        let mut called = false;
        let r: R = finish_attach_with_reload(Err(RecordedError::Op(())), || {
            called = true;
            Ok(ReloadOutcome::Loaded)
        });
        assert!(matches!(r, Err(RecordedError::Op(()))));
        assert!(!called, "reload must not run when attach failed");
    }
    mod after_reboot_tests;
}

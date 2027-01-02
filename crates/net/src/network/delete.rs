//! ネットワーク削除処理（bridge・veth・netns・専用 nft テーブルの一括解放。TASK-139.4・NET-1・MS-8）。
//!
//! 親モジュール `network` の `create_network` と `attach_container` が作った資源を、名前を再導出して
//! 解放する統合層で、PoC-15 `netsetup` の `net-delete` に相当する。呼び出し元は plugin-net の `netsetup`
//! （`NetworkPlugin` 境界の `delete_network`。TASK-114）と結合テスト。
//!
//! # 参加中のコンテナの扱い
//!
//! 「明示的な解放」と「渡されていない生存コンテナの拒否」を組み合わせる。呼び出し側はネットワークに接続中の
//! コンテナ（[`AttachedContainer`]）を `containers` で渡し、渡されたものの veth と netns の pin を解放する。
//! IPAM に払い出しがあるのに渡されていない endpoint は、veth が存在する（または有無を判定できない）場合に
//! 何も変更せず `FailedPrecondition` で拒否する（fail-closed。生存コンテナの veth を bridge から外したまま
//! 孤児にしない）。名前を変えられた veth も、別名で見つけて同じく拒否する。
//! veth が無いと確認できた endpoint（quarantine 中のアドレス等）は削除を続けるが、netns の pin が残っている、または有無を判定できない場合は、アドレスを解放せず保持して取り残しに載せる。
//!
//! # pin の置き場の照合
//!
//! 渡されていない endpoint の pin は、呼び出し側が渡すパスではなく、接続処理が払い出しと同時に IPAM へ
//! 記録した置き場（パスと、接続時に開いたディレクトリの識別子 (st_dev, st_ino)。`ipam::NetnsDirRecord`）の
//! 直下で確認する。別の空ディレクトリを渡されて残存 pin を見落とし、生存する netns のアドレスを
//! 再払い出ししないため。置き場が消えた・移動した・別のディレクトリに差し替わった・作成時の検査
//! （symlink でない・group / other 書き込み不可・実効 UID 所有）を満たさなくなった場合は、接続時の置き場と
//! 証明できないので、何も変更せずに `Preflight` で拒否する（fail-closed）。記録の無い払い出し
//! （`StaticIpam::reserve` で復元したもの）は pin の有無を判定できないため、アドレスを保持して
//! `Unknown` で報告する。渡されたコンテナは、`netns_path` が記録の置き場直下でなければ入力検証で拒否する。
//!
//! # 順序
//!
//! 入力検証 → 渡されていない endpoint の preflight（veth と pin の確認。ここまで何も変更しない）→
//! コンテナごとの veth の所有確認と削除・送信元の守りの表の削除・netns の unpin → bridge の所有確認 → 専用 nft テーブルの所有確認と削除
//! （配下の chain と DNAT ルールも消える）→ bridge の削除 → 予約の解放。
//! 各段を可能な限り試し（best-effort）、取り残しを [`NetworkDeleteReport::leftover`] にまとめて `Err` で
//! 返す。最初のエラーは後続の失敗で上書きしない（ERR-1）。各段は「すでに無い」（`NotFound`）を完了扱いにする。
//! veth の削除に失敗したコンテナは unpin せず、unpin に失敗したコンテナと同様に netns ハンドルごと
//! [`NetworkDeleteError::retry`] で返すので、取り残しを片付けてから（`retry` を `containers` に渡して）
//! 再実行すれば成功に収束する。
//!
//! IPAM のアドレスとポート予約は、専用テーブルが消えたと確認できた場合にだけ解放する（残った DNAT ルールが
//! 再払い出し先へ転送しないための quarantine を維持する）。アドレスはさらに、その endpoint の veth と netns が
//! 解放済みの場合に限る。
//!
//! # nft テーブルの所有
//!
//! テーブル名はネットワーク名からの導出で、名前だけでは所有を証明できない。そのため作成時にテーブルへ
//! 所有トークン（bridge と共通。`NFTA_TABLE_USERDATA`）を載せ、削除前に `NFT_MSG_GETTABLE` で照会して
//! トークンの一致を確認する。削除は照会で得たハンドル（`NFTA_TABLE_HANDLE`。カーネルが採番し再利用しない）
//! 指定で行い、確認後に同名の別テーブルへ差し替えられても巻き込まない。トークンやハンドルが無い・不一致・
//! 照会できない場合はテーブルに触れず `Unknown` で報告して予約を保持し、手動での確認・解放に委ねる
//! （fail-closed）。照会でテーブルが無いと確認できれば、前回の削除で解放済みとして成功扱いにする（冪等）。
//! bridge はテーブルの削除を確認してから消す（テーブルの削除に失敗したら bridge を残す）。
//!
//! # bridge の所有
//!
//! 決まった名前の link の `IFLA_IFALIAS` が所有トークンと一致すれば自分の bridge とし、`delete_network` は記録した
//! ifindex との一致も求める。名前の link が無いか、別名が違えば、名前を変えられた bridge を「無い」と取り違えない
//! よう、トークンを別名に持つ link を全件から探す（`judge_bridge`）。1 本なら同じ証明を通し、2 本以上・全件を
//! 読み切れない・ifindex が記録と違うときは、コンテナ・テーブルを含めて何も消さずに `Preflight` で断る。
//! 0 本なら名前の照会の結果に従う。応答の表は `docs/design/network-wiring.md` の D11。
//!
//! # 作成失敗の回収
//!
//! `NetworkCreateError::reclaim_claim` の請求書（[`FailedCreateClaim`]）で `reclaim_failed_create`（Linux のみ）を
//! 呼ぶと、作成が取り残した資源を所有の証明つきで回収できる。名前は請求書のネットワーク名から再導出し、請求書の
//! トークンがそのネットワークの発行形式でなければ ops を呼ぶ前に `Validate` で拒否する。nft テーブル → bridge の順に、
//! 請求書に載った資源だけを独立に照会する。bridge をテーブルの後まで待たないのは、作成失敗には veth が無く、
//! テーブルの所有は自分の userdata で独立に証明できるため。「すでに無い」は成功扱いで、確認から削除までの窓は
//! `rollback_bridge` の doc と同じ残余リスク。残余リスク（REPAIR-3）: 所有トークンを刻む前に失敗した
//! bridge（`CreateBridge` の結果不明・`ResolveIndex`・`SetOwnerToken` の失敗）や他者の同名資源は別名が空・不一致で
//! 証明できず、回収は成功しない（手動回収）。請求書の永続化は呼び出し側 plugin-net の責務。
//!
//! # attach の取り残しの回収
//!
//! `ContainerAttachError::reclaim_claim` の請求書（[`FailedAttachClaim`]）で `reclaim_failed_attach`（Linux のみ）を
//! 呼ぶと、host 側 veth・送信元の守りの表・netns の pin・DNAT ルールを回収できる。
//!
//! - veth: 別名が endpoint のトークン（`host_owner_token`）に一致し、master が所有を確かめた bridge
//!   （`owned_bridge_index`）の ifindex に一致するときだけ、照会で得た ifindex で削除する。bridge が無い・不一致の
//!   ときは `Unknown` のまま触れない。名前で見つからなければ別名で探す（下の「veth の所有」）
//! - 守りの表: veth を載せた請求書だけ。初めに所有を確かめ、他人のものなら何も変えずに断る。消すのは veth の後
//! - pin: 請求書の識別子を `netns::unpin_path_expecting` で所有記録と照合して外す。再起動後も、置き場の
//!   `.owned/<endpoint>` の所有記録・請求書・カーネルの実状態の三者が一致すれば外せる。照合できない pin は
//!   拒否されて取り残しになり、手動回収に回る。置き場 `netns_dir` は請求書ではなく呼び出し側の固定設定から受け、
//!   請求書に控えた作成時の置き場と違えば、同名の pin が無くても断る（SEC-1）。例外は、請求書の boot ID が今と違い
//!   （再起動で pin のマウントは消えている）、設定の置き場に同名の pin も無いときだけ
//! - DNAT ルール: 請求書（v2）のハンドルは、veth より前に、テーブルの所有と実体の同一性を確かめてから
//!   ハンドル指定で消す（`reclaim_port_rules`）。所有の証明と DELRULE の間にテーブルが差し替えられる窓は
//!   `unpublish` と同じ水準で残る
//!
//! quarantine（アドレス・ポート予約と、ハンドルを持てなかった DNAT ルール）はプロセス内の保持で、解放は
//! `delete_network` が行う。
//!
//! # veth の所有
//!
//! ifindex は削除後に再利用されうるため、ifindex だけでは veth の所有を証明できない。接続時に host 側 veth の
//! `IFLA_IFALIAS` へ、接続ごとの世代を含む所有トークン（`AttachedContainer::host_token`。形式は `host_owner_token`）を
//! 刻み、削除の直前に名前から ifindex・別名・所属先 master を引き直して、ifindex が記録と一致し、別名がトークンと
//! 一致し、かつ master がこのネットワークの bridge であることを確認する。いずれかを満たさない link は削除せず
//! `Unknown` で報告する。ifindex だけが異なりトークンが一致する場合は記録と実体の食い違いとして
//! `Unknown`（生存 veth を消失済みとみなして unpin・アドレス解放に進まない）。
//!
//! 名前の link が無いか、同名の別 link（ifindex も別名も違う）に差し替わっている場合は、名前を変えられた veth を
//! 「無い」と取り違えないよう、トークンを別名に持つ link を全件から探す（`links_by_alias`）。1 本なら上と同じ証明を
//! 通し、0 本なら消失済み、2 本以上か全件を読み切れなければ `Unknown`（`docs/design/network-wiring.md` の D11）。
//!
//! `AttachedContainer` のフィールドは呼び出し側が書き換えうるため、照合に使うトークンは入力検証でネットワークの
//! トークンと endpoint から再導出した値と一致することを確かめる。peer 名・pin のパスも同様で、食い違えば何も
//! 変更せずに拒否する。コンテナ側の資源が残るあいだは bridge を削除しない。bridge が消えると veth の所有の
//! 証明（bridge への所属）を失い、再実行で残りを片付けられなくなるため（テーブルは先に削除してよい）。
//!
//! # 送信元の守りの表
//!
//! 口ごとの守り（`source_guard`。D18）は、何かを変える前に、無いか自分のものかを確かめる。他人のもの・照会の失敗なら
//! 何も変えずに断る（権限不足だけは `judge_source_guard`）。消すのは veth が消えた後だけで（守りの無い口を作らない）、
//! 消せなければ pin を外さない。ネットワークの削除は、渡されていない endpoint の表が残るときも何も変えずに断る。
//!
//! # 残余リスクと未実装（REPAIR-3）
//!
//! - テーブルの所有トークンは `NFTA_TABLE_USERDATA` を保持するカーネルを前提とする。保持しない
//!   カーネルではトークンが読み戻せず、削除は拒否される（手動解放）
//! - IPAM に記録されていない孤児 veth は回収しない。担当 Issue 未確定
//! - 名前を変えられた bridge の下の veth は、attach の取り残しの回収と記録だけからの切り離しでは断られる。
//!   bridge の名前を戻せば消せる
//! - コンテナ単体の切り離しは `detach_container`（`delete/detach.rs`）。他のコンテナを残したまま
//!   公開 → veth → pin → アドレスの順に解放する
//! - `StaticIpam::reserve` で復元した払い出しは pin 置き場の記録を持たず、pin を照合できない（上記のとおり
//!   アドレスを保持する）。状態ストアのメンバー記録から組み直す `reserve_pinned` は置き場の記録を戻す

mod detach;
// 実機の呼び出しは Linux 限定。他 OS では試験だけがコンパイルする。
#[cfg(any(target_os = "linux", test))]
pub(crate) mod member_after_reboot;
pub(crate) mod member_detach;

use std::cell::OnceCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::Duration;

use crate::dns_helper::identity::BootId;
#[cfg(target_os = "linux")]
use crate::dns_helper::identity::read_boot_id;
use crate::error::{NetError, NetErrorCode};
use crate::netlink_route::{IfIndex, IfName, IpPrefix};
#[cfg(target_os = "linux")]
use crate::netlink_route::{LinkDelete, NetlinkRouteSocket};
#[cfg(target_os = "linux")]
use crate::netns::{self, ContainerNetns};
#[cfg(target_os = "linux")]
use crate::nftables_batch::{NetlinkNetfilterSocket, NftFamily, TableDelete, TableGet};
use crate::nftables_batch::{NftBatchOutcome, NftName, NftTableHandle, TableInfo};
use crate::nftables_rules::NftRuleHandle;
#[cfg(target_os = "linux")]
use crate::nftables_rules::RuleDelete;

pub use detach::ContainerDetachError;
#[cfg(target_os = "linux")]
pub use detach::detach_container;

use super::attach_claim::{PinIdentity, UNPROVEN_PIN_DIR};
#[cfg(target_os = "linux")]
use super::link_ref;
use super::source_guard::SourceGuardRemoval;
#[cfg(target_os = "linux")]
use super::source_guard::{remove_source_guard, source_guard_info};
use super::{
    AttachedContainer, CreatedNetwork, EndpointId, FailedAttachClaim, FailedCreateClaim,
    NetnsDirRecord, NetworkName, NetworkResourceNames, NftApplyFailure, PortPublish, PortRegistry,
    ResourceState, StaticIpam, UnpinFailure, VethNames, host_owner_token, host_token_is_for,
    is_indeterminate, is_valid_generation, token_names_network,
};
use crate::network_store::member::RecordedPublish;

/// 失敗した手順。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeleteStep {
    /// 入力の検証（何も変更しない）。
    Validate,
    /// 渡されていない endpoint の生存確認（何も変更しない）。
    Preflight,
    /// veth の削除。
    DeleteVeth,
    /// 送信元の守りの表の削除。
    DeleteSourceGuard,
    /// netns の pin 解除。
    UnpinNetns,
    /// 専用 nft テーブルの削除。
    DeleteNftTable,
    /// bridge の削除。
    DeleteBridge,
    /// IPAM・ポート予約の解放。
    ReleaseReservations,
    /// コンテナ単体の切り離しでの公開（DNAT ルール）の個別解除（`detach_container`。#3062）。
    UnpublishPorts,
}

/// 削除対象のリソース。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeleteResource {
    /// bridge。
    Bridge(IfName),
    /// 専用 nft テーブル。
    NftTable(NftName),
    /// veth ペア（host 側の名前）。
    Veth(IfName),
    /// コンテナの口の送信元の守りの表（`source_guard`）。初めから無いときは載せない。
    SourceGuard(EndpointId),
    /// pin 済みの netns（pin 先パス）。
    Netns(PathBuf),
    /// IPAM のアドレス。
    Address(EndpointId, IpPrefix),
    /// ポート予約（ネットワーク単位）。
    PortReservation(NetworkName),
    /// コンテナ単体の切り離しで扱った公開 1 件（DNAT ルール 2 本と受け口の予約。#3062）。
    PortRules(EndpointId, PortPublish),
    /// 確定記録の無い接続のアドレスへ転送する DNAT ルールの全部（公開の内容は記録に無い。#5838）。
    DnatRules(EndpointId),
}

/// ネットワーク削除の結果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct NetworkDeleteReport {
    /// 解放できたリソース。「すでに無かった」ものも含む。
    pub removed: Vec<DeleteResource>,
    /// 取り残したリソースとその状態（結果不明は fail-closed で `Unknown`）。
    pub leftover: Vec<(DeleteResource, ResourceState)>,
}

/// ネットワーク削除の失敗（最初の原因・失敗手順・解放の結果。ERR-1）。
#[derive(Debug)]
#[non_exhaustive]
pub struct NetworkDeleteError<N = ()> {
    /// 最初の失敗の原因（後続の失敗で上書きしない）。
    pub error: NetError,
    /// 最初に失敗した手順。
    pub step: DeleteStep,
    /// ここまでに解放できたものと取り残し。
    pub report: NetworkDeleteReport,
    /// 解放を完了できなかったコンテナ（netns ハンドルを手放さずに返す）。入力検証・preflight の失敗では
    /// 渡された `containers` の全件が返る。`containers` にそのまま渡して再実行すると veth 削除と unpin を
    /// 再試行できる（ハンドルを drop すると fd が閉じ、再試行の経路を失うため）。
    pub retry: Vec<AttachedContainer<N>>,
}

impl<N> NetworkDeleteError<N> {
    /// 機械可読な分類。
    pub fn code(&self) -> NetErrorCode {
        self.error.code()
    }

    /// 英語のメッセージ。
    pub fn message(&self) -> &str {
        self.error.message()
    }
}

impl<N> std::fmt::Display for NetworkDeleteError<N> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.error.fmt(f)
    }
}

impl<N: std::fmt::Debug> std::error::Error for NetworkDeleteError<N> {}

/// 削除手順が使うカーネル操作の境界。Linux 実装とテストの fake を差し替えるための crate 内部トレイトで、
/// 公開の拡張点（PLUG-1）ではない。作成・接続の trait とは独立。
pub(crate) trait DeleteOps {
    /// netns ハンドル（Linux では fd と pin パス）。
    type Netns;
    /// 手順全体の期限（REPAIR-5）を過ぎたか。期限を持たない実装（`delete_network` 等）は常に `false`。
    /// `detach_container_with` が、カーネル要求を出す前に確かめる（#3258）。
    fn deadline_exceeded(&self) -> bool {
        false
    }
    /// 名前から ifindex を引く。
    fn link_index(&self, name: &IfName) -> Result<IfIndex, NetError>;
    /// 名前から ifindex・所属先 master（bridge）の ifindex・別名（所有トークン）を引く。veth の所有確認に使う。
    fn link_attachment(&self, name: &IfName) -> Result<LinkAttachment, NetError>;
    /// 別名が `token` と完全に一致する link の全部（名前は問わない）。link の全件を確かめきれなければ `Err`。
    fn links_by_alias(&self, token: &str) -> Result<Vec<LinkAttachment>, NetError>;
    /// ネットワークの所有トークン `bridge_token` の下の接続の veth の別名の全部。確かめきれなければ `Err`。
    fn veth_aliases(&self, bridge_token: &str) -> Result<Vec<String>, NetError>;
    /// bridge の名前から ifindex を引く。`IFLA_IFALIAS` が `token` と一致しなければ `FailedPrecondition`。
    fn owned_bridge_index(&self, name: &IfName, token: &str) -> Result<IfIndex, NetError>;
    /// ifindex 指定で link を削除する（veth は peer も消える）。
    fn delete_link(&self, link: IfIndex) -> Result<(), NetError>;
    /// `endpoint` の送信元の守りの表を引く（読み取り専用の照会）。無ければ `NotFound`。
    fn source_guard_info(&self, endpoint: &EndpointId) -> Result<TableInfo, NetError>;
    /// `endpoint` の守りの表を、`token` と一致するときだけ消す（`source_guard::remove_source_guard`）。
    fn remove_source_guard(
        &self,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<SourceGuardRemoval, NetError>;
    /// pin を外す。失敗時はハンドルを返す。
    fn unpin_netns(&self, ns: Self::Netns) -> Result<(), UnpinFailure<Self::Netns>>;
    /// ハンドルを持たない pin をパスで外す（attach の取り残しの回収。#2681）。同じプロセスの所有記録に
    /// 照合できない pin、および請求書に控えた識別子 `expected` と別の作成の pin（同じ名前に作り直された新しい
    /// 世代）は `FailedPrecondition` で拒否される。`dir_id` は pin を作った置き場の識別子で、`pin` の親が別の
    /// 実体なら拒否する。`None` なら、pin が無いことを解除済みと数えず拒否する（`netns::unpin_path_expecting`）。
    fn unpin_path(
        &self,
        pin: &Path,
        dir_id: Option<(u64, u64)>,
        expected: PinIdentity,
    ) -> Result<(), NetError>;
    /// 今のホストの起動が `boot` と違うか。今の boot ID を読めなければ `false`（再起動を証明できない）。
    fn rebooted_since(&self, boot: &BootId) -> bool;
    /// ホストの再起動をまたぐ回収用に、マウントの無い空の pin ファイルと所有記録だけを消す。マウントが
    /// あれば umount せず `FailedPrecondition` で拒否する（`netns::unpin_stale_path_expecting`。#3412）。
    #[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
    fn unpin_stale_path(&self, pin: &Path, expected: PinIdentity) -> Result<(), NetError>;
    /// 接続時に記録した置き場 `dir` の直下に `endpoint` 名の pin が残っているか（`NotFound` だけが `Ok(false)`）。
    /// 置き場が記録と同じ実体と確認できなければ [`PinCheckError::Dir`]。何も変更しない。
    fn pin_exists(
        &self,
        dir: &NetnsDirRecord,
        endpoint: &EndpointId,
    ) -> Result<bool, PinCheckError>;
    /// 固定設定の置き場 `dir` を検査して開き、直下に `endpoint` 名の pin が無いことを確かめる
    /// （`Ok(true)` が不存在。置き場を検査できない・判定できない場合は `Err`。何も変更しない。#2681）。
    /// `dir_id` があれば、置き場がその実体でないときも `Err`。
    fn pin_absent(
        &self,
        dir: &Path,
        dir_id: Option<(u64, u64)>,
        endpoint: &EndpointId,
    ) -> Result<bool, NetError>;
    /// 専用テーブルのハンドルとユーザーデータ（所有トークン）を引く（読み取り専用の照会）。無ければ `NotFound`。
    fn table_info(&self, table: &NftName) -> Result<TableInfo, NetError>;
    /// 専用テーブルをハンドル指定で削除する（配下の chain・ルールも消える）。名前では消さない。
    fn delete_table(&self, table: &NftName, handle: u64) -> Result<(), NftApplyFailure>;
    /// 専用テーブルの DNAT ルール 2 本（`prerouting`・`output`）をハンドル指定で 1 バッチ（all-or-nothing）で
    /// 削除する（コンテナ単体の切り離しの公開の個別解除。`unpublish_container_port` と同じ手順。#3062）。
    fn delete_rules(
        &self,
        table: &NftName,
        handles: (NftRuleHandle, NftRuleHandle),
    ) -> Result<(), NftApplyFailure>;
    /// 専用テーブルの指定したチェインの DNAT ルール 1 本をハンドル指定で削除する（1 バッチ）。請求書の
    /// 回収で、2 本の一括削除が ENOENT で中止された後に、残っている 1 本を確実に消すために使う（#3285）。
    fn delete_rule(
        &self,
        table: &NftName,
        chain: &'static str,
        handle: NftRuleHandle,
    ) -> Result<(), NftApplyFailure>;
}

/// 渡されていない endpoint の pin の残存確認の失敗。
// 構築するのは Linux 実装（`netns::pin_exists_in`）とテストの fake だけ。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug)]
pub(crate) enum PinCheckError {
    /// 置き場が接続時に記録したものと同じ実体と確認できない（消失・移動・差し替え・検査違反）。
    /// 残存 pin を見落としうるので、削除は何も変更せずに拒否する。
    Dir(NetError),
    /// 置き場は記録どおりだが、pin の有無を判定できない。アドレスを保持して `Unknown` で報告する。
    Pin(NetError),
}

/// 名前で引いた link の所有確認用の属性。
pub(crate) struct LinkAttachment {
    pub(crate) index: IfIndex,
    pub(crate) master: Option<IfIndex>,
    /// `IFLA_IFALIAS`（所有トークン）。
    pub(crate) alias: Option<String>,
}

fn precondition(msg: &'static str) -> NetError {
    NetError::new(NetErrorCode::FailedPrecondition, msg)
}

/// 接続の host veth の候補。名前の照会 `named` の link があればそれだけ、無ければ `by_alias`（所有トークンを
/// 別名に持つ link の全部）。
///
/// - 戻り値: 空は「残っていない」。名前が変えられていても空にしない（NET-1・SEC-1）。所有の証明は呼び出し元が行う
/// - エラー: 照会の失敗。link の全件を確かめきれないときも含み、「無い」と扱ってはならない
/// - 見つけられないもの: 名前を変えられ別名も無いか違う link（別名を付ける前に落ちた接続のものを含む）と、
///   別の network namespace へ移された link
pub(super) fn host_veth_candidates(
    named: Result<LinkAttachment, NetError>,
    by_alias: impl FnOnce() -> Result<Vec<LinkAttachment>, NetError>,
) -> Result<Vec<LinkAttachment>, NetError> {
    match named {
        Err(e) if e.code() == NetErrorCode::NotFound => by_alias(),
        link => link.map(|link| vec![link]),
    }
}

/// [`host_veth_candidates`] を 1 本に絞る。`None` は残っていない。2 本以上はどれが自分のものか決められず断る。
fn find_host_veth<O: DeleteOps>(
    ops: &O,
    named: Result<LinkAttachment, NetError>,
    token: &str,
) -> Result<Option<LinkAttachment>, NetError> {
    let mut links = host_veth_candidates(named, || ops.links_by_alias(token))?;
    if links.len() > 1 {
        return Err(precondition(
            "veth ownership token is on several links (ownership not proven)",
        ));
    }
    Ok(links.pop())
}

pub(super) fn state_of(code: NetErrorCode) -> ResourceState {
    if is_indeterminate(code) {
        ResourceState::Unknown
    } else {
        ResourceState::Present
    }
}

/// 最初のエラーだけを保持する記録（ERR-1）。
#[derive(Default)]
struct Failures {
    first: Option<(NetError, DeleteStep)>,
}

impl Failures {
    fn note(&mut self, error: NetError, step: DeleteStep) {
        if self.first.is_none() {
            self.first = Some((error, step));
        }
    }
}

/// 何も変更せずに失敗する場合のエラーを作る。渡された `containers` は netns ハンドルごと `retry` へ返し、
/// 呼び出し側が pin 解除の経路を失わないようにする。
pub(super) fn fail<N>(
    error: NetError,
    step: DeleteStep,
    report: NetworkDeleteReport,
    containers: Vec<AttachedContainer<N>>,
) -> NetworkDeleteError<N> {
    NetworkDeleteError {
        error,
        step,
        report,
        retry: containers,
    }
}

/// bridge の所有確認の結果（モジュール doc「bridge の所有」）。
pub(super) enum BridgeProof {
    /// 所有トークンが一致した。`renamed` は、決まった名前でなく別名で見つけたか。
    Owned { index: IfIndex, renamed: bool },
    /// bridge が無い（前回の削除で解放済み）。
    Gone,
    /// 決まった名前の link を自分のものと証明できない、または名前の照会の失敗。
    Unproven(NetError),
    /// 決まった名前には無く、別名で探しても決められない。呼び出し元は何も消さずに断る。
    Undecided(NetError),
}

/// 決まった名前の照会 `named`（別名の不一致は `FailedPrecondition`）から、bridge の所有を判定する。名前で
/// 見つからなければ `by_alias`（所有トークンを別名に持つ link の全部）で探す（NET-1・SEC-1）。
pub(super) fn judge_bridge(
    named: Result<IfIndex, NetError>,
    by_alias: impl FnOnce() -> Result<Vec<LinkAttachment>, NetError>,
) -> BridgeProof {
    let missing = match named {
        Ok(index) => {
            return BridgeProof::Owned {
                index,
                renamed: false,
            };
        }
        Err(e)
            if matches!(
                e.code(),
                NetErrorCode::NotFound | NetErrorCode::FailedPrecondition
            ) =>
        {
            e
        }
        Err(e) => return BridgeProof::Unproven(e),
    };
    let links = match by_alias() {
        Ok(links) => links,
        Err(e) => return BridgeProof::Undecided(e),
    };
    match links.as_slice() {
        [link] => BridgeProof::Owned {
            index: link.index,
            renamed: true,
        },
        [] if missing.code() == NetErrorCode::NotFound => BridgeProof::Gone,
        [] => BridgeProof::Unproven(missing),
        _ => BridgeProof::Undecided(precondition(
            "bridge ownership token is on several links (ownership not proven)",
        )),
    }
}

fn prove_bridge_token<O: DeleteOps>(ops: &O, bridge: &IfName, token: &str) -> BridgeProof {
    judge_bridge(ops.owned_bridge_index(bridge, token), || {
        ops.links_by_alias(token)
    })
}

/// 作成時の記録と ifindex も一致する bridge だけを `Owned` にする。
fn prove_bridge<O: DeleteOps>(ops: &O, network: &CreatedNetwork) -> BridgeProof {
    let changed = || precondition("bridge ifindex changed (link was replaced)");
    match prove_bridge_token(ops, &network.bridge, &network.bridge_token) {
        BridgeProof::Owned { index, renamed } if index != network.bridge_index => {
            if renamed {
                BridgeProof::Undecided(changed())
            } else {
                BridgeProof::Unproven(changed())
            }
        }
        proof => proof,
    }
}

/// 専用 nft テーブルの所有確認の結果。作成時に `NFTA_TABLE_USERDATA` へ載せたトークンの一致で証明する。
pub(super) enum TableProof {
    /// トークンが一致した。削除に使うハンドル。
    Owned(u64),
    /// テーブルが無い（前回の削除で解放済み）。
    Absent,
    /// 別者のテーブルへの差し替え・判定不能。
    Unproven(NetError),
}

fn prove_table<O: DeleteOps>(ops: &O, network: &CreatedNetwork) -> TableProof {
    prove_table_token(ops, &network.table, &network.bridge_token)
}

/// `table` の所有を、`token` と `NFTA_TABLE_USERDATA` の一致で証明する（作成失敗の回収でも共用。#2467）。
fn prove_table_token<O: DeleteOps>(ops: &O, table: &NftName, token: &str) -> TableProof {
    judge_table_info(ops.table_info(table), token)
}

/// テーブル照会の結果を所有の証明へ写す（`prove_table_token` と、公開の個別解除の所有確認が共用する）。
pub(super) fn judge_table_info(info: Result<TableInfo, NetError>, token: &str) -> TableProof {
    match info {
        Err(e) if e.code() == NetErrorCode::NotFound => TableProof::Absent,
        Err(e) => TableProof::Unproven(e),
        Ok(info) => match (info.handle(), info.userdata()) {
            (Some(handle), Some(data)) if data == token.as_bytes() => TableProof::Owned(handle),
            _ => TableProof::Unproven(precondition(
                "nft table ownership token mismatch (table was replaced or has no token)",
            )),
        },
    }
}

/// `endpoint` の守りの表を消す手順が要るか。何かを変える前に呼ぶ。契約は [`judge_source_guard`]。
fn prove_source_guard<O: DeleteOps>(
    ops: &O,
    endpoint: &EndpointId,
    token: &str,
) -> Result<bool, NetError> {
    judge_source_guard(ops.source_guard_info(endpoint), token)
}

/// 守りの表の照会の結果から、表を消す手順が要るかを決める。
///
/// - 戻り値: `true` は `token` と一致する自分の表（中の chain が無いものを含む）、`false` は表が無い
/// - 権限が無くて読めないときも `true`。veth の削除が同じ権限で失敗し、veth が無ければ表の削除が失敗して残る
/// - エラー: 他人の表・ほかの照会の失敗。呼び出し元は何も変えずに断る
pub(super) fn judge_source_guard(
    info: Result<TableInfo, NetError>,
    token: &str,
) -> Result<bool, NetError> {
    match judge_table_info(info, token) {
        TableProof::Owned(_) => Ok(true),
        TableProof::Absent => Ok(false),
        TableProof::Unproven(e) if e.code() == NetErrorCode::PermissionDenied => Ok(true),
        TableProof::Unproven(e) => Err(e),
    }
}

/// [`prove_source_guard`] で見つけた自分の表を消す。消えている（または今回消せた）なら `true`。
/// 守りの無い口を作らないよう、host 側の veth が消えた後にだけ呼ぶ（SEC-1）。
fn delete_source_guard<O: DeleteOps>(
    ops: &O,
    endpoint: &EndpointId,
    token: &str,
    report: &mut NetworkDeleteReport,
    failures: &mut Failures,
) -> bool {
    let res = DeleteResource::SourceGuard(endpoint.clone());
    match ops.remove_source_guard(endpoint, token) {
        Ok(_) => {
            report.removed.push(res);
            true
        }
        Err(e) => {
            report.leftover.push((res, state_of(e.code())));
            failures.note(e, DeleteStep::DeleteSourceGuard);
            false
        }
    }
}

/// 公開の個別解除（`network::unpublish`）の事前確認。テーブルの `NFTA_TABLE_USERDATA` が `token` と一致する
/// ときだけ、生きたテーブルのハンドルを返す。無い・不一致・照会失敗・ハンドル欠落（0 を含む）はすべて `Err`
/// （何も変えずに断る）。ルールのハンドルはテーブルごとに採番されるため、同名で作り直された別のテーブルで
/// 古いハンドルが別のルールを消すのを防ぐ。返したハンドルは、記録したテーブルハンドルとの照合に使う
/// （userdata は退避・復元で作り直されたテーブルでも同じになりうるが、ハンドルは変わる。NET-3・SEC-1・#3068）。
// 呼び出し元の `unpublish` は OS 非依存の本体だが、実機の呼び出しは Linux 限定。
pub(super) fn require_table_owned(
    info: Result<TableInfo, NetError>,
    token: &str,
) -> Result<NftTableHandle, NetError> {
    match judge_table_info(info, token) {
        TableProof::Owned(handle) => {
            NftTableHandle::new(handle).map_err(|_| precondition("nft table handle is not usable"))
        }
        TableProof::Absent => Err(precondition("nft table is absent")),
        TableProof::Unproven(e) => Err(e),
    }
}

/// ネットワークのハンドルと IPAM の整合を検証する（何も変更しない）。`CreatedNetwork` も公開フィールドの
/// ため、bridge・テーブル名と所有トークンがネットワーク名から導出したものと食い違っていないこと、IPAM が
/// そのネットワークのものであることを確かめる。
fn validate_network(network: &CreatedNetwork, ipam: &StaticIpam) -> Result<(), NetError> {
    let consistent = NetworkResourceNames::derive(&network.name).is_ok_and(|n| {
        n.bridge() == &network.bridge
            && n.table() == &network.table
            && token_names_network(&network.bridge_token, &network.name)
    });
    if !consistent {
        return Err(precondition("network handle is inconsistent with its name"));
    }
    if ipam.network() != &network.name || ipam.gateway() != network.gateway {
        return Err(precondition("ipam does not belong to the network"));
    }
    Ok(())
}

/// 渡されたコンテナが、このネットワークと IPAM の払い出しに属することを検証する（何も変更しない）。
///
/// 公開フィールドは呼び出し側が書き換えうるため、所有の判断に使う値はすべてネットワークと IPAM から
/// 再導出した値と照合する。veth の所有トークンは bridge のトークンと endpoint から、pin のパスは接続時に
/// 記録した置き場（記録があれば）から導く。`delete_network_with` と `detach_container_with` が共用する。
fn validate_container<N>(
    network: &CreatedNetwork,
    ipam: &StaticIpam,
    c: &AttachedContainer<N>,
) -> Result<(), NetError> {
    let names = VethNames::derive(&c.endpoint)?;
    let pin_mismatch = ipam
        .netns_dir_of(&c.endpoint)
        .is_some_and(|d| d.path().join(c.endpoint.as_str()) != c.netns_path);
    if ipam.address_of(&c.endpoint) != Some(c.address)
        || names.host() != &c.host_veth
        || names.peer() != &c.peer_veth
        || !host_token_is_for(&network.bridge_token, &c.endpoint, &c.host_token)
        || pin_mismatch
    {
        return Err(precondition("container does not belong to the network"));
    }
    Ok(())
}

/// 削除手順本体（OS 非依存。`ops` を差し替えて 3 OS で単体テストできる）。手順と方針はモジュール doc。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn delete_network_with<O: DeleteOps>(
    ops: &O,
    network: &CreatedNetwork,
    containers: Vec<AttachedContainer<O::Netns>>,
    ipam: &mut StaticIpam,
    ports: &mut PortRegistry,
) -> Result<NetworkDeleteReport, NetworkDeleteError<O::Netns>> {
    let mut report = NetworkDeleteReport::default();

    // 0. 入力検証（何も変更しない）。
    if let Err(e) = validate_network(network, ipam) {
        return Err(fail(e, DeleteStep::Validate, report, containers));
    }
    let mut passed: HashSet<EndpointId> = HashSet::new();
    let mut invalid: Option<NetError> = None;
    for c in &containers {
        if !passed.insert(c.endpoint.clone()) {
            invalid = Some(NetError::new(
                NetErrorCode::InvalidArgument,
                "duplicate endpoint in containers",
            ));
            break;
        }
        if let Err(e) = validate_container(network, ipam, c) {
            invalid = Some(e);
            break;
        }
    }
    if let Some(error) = invalid {
        return Err(fail(error, DeleteStep::Validate, report, containers));
    }

    // 1. preflight。渡されていない endpoint の veth が存在する（判定できない）なら何も触らず拒否する。
    let unpassed: Vec<EndpointId> = ipam
        .endpoints()
        .filter(|(e, _)| !passed.contains(*e))
        .map(|(e, _)| e.clone())
        .collect();
    // アドレスを解放してよい endpoint（veth・netns とも解放済み）。
    let mut releasable: Vec<EndpointId> = Vec::new();
    // veth は無いが pin が残っている（または判定できない）endpoint。アドレスを保持して報告する。
    let mut pin_kept: Vec<(DeleteResource, ResourceState, NetError)> = Vec::new();
    // 名前を変えられた veth も残っていないか。接続の世代は IPAM に無いので問わない。
    let aliases = OnceCell::new();
    let renamed_absent = |endpoint: &EndpointId| {
        let token = &network.bridge_token;
        aliases
            .get_or_init(|| ops.veth_aliases(token))
            .as_ref()
            .is_ok_and(|all| !all.iter().any(|a| host_token_is_for(token, endpoint, a)))
    };
    for endpoint in unpassed {
        let names = match VethNames::derive(&endpoint) {
            Ok(n) => n,
            Err(e) => {
                return Err(fail(
                    e,
                    DeleteStep::Preflight,
                    NetworkDeleteReport::default(),
                    containers,
                ));
            }
        };
        match ops.link_index(names.host()) {
            Err(e) if e.code() == NetErrorCode::NotFound && renamed_absent(&endpoint) => {
                // veth が無くても netns の pin が残っていれば、中のコンテナは生きているかもしれない。
                // pin は接続時に記録した置き場で確認する（モジュール doc「pin の置き場の照合」）。
                let Some(dir) = ipam.netns_dir_of(&endpoint) else {
                    // 置き場の記録が無い（`reserve` で復元した払い出し）。pin の有無を判定できない。
                    let address = ipam.address_of(&endpoint);
                    if let Some(address) = address {
                        pin_kept.push((
                            DeleteResource::Address(endpoint, address),
                            ResourceState::Unknown,
                            precondition("netns directory of an unpassed endpoint is not recorded"),
                        ));
                    }
                    continue;
                };
                let pin = DeleteResource::Netns(dir.path().join(endpoint.as_str()));
                match ops.pin_exists(dir, &endpoint) {
                    // 守りの表だけが残っていても、解放すると同じ endpoint の次の接続を妨げる。回収は請求書で行う。
                    // 表を読む権限が無ければ下の専用テーブルも消せず、何も解放されない。
                    Ok(false) => match ops.source_guard_info(&endpoint) {
                        Err(e)
                            if matches!(
                                e.code(),
                                NetErrorCode::NotFound | NetErrorCode::PermissionDenied
                            ) =>
                        {
                            releasable.push(endpoint);
                        }
                        found => {
                            let e = found.err().unwrap_or_else(|| {
                                precondition("source guard of an unpassed endpoint remains")
                            });
                            return Err(fail(e, DeleteStep::Preflight, report, containers));
                        }
                    },
                    Ok(true) => pin_kept.push((
                        pin,
                        ResourceState::Present,
                        precondition("netns pin of an unpassed endpoint remains"),
                    )),
                    Err(PinCheckError::Pin(e)) => pin_kept.push((pin, ResourceState::Unknown, e)),
                    Err(PinCheckError::Dir(e)) => {
                        // 接続時の置き場と証明できない。残存 pin を見落としうるので何も変更せずに拒否する。
                        return Err(fail(
                            e,
                            DeleteStep::Preflight,
                            NetworkDeleteReport::default(),
                            containers,
                        ));
                    }
                }
            }
            _ => {
                return Err(fail(
                    precondition("a live container is attached but not passed to delete"),
                    DeleteStep::Preflight,
                    report,
                    containers,
                ));
            }
        }
    }

    // 名前を変えられたらしい bridge を決められないなら、何も触らず拒否する。
    if let BridgeProof::Undecided(e) = prove_bridge(ops, network) {
        return Err(fail(e, DeleteStep::Preflight, report, containers));
    }

    // 守りの表がある endpoint。自分のものと決められない表が 1 つでもあれば、何も触らず拒否する。
    let mut guarded: HashSet<EndpointId> = HashSet::new();
    for c in &containers {
        match prove_source_guard(ops, &c.endpoint, &c.host_token) {
            Ok(true) => drop(guarded.insert(c.endpoint.clone())),
            Ok(false) => {}
            Err(e) => return Err(fail(e, DeleteStep::Preflight, report, containers)),
        }
    }

    let mut failures = Failures::default();
    // コンテナ側の資源（veth・netns pin）がすべて解放済みか。残るあいだは bridge を消さず、
    // 再実行で所有の証明を再利用できるようにする。
    let mut containers_clear = pin_kept.is_empty();
    for (resource, state, error) in pin_kept {
        report.leftover.push((resource, state));
        failures.note(error, DeleteStep::Preflight);
    }
    let mut retry: Vec<AttachedContainer<O::Netns>> = Vec::new();

    // 2. コンテナ側の解放。veth を ifindex 指定で消し、守りの表を消してから pin を外す。
    for c in containers {
        let AttachedContainer {
            endpoint,
            host_veth,
            host_index,
            host_token,
            peer_veth,
            container_ifname,
            netns_path,
            address,
            netns,
            published_ports,
            pin_identity,
        } = c;
        let link_gone = delete_veth(
            ops,
            &host_veth,
            host_index,
            &host_token,
            network.bridge_index,
            &mut report,
            &mut failures,
        ) && (!guarded.contains(&endpoint)
            || delete_source_guard(ops, &endpoint, &host_token, &mut report, &mut failures));
        // veth か守りの表が残っているなら unpin しない。ハンドルを消費すると再試行で veth を消す経路を失い、
        // 残った veth が IPAM 上の生存 endpoint として次回の preflight に拒否され続ける。
        let unpinned = if !link_gone {
            report.leftover.push((
                DeleteResource::Netns(netns_path.clone()),
                ResourceState::Present,
            ));
            retry.push(AttachedContainer {
                endpoint: endpoint.clone(),
                host_veth,
                host_index,
                host_token,
                peer_veth,
                container_ifname,
                netns_path,
                address,
                netns,
                published_ports,
                pin_identity,
            });
            false
        } else {
            match ops.unpin_netns(netns) {
                Ok(()) => {
                    report.removed.push(DeleteResource::Netns(netns_path));
                    true
                }
                Err(UnpinFailure { error, netns }) => {
                    report.leftover.push((
                        DeleteResource::Netns(netns_path.clone()),
                        state_of(error.code()),
                    ));
                    failures.note(error, DeleteStep::UnpinNetns);
                    // ハンドルを手放さず呼び出し側へ返し、再試行の経路を保つ。
                    retry.push(AttachedContainer {
                        endpoint: endpoint.clone(),
                        host_veth,
                        host_index,
                        host_token,
                        peer_veth,
                        container_ifname,
                        netns_path,
                        address,
                        netns,
                        published_ports,
                        pin_identity,
                    });
                    false
                }
            }
        };
        if link_gone && unpinned {
            releasable.push(endpoint);
        }
    }

    containers_clear &= retry.is_empty();

    // 3. 専用 nft テーブル。作成時に載せた所有トークン（NFTA_TABLE_USERDATA）の一致を確認し、確認した個体を
    //    ハンドル指定で削除する（確認後に同名の別テーブルへ差し替えられても巻き込まない）。証明できなければ触れない。
    let proof = prove_bridge(ops, network);
    let table_gone = match prove_table(ops, network) {
        TableProof::Absent => true,
        TableProof::Unproven(e) => {
            report.leftover.push((
                DeleteResource::NftTable(network.table.clone()),
                ResourceState::Unknown,
            ));
            failures.note(e, DeleteStep::DeleteNftTable);
            false
        }
        TableProof::Owned(handle) => match ops.delete_table(&network.table, handle) {
            Ok(()) => true,
            // `Aborted` + `NotFound` は「すでに無い」（冪等）。
            Err(f)
                if f.outcome == NftBatchOutcome::Aborted
                    && f.error.code() == NetErrorCode::NotFound =>
            {
                true
            }
            Err(f) => {
                let state = if f.outcome == NftBatchOutcome::Unknown {
                    ResourceState::Unknown
                } else {
                    ResourceState::Present
                };
                report
                    .leftover
                    .push((DeleteResource::NftTable(network.table.clone()), state));
                failures.note(f.error, DeleteStep::DeleteNftTable);
                false
            }
        },
    };
    if table_gone {
        report
            .removed
            .push(DeleteResource::NftTable(network.table.clone()));
    }

    // 4. bridge。テーブルが消えたと確認できてから ifindex 指定で消す（失敗時に所有の証明を残し、再実行で収束させる）。
    delete_bridge(
        ops,
        network,
        proof,
        table_gone && containers_clear,
        &mut report,
        &mut failures,
    );

    // 5. 予約の解放。テーブルが消えたと確認できた場合だけ。
    if table_gone {
        match ports.release_network(&network.name) {
            Ok(_) => report
                .removed
                .push(DeleteResource::PortReservation(network.name.clone())),
            Err(e) => {
                report.leftover.push((
                    DeleteResource::PortReservation(network.name.clone()),
                    ResourceState::Present,
                ));
                failures.note(e, DeleteStep::ReleaseReservations);
            }
        }
        for endpoint in releasable {
            if let Ok(addr) = ipam.release(&endpoint) {
                report.removed.push(DeleteResource::Address(endpoint, addr));
            }
        }
    }

    match failures.first {
        None => Ok(report),
        Some((error, step)) => Err(NetworkDeleteError {
            error,
            step,
            report,
            retry,
        }),
    }
}

/// 作成失敗で取り残した bridge・nft テーブルを、所有を証明してから回収する本体（OS 非依存。#2467）。
/// 手順と方針はモジュール doc「作成失敗の回収」。各資源は独立に扱い、最初のエラーだけを保持する（ERR-1）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn reclaim_failed_create_with<O: DeleteOps>(
    ops: &O,
    claim: &FailedCreateClaim,
) -> Result<NetworkDeleteReport, NetworkDeleteError<O::Netns>> {
    let mut report = NetworkDeleteReport::default();
    let mut failures = Failures::default();
    let token = claim.token();

    // 1. 入力検証（カーネル I/O の前）。名前は請求書のネットワーク名から再導出し、トークンがそのネット
    //    ワークの発行形式でなければ（空・別ネットワーク）何も触れずに拒否する。
    let names = match NetworkResourceNames::derive(claim.network()) {
        Ok(n) if token_names_network(token, claim.network()) => n,
        Ok(_) => {
            return Err(fail(
                precondition("reclaim token does not belong to the network"),
                DeleteStep::Validate,
                report,
                Vec::new(),
            ));
        }
        Err(e) => return Err(fail(e, DeleteStep::Validate, report, Vec::new())),
    };

    // 名前を変えられたらしい bridge を決められないなら、何も触らず拒否する。
    if claim.includes_bridge()
        && let BridgeProof::Undecided(e) = prove_bridge_token(ops, names.bridge(), token)
    {
        return Err(fail(e, DeleteStep::Preflight, report, Vec::new()));
    }

    // 2. nft テーブル（請求書に載った場合だけ照会する）。
    if claim.includes_table() {
        let table = names.table();
        let res = DeleteResource::NftTable(table.clone());
        match prove_table_token(ops, table, token) {
            TableProof::Absent => report.removed.push(res),
            TableProof::Unproven(e) => {
                report.leftover.push((res, ResourceState::Unknown));
                failures.note(e, DeleteStep::DeleteNftTable);
            }
            TableProof::Owned(handle) => match ops.delete_table(table, handle) {
                Ok(()) => report.removed.push(res),
                Err(f)
                    if f.outcome == NftBatchOutcome::Aborted
                        && f.error.code() == NetErrorCode::NotFound =>
                {
                    report.removed.push(res);
                }
                Err(f) => {
                    let state = if f.outcome == NftBatchOutcome::Unknown {
                        ResourceState::Unknown
                    } else {
                        ResourceState::Present
                    };
                    report.leftover.push((res, state));
                    failures.note(f.error, DeleteStep::DeleteNftTable);
                }
            },
        }
    }

    // 3. bridge（請求書に載った場合だけ）。別名がトークンと一致するときだけ、照会で得た ifindex で消す。
    if claim.includes_bridge() {
        let bridge = names.bridge();
        let res = DeleteResource::Bridge(bridge.clone());
        match prove_bridge_token(ops, bridge, token) {
            BridgeProof::Gone => report.removed.push(res),
            BridgeProof::Unproven(e) | BridgeProof::Undecided(e) => {
                // 別名の不一致・空（トークン未付与の bridge を含む）・判定不能。触れない。
                report.leftover.push((res, ResourceState::Unknown));
                failures.note(e, DeleteStep::DeleteBridge);
            }
            BridgeProof::Owned { index, .. } => match ops.delete_link(index) {
                Ok(()) => report.removed.push(res),
                Err(e) if e.code() == NetErrorCode::NotFound => report.removed.push(res),
                Err(e) => {
                    report.leftover.push((res, state_of(e.code())));
                    failures.note(e, DeleteStep::DeleteBridge);
                }
            },
        }
    }

    match failures.first {
        None => Ok(report),
        Some((error, step)) => Err(fail(error, step, report, Vec::new())),
    }
}

/// attach の巻き戻しで取り残した veth・netns の pin を、所有を証明してから回収する本体（OS 非依存。#2681）。
/// 手順と方針はモジュール doc「attach の取り残しの回収」。各資源は独立に扱い、最初のエラーだけを保持する（ERR-1）。
/// `netns_dir` は呼び出し側の固定設定で、請求書の内容からは受けない。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn reclaim_failed_attach_with<O: DeleteOps>(
    ops: &O,
    claim: &FailedAttachClaim,
    netns_dir: &Path,
) -> Result<NetworkDeleteReport, NetworkDeleteError<O::Netns>> {
    reclaim_attach_in(ops, claim, netns_dir, claim.pin_dir())
}

/// [`reclaim_failed_attach_with`] の本体。`dir_id` は pin を作った置き場の識別子で、控えが無ければ `None`
/// （pin が見つからないことを回収済みと数えない）。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn reclaim_attach_in<O: DeleteOps>(
    ops: &O,
    claim: &FailedAttachClaim,
    netns_dir: &Path,
    dir_id: Option<(u64, u64)>,
) -> Result<NetworkDeleteReport, NetworkDeleteError<O::Netns>> {
    let mut report = NetworkDeleteReport::default();
    let mut failures = Failures::default();
    let token = claim.token();

    // 1. 入力検証（カーネル I/O の前）。名前は請求書から再導出し、トークンがそのネットワークの発行形式で
    //    なければ何も触れずに拒否する。
    let validated = NetworkResourceNames::derive(claim.network())
        .and_then(|n| VethNames::derive(claim.endpoint()).map(|v| (n, v)));
    let (names, veth_names) = match validated {
        Ok(p) if token_names_network(token, claim.network()) => p,
        Ok(_) => {
            return Err(fail(
                precondition("reclaim token does not belong to the network"),
                DeleteStep::Validate,
                report,
                Vec::new(),
            ));
        }
        Err(e) => return Err(fail(e, DeleteStep::Validate, report, Vec::new())),
    };

    let want = host_owner_token(token, claim.endpoint(), claim.generation());
    // 守りの表。他人のもの・確かめられないものなら、何も変えずに断る（SEC-1）。期限が切れていれば、後の手順も
    // 要求を出さないので照会しない。
    let guarded = claim.includes_veth()
        && !ops.deadline_exceeded()
        && match prove_source_guard(ops, claim.endpoint(), &want) {
            Ok(guarded) => guarded,
            Err(e) => return Err(fail(e, DeleteStep::Validate, report, Vec::new())),
        };

    // 2. DNAT ルール（請求書が載せたときだけ。v1 の請求書では何もしない）。detach の「公開 → veth → netns」と
    //    同じ順で、veth より前に置く。ルールの回収の失敗でも、独立した資源の veth・pin の回収は続ける。
    reclaim_port_rules(ops, claim, names.table(), token, &mut report, &mut failures);

    // 3. host 側 veth。別名が endpoint のトークンと一致し、master が所有を確かめた bridge と一致するときだけ、
    //    照会で得た ifindex で消す。名前では消さない。名前で見つからなければ別名で探す。
    if claim.includes_veth() {
        let res = DeleteResource::Veth(veth_names.host().clone());
        match find_host_veth(ops, ops.link_attachment(veth_names.host()), &want) {
            Ok(None) => report.removed.push(res),
            Err(e) => {
                report.leftover.push((res, ResourceState::Unknown));
                failures.note(e, DeleteStep::DeleteVeth);
            }
            Ok(Some(att)) => {
                let bridge = ops.owned_bridge_index(names.bridge(), token);
                match bridge {
                    Err(e) => {
                        // bridge が無い・差し替え・判定不能では veth の所属を証明できない。触れない。
                        report.leftover.push((res, ResourceState::Unknown));
                        failures.note(e, DeleteStep::DeleteVeth);
                    }
                    Ok(_) if att.alias.as_deref() != Some(want.as_str()) => {
                        report.leftover.push((res, ResourceState::Unknown));
                        failures.note(
                            precondition("veth ownership token mismatch (ownership not proven)"),
                            DeleteStep::DeleteVeth,
                        );
                    }
                    Ok(b) if att.master != Some(b) => {
                        report.leftover.push((res, ResourceState::Unknown));
                        failures.note(
                            precondition(
                                "veth is not attached to the network bridge (ownership not proven)",
                            ),
                            DeleteStep::DeleteVeth,
                        );
                    }
                    Ok(_) => match ops.delete_link(att.index) {
                        Ok(()) => report.removed.push(res),
                        Err(e) if e.code() == NetErrorCode::NotFound => report.removed.push(res),
                        Err(e) => {
                            report.leftover.push((res, state_of(e.code())));
                            failures.note(e, DeleteStep::DeleteVeth);
                        }
                    },
                }
            }
        }
    }

    // 守りの表は、veth が消えたと言えるときだけ消す。
    let veth_res = DeleteResource::Veth(veth_names.host().clone());
    let link_gone = report.removed.contains(&veth_res)
        && (!guarded
            || delete_source_guard(ops, claim.endpoint(), &want, &mut report, &mut failures));

    // 4. netns の pin。プロセス内または永続の所有記録と請求書の識別子に照合できる pin だけを外せる。
    //    照合できない pin は拒否されて取り残しになり、手動回収に回る（fail-closed）。
    //    解除は、請求書に控えた pin の実体の識別子（dev・ino・作成の連番）を解除の直前に所有記録と照合する
    //    `unpin_path` で行う。同じ endpoint・置き場に作り直された新しい pin は識別子が違うため、古い請求書では
    //    外れない（veth の不在は pin の世代の証明にならない。fail-closed）。識別子を控えていない請求書は
    //    pin に触れない。加えて、同じ endpoint の veth がこの請求書の世代のものと確認できる（または存在しない）
    //    ときだけ pin へ進む。
    //    veth を含む請求書は、veth と守りの表を消せた（消失を確認した）ときだけ。netns のみの請求書は、同じ endpoint の host veth が
    //    世代を問わず居ないときだけ（居れば請求書を消費させず未回収として拒否する）。
    if claim.includes_netns() {
        let pin = netns_dir.join(claim.endpoint().as_str());
        let res = DeleteResource::Netns(pin.clone());
        // netns のみの請求書で、請求書が含まない host veth が同じ endpoint に（世代を問わず）居ないかを確かめる。
        // 居る間は成功を返さない。返すと請求書が消費され、veth が bridge 上に追跡外で残って再 attach が
        // AlreadyExists になる（NET-1・REPAIR-3）。veth は請求書の対象外のため、ここでは消さず、手動回収または
        // 別の請求書に委ねる。
        // 名前を変えられた veth は、この請求書の世代のものだけを見つけられる。
        let uncovered_veth_absent = || match find_host_veth(
            ops,
            ops.link_attachment(veth_names.host()),
            &want,
        )? {
            None => Ok(()),
            Some(_) => Err(precondition(
                "endpoint still has a host veth not covered by the claim; netns pin left in place",
            )),
        };
        // 識別子を控えていない請求書（`create_pinned` のタイムアウト等）は pin を外せない。ただし作成時の
        // 置き場と確かめた場所に pin が無ければ、回収済みとして冪等に扱う。存在する・確認できないなら拒否する。
        if claim.pin().is_none() {
            match ops.pin_absent(netns_dir, dir_id, claim.endpoint()) {
                // 置き場を確かめられるのは記録から組んだ請求書（`member_detach`）だけで、必ず veth を含む
                // （手順 3 で判定済み。消せなければ失敗が記録されている）。
                Ok(true) if dir_id.is_some() && claim.includes_veth() => report.removed.push(res),
                Ok(true) => {
                    report.leftover.push((res, ResourceState::Unknown));
                    failures.note(precondition(UNPROVEN_PIN_DIR), DeleteStep::UnpinNetns);
                }
                Ok(false) => {
                    report.leftover.push((res, ResourceState::Unknown));
                    failures.note(
                        precondition("claim has no pin identity; netns pin left in place"),
                        DeleteStep::UnpinNetns,
                    );
                }
                Err(e) => {
                    report.leftover.push((res, ResourceState::Unknown));
                    failures.note(e, DeleteStep::UnpinNetns);
                }
            }
            return match failures.first {
                None => Ok(report),
                Some((error, step)) => Err(fail(error, step, report, Vec::new())),
            };
        }
        let proven: Result<(), NetError> = if claim.includes_veth() {
            if link_gone {
                Ok(())
            } else {
                Err(precondition(
                    "veth ownership not proven; netns pin left in place",
                ))
            }
        } else {
            // 請求書が含まない host veth が居る間は pin を外さず成功も返さない。
            uncovered_veth_absent()
        };
        match proven {
            Err(e) => {
                report.leftover.push((res, ResourceState::Unknown));
                failures.note(e, DeleteStep::UnpinNetns);
            }
            Ok(()) => match claim.pin().map_or_else(
                || Err(precondition("claim has no pin identity")),
                |id| {
                    // 再起動で pin のマウントは消え、置き場の識別子も変わりうる。設定の置き場に同名の pin が
                    // 無ければ回収済みとする（`member_after_reboot` と同じ規則）。残っていれば通常の照合に回す。
                    let rebooted = claim.boot().is_some_and(|b| ops.rebooted_since(b));
                    if rebooted && ops.pin_absent(netns_dir, None, claim.endpoint()) == Ok(true) {
                        return Ok(());
                    }
                    ops.unpin_path(&pin, dir_id, id)
                },
            ) {
                Ok(()) => report.removed.push(res),
                Err(e) => {
                    report.leftover.push((res, state_of(e.code())));
                    failures.note(e, DeleteStep::UnpinNetns);
                }
            },
        }
    }

    match failures.first {
        None => Ok(report),
        Some((error, step)) => Err(fail(error, step, report, Vec::new())),
    }
}

/// 請求書（v2）が載せた DNAT ルールを、テーブルの所有と実体の同一性を確かめてから消す（NET-1・NET-3・SEC-1）。
///
/// - テーブルが無い: ルールも無いので、全件を回収済みにする（冪等）
/// - 所有を証明できない（照会の失敗・userdata の不一致・ハンドル欠落・ハンドル 0）: DELRULE を送らず `Unknown` の取り残し
/// - 生きたテーブルのハンドルが請求書と違う: 記録した実体はもう無く、記録したルールも無い（同名の作り直し）。
///   送らずに回収済みにする。アドレスと予約の quarantine は請求書に残り、`delete_network` が解放する
/// - 一致: 公開ごとにハンドル指定で削除する。ルールハンドルはテーブルの寿命の中で再利用されないため、実体が
///   同一なら ENOENT は「既に無い」と読める。一括削除が ENOENT で中止されたら 1 本ずつ消し直し、片方だけ
///   残る場合も残りを消す。それ以外の失敗は取り残し（`Aborted`・`NotSent` は `Present`、不明は `Unknown`）
fn reclaim_port_rules<O: DeleteOps>(
    ops: &O,
    claim: &FailedAttachClaim,
    table: &NftName,
    token: &str,
    report: &mut NetworkDeleteReport,
    failures: &mut Failures,
) {
    let Some(rules) = claim.port_rules() else {
        return;
    };
    let resource =
        |p: &RecordedPublish| DeleteResource::PortRules(claim.endpoint().clone(), *p.publish());
    match prove_table_token(ops, table, token) {
        TableProof::Absent => {
            report.removed.extend(rules.ports.iter().map(resource));
        }
        TableProof::Unproven(e) => {
            report.leftover.extend(
                rules
                    .ports
                    .iter()
                    .map(|p| (resource(p), ResourceState::Unknown)),
            );
            failures.note(e, DeleteStep::UnpublishPorts);
        }
        // ハンドル 0 は実体の同一性を比べられない（`require_table_owned` と同じく使えない値）。作り直しと
        // 読み替えて回収済みにすると請求書からルールのハンドルが落ちるため、DELRULE を送らず取り残しにする。
        TableProof::Owned(0) => {
            report.leftover.extend(
                rules
                    .ports
                    .iter()
                    .map(|p| (resource(p), ResourceState::Unknown)),
            );
            failures.note(
                precondition("nft table handle is not usable"),
                DeleteStep::UnpublishPorts,
            );
        }
        TableProof::Owned(live) if live != rules.table.get() => {
            report.removed.extend(rules.ports.iter().map(resource));
        }
        TableProof::Owned(_) => {
            for p in &rules.ports {
                match delete_rule_pair(ops, table, p) {
                    Ok(()) => report.removed.push(resource(p)),
                    Err(f) => {
                        let state = if f.outcome == NftBatchOutcome::Unknown {
                            ResourceState::Unknown
                        } else {
                            ResourceState::Present
                        };
                        report.leftover.push((resource(p), state));
                        failures.note(f.error, DeleteStep::UnpublishPorts);
                    }
                }
            }
        }
    }
}

/// 公開 1 件の DNAT ルール 2 本を消す。一括削除が ENOENT（`Aborted` かつ `NotFound`）で中止されたら、
/// 1 本ずつ消し直す（片方だけ残るとき残りを確実に消す）。1 本ごとの ENOENT は「既に無い」とみなす。
/// 失敗は最初の 1 件を返す。
fn delete_rule_pair<O: DeleteOps>(
    ops: &O,
    table: &NftName,
    p: &RecordedPublish,
) -> Result<(), NftApplyFailure> {
    let is_absent = |f: &NftApplyFailure| {
        f.outcome == NftBatchOutcome::Aborted && f.error.code() == NetErrorCode::NotFound
    };
    match ops.delete_rules(table, (p.prerouting(), p.output())) {
        Err(f) if is_absent(&f) => {
            let mut first = None;
            for (chain, handle) in [("prerouting", p.prerouting()), ("output", p.output())] {
                if let Err(f) = ops.delete_rule(table, chain, handle)
                    && !is_absent(&f)
                    && first.is_none()
                {
                    first = Some(f);
                }
            }
            first.map_or(Ok(()), Err)
        }
        other => other,
    }
}

/// `alias` が、所有トークン `token` と同じ endpoint の別世代のトークンか。
fn is_other_generation(alias: Option<&str>, token: &str) -> bool {
    alias != Some(token)
        && token.rfind("/g/").is_some_and(|i| {
            let (prefix, generation) = token.split_at(i + 3);
            is_valid_generation(generation)
                && alias.is_some_and(|a| a.strip_prefix(prefix).is_some_and(is_valid_generation))
        })
}

/// veth を ifindex 指定で削除する。消えている（または今回消せた）なら `true`。
///
/// 名前の link が無いか、同名の別 link に差し替わっていれば、別名 `token` で探し、同じ証明を通ったものだけを消す。
/// `expected` は証明の条件にだけ使う（ifindex は使い回されるので、見つける手がかりにも所有の証明にもしない）。
fn delete_veth<O: DeleteOps>(
    ops: &O,
    host: &IfName,
    expected: IfIndex,
    token: &str,
    bridge_index: IfIndex,
    report: &mut NetworkDeleteReport,
    failures: &mut Failures,
) -> bool {
    let res = DeleteResource::Veth(host.clone());
    let named = match ops.link_attachment(host) {
        // 同名の別 link に差し替わっている。別 link は巻き込まず、元の veth が別の名前で残っていないかを見る。
        Ok(link)
            if link.index != expected
                && link.alias.as_deref() != Some(token)
                && !is_other_generation(link.alias.as_deref(), token) =>
        {
            Err(NetError::new(
                NetErrorCode::NotFound,
                "host veth name is taken by another link",
            ))
        }
        named => named,
    };
    match find_host_veth(ops, named, token).transpose() {
        None => {
            report.removed.push(res);
            true
        }
        Some(Err(e)) => {
            // 存在を確認できないか、候補が複数ある。名前では消さない。
            report.leftover.push((res, ResourceState::Unknown));
            failures.note(e, DeleteStep::DeleteVeth);
            false
        }
        Some(Ok(link)) if link.index != expected => {
            // どちらも生存 veth を残したまま unpin とアドレス解放に進まないよう、削除も unpin もしない（fail-closed）。
            // - 別世代: 渡された handle は古い接続のもので、決定的な pin のパスは新しい接続のものを指す（#2681・NET-6）
            // - トークン一致: host 側 veth の ifindex は生存中に変わらないため、記録（`host_index`）が実体と食い違う
            let why = if link.alias.as_deref() == Some(token) {
                "veth carries the ownership token but its ifindex differs"
            } else {
                "veth belongs to a different attach generation"
            };
            report.leftover.push((res, ResourceState::Unknown));
            failures.note(precondition(why), DeleteStep::DeleteVeth);
            false
        }
        Some(Ok(link)) if link.alias.as_deref() != Some(token) => {
            // 名前と ifindex は一致するが、所有トークンが一致しない。ifindex は再利用されうるため、
            // 元の veth と証明できない（再利用された別 link・トークンの欠落）。削除しない（fail-closed）。
            report.leftover.push((res, ResourceState::Unknown));
            failures.note(
                precondition("veth ownership token mismatch (ownership not proven)"),
                DeleteStep::DeleteVeth,
            );
            false
        }
        Some(Ok(link)) if link.master != Some(bridge_index) => {
            // 名前・ifindex・トークンは一致するが、このネットワークの bridge に属していない。元の接続状態と
            // 異なるので削除しない（fail-closed）。
            report.leftover.push((res, ResourceState::Unknown));
            failures.note(
                precondition("veth is not attached to the network bridge (ownership not proven)"),
                DeleteStep::DeleteVeth,
            );
            false
        }
        Some(Ok(_)) => match ops.delete_link(expected) {
            Ok(()) => {
                report.removed.push(res);
                true
            }
            Err(e) if e.code() == NetErrorCode::NotFound => {
                report.removed.push(res);
                true
            }
            Err(e) => {
                report.leftover.push((res, state_of(e.code())));
                failures.note(e, DeleteStep::DeleteVeth);
                false
            }
        },
    }
}

/// bridge を、確認済みの所有（`proof`）に基づいて削除する。`table_gone`（テーブル削除済みかつコンテナ側の資源が解放済み）でなければ削除しない
/// （テーブルの所有の証明となる bridge を残し、再実行で収束させる）。
fn delete_bridge<O: DeleteOps>(
    ops: &O,
    network: &CreatedNetwork,
    proof: BridgeProof,
    table_gone: bool,
    report: &mut NetworkDeleteReport,
    failures: &mut Failures,
) {
    let res = DeleteResource::Bridge(network.bridge.clone());
    match proof {
        BridgeProof::Gone => report.removed.push(res),
        BridgeProof::Unproven(e) | BridgeProof::Undecided(e) => {
            // トークン不一致・判定不能。別 link を巻き込まない。
            report.leftover.push((res, ResourceState::Unknown));
            failures.note(e, DeleteStep::DeleteBridge);
        }
        BridgeProof::Owned { .. } if !table_gone => {
            report.leftover.push((res, ResourceState::Present));
        }
        BridgeProof::Owned { index, .. } => match ops.delete_link(index) {
            Ok(()) => report.removed.push(res),
            Err(e) if e.code() == NetErrorCode::NotFound => report.removed.push(res),
            Err(e) => {
                report.leftover.push((res, state_of(e.code())));
                failures.note(e, DeleteStep::DeleteBridge);
            }
        },
    }
}

/// Linux のカーネル実装。各要求に `timeout` を期限として渡す（REPAIR-5）。`deadline` があれば手順全体の
/// 期限で、各要求の期限をその残り時間で切り詰める（`detach_container`。#3258）。
#[cfg(target_os = "linux")]
pub(super) struct LinuxDeleteOps<'a> {
    pub(super) route: &'a NetlinkRouteSocket,
    pub(super) nft: &'a NetlinkNetfilterSocket,
    pub(super) timeout: Duration,
    pub(super) deadline: Option<crate::sys::Deadline>,
    /// 前の boot の記録からの削除か。その boot で作った link はもう無いので、別名では探さず名前だけで見る
    /// （残っている link が無いのに、一覧の一時的な失敗で削除を断らないため。#6069）。
    pub(super) rebooted: bool,
}

#[cfg(target_os = "linux")]
impl LinuxDeleteOps<'_> {
    /// 1 件のカーネル要求に渡す期限（全体の期限があれば残り時間を超えない。残りが 0 なら送信側が `Timeout`）。
    pub(super) fn request_timeout(&self) -> Duration {
        self.deadline
            .as_ref()
            .map_or(self.timeout, |d| self.timeout.min(d.remaining()))
    }
}

#[cfg(target_os = "linux")]
impl DeleteOps for LinuxDeleteOps<'_> {
    type Netns = ContainerNetns;

    fn deadline_exceeded(&self) -> bool {
        self.deadline
            .as_ref()
            .is_some_and(|d| d.remaining().is_zero())
    }

    fn link_index(&self, name: &IfName) -> Result<IfIndex, NetError> {
        self.route.link_index(name, self.request_timeout())
    }

    fn link_attachment(&self, name: &IfName) -> Result<LinkAttachment, NetError> {
        let (index, master, alias) = self
            .route
            .link_index_master_alias(name, self.request_timeout())?;
        Ok(LinkAttachment {
            index,
            master,
            alias,
        })
    }

    fn links_by_alias(&self, token: &str) -> Result<Vec<LinkAttachment>, NetError> {
        if self.rebooted {
            return Ok(Vec::new());
        }
        let links = self
            .route
            .links_by_alias(|alias| alias == token, self.request_timeout())?;
        Ok(links
            .into_iter()
            .map(|(index, master, alias)| LinkAttachment {
                index,
                master,
                alias: Some(alias),
            })
            .collect())
    }

    fn veth_aliases(&self, bridge_token: &str) -> Result<Vec<String>, NetError> {
        let prefix = format!("{bridge_token}/ep/");
        let links = self
            .route
            .links_by_alias(|alias| alias.starts_with(&prefix), self.request_timeout())?;
        Ok(links.into_iter().map(|(.., alias)| alias).collect())
    }

    fn owned_bridge_index(&self, name: &IfName, token: &str) -> Result<IfIndex, NetError> {
        self.route
            .link_index_owned(name, token, self.request_timeout())
    }

    fn delete_link(&self, link: IfIndex) -> Result<(), NetError> {
        self.route
            .delete_link(&LinkDelete::new(link_ref(link)?), self.request_timeout())
            .map(|_| ())
    }

    fn source_guard_info(&self, endpoint: &EndpointId) -> Result<TableInfo, NetError> {
        source_guard_info(self.nft, endpoint, self.request_timeout())
    }

    fn remove_source_guard(
        &self,
        endpoint: &EndpointId,
        token: &str,
    ) -> Result<SourceGuardRemoval, NetError> {
        remove_source_guard(self.nft, endpoint, token, self.request_timeout())
    }

    fn unpin_netns(&self, ns: ContainerNetns) -> Result<(), UnpinFailure<ContainerNetns>> {
        netns::unpin(ns)
    }

    fn unpin_path(
        &self,
        pin: &Path,
        dir_id: Option<(u64, u64)>,
        expected: PinIdentity,
    ) -> Result<(), NetError> {
        netns::unpin_path_expecting(pin, dir_id, expected)
    }

    fn rebooted_since(&self, boot: &BootId) -> bool {
        read_boot_id().is_ok_and(|now| now != *boot)
    }

    fn unpin_stale_path(&self, pin: &Path, expected: PinIdentity) -> Result<(), NetError> {
        netns::unpin_stale_path_expecting(pin, expected)
    }

    fn pin_exists(
        &self,
        dir: &NetnsDirRecord,
        endpoint: &EndpointId,
    ) -> Result<bool, PinCheckError> {
        netns::pin_exists_in(dir.path(), dir.dir_id(), endpoint)
    }

    fn pin_absent(
        &self,
        dir: &Path,
        dir_id: Option<(u64, u64)>,
        endpoint: &EndpointId,
    ) -> Result<bool, NetError> {
        netns::pin_absent_in(dir, dir_id, endpoint)
    }

    fn table_info(&self, table: &NftName) -> Result<TableInfo, NetError> {
        self.nft.table_info(
            &TableGet::new(NftFamily::Ipv4, table.clone()),
            self.request_timeout(),
        )
    }

    fn delete_table(&self, table: &NftName, handle: u64) -> Result<(), NftApplyFailure> {
        self.nft
            .send_batch(self.request_timeout(), |batch| {
                batch.push_with(|seq| {
                    TableDelete::by_handle(NftFamily::Ipv4, table.clone(), handle).build(seq)
                })?;
                Ok(())
            })
            .map(|_| ())
            .map_err(|e| NftApplyFailure {
                outcome: e.outcome(),
                error: e.into(),
            })
    }

    fn delete_rules(
        &self,
        table: &NftName,
        (prerouting, output): (NftRuleHandle, NftRuleHandle),
    ) -> Result<(), NftApplyFailure> {
        self.nft
            .send_batch(self.request_timeout(), |batch| {
                for (chain, handle) in [("prerouting", prerouting), ("output", output)] {
                    let rule = RuleDelete::new(
                        NftFamily::Ipv4,
                        table.clone(),
                        NftName::new(chain)?,
                        handle,
                    );
                    batch.push_with(|seq| rule.build(seq))?;
                }
                Ok(())
            })
            .map(|_| ())
            .map_err(|e| NftApplyFailure {
                outcome: e.outcome(),
                error: e.into(),
            })
    }

    fn delete_rule(
        &self,
        table: &NftName,
        chain: &'static str,
        handle: NftRuleHandle,
    ) -> Result<(), NftApplyFailure> {
        crate::network::unpublish::linux_delete_rule(
            self.nft,
            self.request_timeout(),
            table,
            chain,
            handle,
        )
    }
}

/// ネットワークを削除する（コンテナ側の veth・netns pin → 専用 nft テーブル → bridge → IPAM・ポート予約）。
///
/// `containers` は接続中のコンテナで、渡されたものを明示的に解放する。渡されていない生存コンテナがあれば
/// 何も変更せず `FailedPrecondition` で拒否する（モジュール doc「参加中のコンテナの扱い」）。
/// 取り残しがあれば `Err` で、[`NetworkDeleteError::report`] に解放済みと取り残しを全件載せる。
/// `CAP_NET_ADMIN` と、unpin に必要な `CAP_SYS_ADMIN` は呼び出し側の責務で、本 crate は権限を上げない。
/// 渡されていない endpoint の pin の残存は、接続時に IPAM へ記録した置き場で確認する（呼び出し側はパスを
/// 渡さない。置き場が接続時と同じ実体と確認できなければ何も変更せず拒否する。モジュール doc「pin の置き場の照合」）。
/// pin の解除に失敗したコンテナは [`NetworkDeleteError::retry`] で netns ハンドルごと返る。
/// `timeout` は各カーネル要求の期限（REPAIR-5）。
#[cfg(target_os = "linux")]
pub fn delete_network(
    route: &NetlinkRouteSocket,
    nft: &NetlinkNetfilterSocket,
    network: &CreatedNetwork,
    containers: Vec<AttachedContainer<ContainerNetns>>,
    ipam: &mut StaticIpam,
    ports: &mut PortRegistry,
    timeout: Duration,
) -> Result<NetworkDeleteReport, NetworkDeleteError<ContainerNetns>> {
    delete_network_with(
        &LinuxDeleteOps {
            route,
            nft,
            timeout,
            deadline: None,
            rebooted: false,
        },
        network,
        containers,
        ipam,
        ports,
    )
}

/// 作成失敗で取り残した bridge・nft テーブルを、所有を証明してから回収する（NET-1・NET-4）。
///
/// `claim` は `NetworkCreateError::reclaim_claim` が返した請求書で、外部入力から作れない。bridge は
/// `IFLA_IFALIAS`、テーブルは `NFTA_TABLE_USERDATA` が作成時のトークンと一致する場合だけ、照会で得た
/// ifindex・ハンドル指定で削除する。不一致・判定不能は触れずに `Unknown` で報告する（fail-closed）。
/// 取り残しがあれば `Err` で、`report` に解放済みと取り残しを載せる。`CAP_NET_ADMIN` は呼び出し側の責務。
/// `timeout` は各カーネル要求の期限（REPAIR-5）。
#[cfg(target_os = "linux")]
pub fn reclaim_failed_create(
    route: &NetlinkRouteSocket,
    nft: &NetlinkNetfilterSocket,
    claim: &FailedCreateClaim,
    timeout: Duration,
) -> Result<NetworkDeleteReport, NetworkDeleteError<ContainerNetns>> {
    reclaim_failed_create_with(
        &LinuxDeleteOps {
            route,
            nft,
            timeout,
            deadline: None,
            rebooted: false,
        },
        claim,
    )
}

/// attach の巻き戻しで取り残した veth・netns の pin を、所有を証明してから回収する（NET-1）。
///
/// `claim` は `ContainerAttachError::reclaim_claim` か、plugin 自身が書いた記録の復号
/// （`FailedAttachClaim::from_record`）で得る。host 側 veth は、別名が endpoint のトークンに一致し、
/// master が所有を確かめた bridge に一致する場合だけ、照会で得た ifindex で削除する。不一致・判定不能は
/// 触れずに `Unknown` で報告する（fail-closed）。netns の pin は、請求書の識別子とプロセス内または永続の
/// 所有記録に一致するものだけを外せる（照合できない pin は `FailedPrecondition` で取り残しになる）。
/// `netns_dir` は呼び出し側の固定設定で、記録からは受けない。請求書に控えた作成時の置き場と違うとき、控えが無く
/// pin も見つからないときも同じ扱い。取り残しがあれば `Err` で、`report` に
/// 解放済みと取り残しを載せる。
/// `CAP_NET_ADMIN`（と unpin の `CAP_SYS_ADMIN`）は呼び出し側の責務。`timeout` は各カーネル要求の期限（REPAIR-5）。
#[cfg(target_os = "linux")]
pub fn reclaim_failed_attach(
    route: &NetlinkRouteSocket,
    nft: &NetlinkNetfilterSocket,
    claim: &FailedAttachClaim,
    netns_dir: &Path,
    timeout: Duration,
) -> Result<NetworkDeleteReport, NetworkDeleteError<ContainerNetns>> {
    reclaim_failed_attach_with(
        &LinuxDeleteOps {
            route,
            nft,
            timeout,
            deadline: None,
            rebooted: false,
        },
        claim,
        netns_dir,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink_route::IfIndex;
    use crate::network::NetworkResourceNames;
    use std::cell::RefCell;
    use std::net::{IpAddr, Ipv4Addr};

    const TOKEN: &str = "fandhe-net:web:1:0:0";
    /// 接続時に記録した pin 置き場の識別子 (st_dev, st_ino)。
    const DIR_ID: (u64, u64) = (8, 9);

    fn eid(s: &str) -> EndpointId {
        EndpointId::new(s).unwrap()
    }

    fn created() -> CreatedNetwork {
        let names = NetworkResourceNames::derive(&NetworkName::new("web").unwrap()).unwrap();
        CreatedNetwork {
            name: NetworkName::new("web").unwrap(),
            bridge: names.bridge().clone(),
            bridge_index: IfIndex::new(7).unwrap(),
            bridge_token: TOKEN.to_owned(),
            table: names.table().clone(),
            gateway: IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1)), 24).unwrap(),
            name_resolution: Default::default(),
        }
    }

    fn err(code: NetErrorCode) -> NetError {
        NetError::new(code, "injected")
    }

    /// fake の守りの表。
    #[derive(Clone)]
    struct FakeGuard {
        /// 表のユーザーデータ。
        owner: String,
        /// 中の chain の数。chain だけ消えた表は 0。
        chains: u32,
        lookup_err: Option<NetErrorCode>,
        delete_err: Option<NetErrorCode>,
    }

    impl FakeGuard {
        fn new(owner: &str, chains: u32) -> Self {
            Self {
                owner: owner.to_owned(),
                chains,
                lookup_err: None,
                delete_err: None,
            }
        }
    }

    /// nfgenmsg と属性から表の照会の応答を組み、実際の復号を通す。
    fn table_reply(family: u8, attrs: &[(u16, &[u8])]) -> Result<TableInfo, NetError> {
        let mut p = vec![family, 0, 0, 0];
        for (ty, data) in attrs {
            p.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
            p.extend_from_slice(&ty.to_ne_bytes());
            p.extend_from_slice(data);
            p.resize(p.len().next_multiple_of(4), 0);
        }
        TableInfo::decode(&p)
    }

    /// 呼び出しを記録し、失敗を注入する fake。veth の ifindex は 21 固定。
    #[derive(Default)]
    struct Fake {
        calls: RefCell<Vec<String>>,
        /// veth が存在しない endpoint の host 名に含まれる印は使わず、名前集合で指定する。
        absent_veths: Vec<String>,
        veth_lookup_err: Option<NetErrorCode>,
        veth_index: Option<u32>,
        veth_delete_err: Option<NetErrorCode>,
        unpin_fails: bool,
        /// 送信元の守りの表。`None` は表が無く、操作も `calls` に記録しない。
        guard: Option<FakeGuard>,
        /// `unpin_path` の失敗。
        unpin_path_err: Option<NetErrorCode>,
        /// 現在の pin の識別子。`Some` で請求書のものと違えば別世代の pin とみなして拒否する。
        pin_now: Option<PinIdentity>,
        /// pin が残っている（`Ok(true)`）とみなす endpoint 名。
        pins_present: Vec<PathBuf>,
        pin_check_err: bool,
        /// 置き場の現在の識別子。`None` は接続時と同じ `DIR_ID`。
        dir_id_now: Option<(u64, u64)>,
        /// 請求書の boot ID が今の起動と違うか。
        rebooted: bool,
        /// 置き場を開けない（消失・検査違反）とみなすときのエラー。
        dir_open_err: Option<NetErrorCode>,
        table_err: Option<(NetErrorCode, NftBatchOutcome)>,
        /// `delete_rules`（公開の個別解除）の失敗。
        rules_err: Option<(NetErrorCode, NftBatchOutcome)>,
        /// `delete_rule`（1 本ずつの削除）の失敗。チェイン名で指定する。
        rule_errs: Vec<(&'static str, NetErrorCode, NftBatchOutcome)>,
        /// 照会（`table_info`）が返すテーブルのハンドル。`None` は 99。
        table_handle_now: Option<u64>,
        /// 照会（`table_info`）で専用テーブルが存在しない（`NotFound`）とみなすか。
        table_absent: bool,
        /// 照会（`table_info`）の失敗。
        table_query_err: Option<NetErrorCode>,
        /// テーブルのユーザーデータ。`None` は所有トークン（`TOKEN`）。
        table_userdata: Option<Vec<u8>>,
        /// ハンドルを持たない応答にするか。
        table_no_handle: bool,
        /// veth の所属先 master。`None` は bridge（ifindex 7）、`Some(None)` は master なし。
        veth_master: Option<Option<u32>>,
        /// veth の別名（所有トークン）。`None` は名前に対応する endpoint の正しいトークン（`token_of`）、
        /// `Some(None)` は別名なし。
        veth_alias: Option<Option<String>>,
        /// 名前を変えられた link の (ifindex, master, 別名)。名前の照会では見えず、別名の照会だけが返す。
        renamed: Vec<(u32, Option<u32>, String)>,
        /// 別名の照会（link の全件の読み取り）の失敗。
        alias_lookup_err: Option<NetErrorCode>,
        bridge_lookup_err: Option<NetErrorCode>,
        bridge_index: Option<u32>,
        bridge_delete_err: Option<NetErrorCode>,
        /// 記録した呼び出しがこの件数に達したら全体の期限が切れたとみなす（#3258・REPAIR-5）。
        expire_after_calls: Option<usize>,
    }

    impl Fake {
        fn rec(&self, s: impl Into<String>) {
            self.calls.borrow_mut().push(s.into());
        }
        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
        fn link_index_inner(&self, name: &IfName) -> Result<IfIndex, NetError> {
            if self.absent_veths.iter().any(|n| n == name.as_str()) {
                return Err(err(NetErrorCode::NotFound));
            }
            if let Some(c) = self.veth_lookup_err {
                return Err(err(c));
            }
            IfIndex::new(self.veth_index.unwrap_or(21))
        }
    }

    impl DeleteOps for Fake {
        type Netns = ();

        fn deadline_exceeded(&self) -> bool {
            self.expire_after_calls
                .is_some_and(|n| self.calls.borrow().len() >= n)
        }

        fn link_index(&self, name: &IfName) -> Result<IfIndex, NetError> {
            self.rec(format!("link_index {}", name.as_str()));
            self.link_index_inner(name)
        }
        fn link_attachment(&self, name: &IfName) -> Result<LinkAttachment, NetError> {
            self.rec(format!("link_attachment {}", name.as_str()));
            let index = self.link_index_inner(name)?;
            let master = self.veth_master.unwrap_or(Some(7));
            Ok(LinkAttachment {
                index,
                master: master.and_then(|m| IfIndex::new(m).ok()),
                alias: self
                    .veth_alias
                    .clone()
                    .unwrap_or_else(|| token_for_host(name)),
            })
        }
        fn links_by_alias(&self, token: &str) -> Result<Vec<LinkAttachment>, NetError> {
            self.rec(format!("links_by_alias {token}"));
            if let Some(c) = self.alias_lookup_err {
                return Err(err(c));
            }
            let links = self.renamed.iter().filter(|(.., alias)| alias == token);
            Ok(links
                .map(|(index, master, alias)| LinkAttachment {
                    index: IfIndex::new(*index).unwrap(),
                    master: master.map(|m| IfIndex::new(m).unwrap()),
                    alias: Some(alias.clone()),
                })
                .collect())
        }
        fn veth_aliases(&self, bridge_token: &str) -> Result<Vec<String>, NetError> {
            self.rec(format!("veth_aliases {bridge_token}"));
            if let Some(c) = self.alias_lookup_err {
                return Err(err(c));
            }
            let prefix = format!("{bridge_token}/ep/");
            let aliases = self.renamed.iter().map(|(.., alias)| alias.clone());
            Ok(aliases.filter(|a| a.starts_with(&prefix)).collect())
        }
        fn owned_bridge_index(&self, name: &IfName, token: &str) -> Result<IfIndex, NetError> {
            self.rec(format!("owned_bridge_index {}", name.as_str()));
            if token != TOKEN {
                return Err(err(NetErrorCode::FailedPrecondition));
            }
            if let Some(c) = self.bridge_lookup_err {
                return Err(err(c));
            }
            IfIndex::new(self.bridge_index.unwrap_or(7))
        }
        fn delete_link(&self, link: IfIndex) -> Result<(), NetError> {
            self.rec(format!("delete_link {}", link.get()));
            let e = if link.get() == 7 {
                self.bridge_delete_err
            } else {
                self.veth_delete_err
            };
            e.map_or(Ok(()), |c| Err(err(c)))
        }
        fn unpin_path(
            &self,
            pin: &Path,
            dir_id: Option<(u64, u64)>,
            expected: PinIdentity,
        ) -> Result<(), NetError> {
            self.rec(format!("unpin_path {}", pin.display()));
            if dir_id.is_some_and(|id| id != self.dir_id_now.unwrap_or(DIR_ID)) {
                return Err(err(NetErrorCode::FailedPrecondition));
            }
            // 現在の pin が別世代なら、実装と同じく何も解除せず拒否する。
            if self.pin_now.is_some_and(|now| now != expected) {
                return Err(err(NetErrorCode::FailedPrecondition));
            }
            match self.unpin_path_err {
                Some(c) => Err(err(c)),
                None => Ok(()),
            }
        }
        fn source_guard_info(&self, endpoint: &EndpointId) -> Result<TableInfo, NetError> {
            let Some(guard) = &self.guard else {
                return Err(err(NetErrorCode::NotFound));
            };
            self.rec(format!("guard_info {}", endpoint.as_str()));
            if let Some(c) = guard.lookup_err {
                return Err(err(c));
            }
            // NFTA_TABLE_USE(3)・NFTA_TABLE_HANDLE(4)・NFTA_TABLE_USERDATA(6)。
            table_reply(
                5,
                &[
                    (3, &guard.chains.to_be_bytes()),
                    (4, &55u64.to_be_bytes()),
                    (6, guard.owner.as_bytes()),
                ],
            )
        }
        fn remove_source_guard(
            &self,
            endpoint: &EndpointId,
            token: &str,
        ) -> Result<SourceGuardRemoval, NetError> {
            self.rec(format!("remove_guard {} {token}", endpoint.as_str()));
            let deleted = self.guard.as_ref().and_then(|g| g.delete_err);
            deleted.map_or(Ok(SourceGuardRemoval::Removed), |c| Err(err(c)))
        }
        fn rebooted_since(&self, _: &BootId) -> bool {
            self.rebooted
        }
        fn unpin_stale_path(&self, pin: &Path, expected: PinIdentity) -> Result<(), NetError> {
            self.rec(format!("unpin_stale_path {}", pin.display()));
            if self.pin_now.is_some_and(|now| now != expected) {
                return Err(err(NetErrorCode::FailedPrecondition));
            }
            match self.unpin_path_err {
                Some(c) => Err(err(c)),
                None => Ok(()),
            }
        }
        fn unpin_netns(&self, (): ()) -> Result<(), UnpinFailure<()>> {
            self.rec("unpin_netns");
            if self.unpin_fails {
                Err(UnpinFailure {
                    error: err(NetErrorCode::Internal),
                    netns: (),
                })
            } else {
                Ok(())
            }
        }
        fn pin_exists(
            &self,
            dir: &NetnsDirRecord,
            endpoint: &EndpointId,
        ) -> Result<bool, PinCheckError> {
            let path = dir.path().join(endpoint.as_str());
            self.rec(format!("pin_exists {}", path.display()));
            // Linux 実装（`netns::pin_exists_in`）と同じく、置き場の実体を照合してから pin を見る。
            if let Some(c) = self.dir_open_err {
                return Err(PinCheckError::Dir(err(c)));
            }
            if self.dir_id_now.unwrap_or(DIR_ID) != dir.dir_id() {
                return Err(PinCheckError::Dir(err(NetErrorCode::FailedPrecondition)));
            }
            if self.pin_check_err {
                return Err(PinCheckError::Pin(err(NetErrorCode::Internal)));
            }
            Ok(self.pins_present.iter().any(|p| p == &path))
        }
        fn pin_absent(
            &self,
            dir: &Path,
            dir_id: Option<(u64, u64)>,
            endpoint: &EndpointId,
        ) -> Result<bool, NetError> {
            let path = dir.join(endpoint.as_str());
            self.rec(format!("pin_absent {}", path.display()));
            if dir_id.is_some_and(|id| id != self.dir_id_now.unwrap_or(DIR_ID)) {
                return Err(err(NetErrorCode::FailedPrecondition));
            }
            if self.pin_check_err {
                return Err(err(NetErrorCode::Internal));
            }
            Ok(!self.pins_present.iter().any(|p| p == &path))
        }
        fn table_info(&self, table: &NftName) -> Result<TableInfo, NetError> {
            self.rec(format!("table_info {}", table.as_str()));
            if let Some(c) = self.table_query_err {
                return Err(err(c));
            }
            if self.table_absent {
                return Err(err(NetErrorCode::NotFound));
            }
            // NFTA_TABLE_HANDLE(4)・NFTA_TABLE_USERDATA(6)。
            let handle = self.table_handle_now.unwrap_or(99).to_be_bytes();
            let owner = self.table_userdata.as_deref().unwrap_or(TOKEN.as_bytes());
            let attrs = [(4, &handle[..]), (6, owner)];
            table_reply(2, &attrs[usize::from(self.table_no_handle)..])
        }
        fn delete_table(&self, table: &NftName, handle: u64) -> Result<(), NftApplyFailure> {
            self.rec(format!("delete_table {} handle={handle}", table.as_str()));
            match self.table_err {
                Some((c, outcome)) => Err(NftApplyFailure {
                    error: err(c),
                    outcome,
                }),
                None => Ok(()),
            }
        }
        fn delete_rule(
            &self,
            table: &NftName,
            chain: &'static str,
            handle: NftRuleHandle,
        ) -> Result<(), NftApplyFailure> {
            self.rec(format!(
                "delete_rule {} {chain} {}",
                table.as_str(),
                handle.get()
            ));
            match self.rule_errs.iter().find(|(c, ..)| *c == chain) {
                Some(&(_, c, outcome)) => Err(NftApplyFailure {
                    error: err(c),
                    outcome,
                }),
                None => Ok(()),
            }
        }
        fn delete_rules(
            &self,
            table: &NftName,
            handles: (NftRuleHandle, NftRuleHandle),
        ) -> Result<(), NftApplyFailure> {
            self.rec(format!(
                "delete_rules {} {}/{}",
                table.as_str(),
                handles.0.get(),
                handles.1.get()
            ));
            match self.rules_err {
                Some((c, outcome)) => Err(NftApplyFailure {
                    error: err(c),
                    outcome,
                }),
                None => Ok(()),
            }
        }
    }

    fn host_of(id: &str) -> IfName {
        VethNames::derive(&eid(id)).unwrap().host().clone()
    }

    /// テストの接続の世代識別子。
    const GEN: &str = "0123456789abcdef0123456789abcdef";
    /// 取り残しの請求書が別の（古い）接続のものであることを表す世代識別子。
    const OLD_GEN: &str = "fedcba9876543210fedcba9876543210";

    /// 接続処理と同じ導出の、endpoint `id` の veth 所有トークン。
    fn token_of(id: &str) -> String {
        host_owner_token(TOKEN, &eid(id), GEN)
    }

    /// fake が名前から引く veth の別名（テストで使う endpoint のうち host 名が一致するもののトークン）。
    fn token_for_host(name: &IfName) -> Option<String> {
        ["c1", "c2", "c3", "q1"]
            .into_iter()
            .find(|id| host_of(id) == *name)
            .map(token_of)
    }

    fn netns_dir() -> PathBuf {
        std::env::temp_dir().join("fc-netns")
    }

    fn pin(id: &str) -> PathBuf {
        netns_dir().join(id)
    }

    /// `ipam` へ払い出した endpoint を `AttachedContainer` として組む。
    fn attached(ipam: &mut StaticIpam, id: &str) -> AttachedContainer<()> {
        let endpoint = eid(id);
        let address = ipam
            .allocate_pinned(&endpoint, NetnsDirRecord::new(netns_dir(), DIR_ID))
            .unwrap();
        let names = VethNames::derive(&endpoint).unwrap();
        AttachedContainer {
            endpoint,
            host_veth: names.host().clone(),
            host_index: IfIndex::new(21).unwrap(),
            host_token: token_of(id),
            peer_veth: names.peer().clone(),
            container_ifname: IfName::new("eth0").unwrap(),
            netns_path: pin(id),
            address,
            netns: (),
            published_ports: Vec::new(),
            pin_identity: None,
        }
    }

    fn setup() -> (CreatedNetwork, StaticIpam, PortRegistry) {
        let net = created();
        let ipam = StaticIpam::for_network(&net).unwrap();
        (net, ipam, PortRegistry::new())
    }

    fn reserve_port(ports: &mut PortRegistry, id: &str, host_port: u16) {
        use crate::network::{PortProtocol, PortPublish};
        let p = PortPublish::new(
            PortProtocol::Tcp,
            Ipv4Addr::new(192, 0, 2, 10),
            host_port,
            80,
        )
        .unwrap();
        ports
            .reserve(&NetworkName::new("web").unwrap(), &eid(id), &[p])
            .unwrap();
    }

    /// NET-1・TASK-139.4: 正常系は veth → unpin → テーブル → bridge の順に解放し、IPAM と予約が空になる。
    #[test]
    fn net1_delete_success_releases_everything() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let addr = c1.address;
        reserve_port(&mut ports, "c1", 8080);
        let fake = Fake::default();
        let report = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap();
        let host = host_of("c1");
        assert_eq!(
            fake.calls(),
            vec![
                format!("owned_bridge_index {}", net.bridge.as_str()),
                format!("link_attachment {}", host.as_str()),
                "delete_link 21".to_owned(),
                "unpin_netns".to_owned(),
                format!("owned_bridge_index {}", net.bridge.as_str()),
                format!("table_info {}", net.table.as_str()),
                format!("delete_table {} handle=99", net.table.as_str()),
                "delete_link 7".to_owned(),
            ]
        );
        assert_eq!(
            report.removed,
            vec![
                DeleteResource::Veth(host),
                DeleteResource::Netns(pin("c1")),
                DeleteResource::NftTable(net.table.clone()),
                DeleteResource::Bridge(net.bridge.clone()),
                DeleteResource::PortReservation(net.name.clone()),
                DeleteResource::Address(eid("c1"), addr),
            ]
        );
        assert!(report.leftover.is_empty());
        assert_eq!(ipam.allocated_count(), 0);
        assert!(ports.is_empty());
    }

    /// NET-1・TASK-139.4: 渡されていない endpoint の veth が存在すると、何も変更せず拒否する。
    #[test]
    fn net1_delete_rejects_unpassed_live_endpoint() {
        let (net, mut ipam, mut ports) = setup();
        let _unpassed = attached(&mut ipam, "c1");
        let fake = Fake::default();
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(e.step, DeleteStep::Preflight);
        assert_eq!(
            fake.calls(),
            vec![format!("link_index {}", host_of("c1").as_str())]
        );
        assert_eq!(ipam.allocated_count(), 1);
    }

    /// NET-1・TASK-139.4: preflight で veth の有無を判定できない（`Timeout`）場合も拒否する。
    #[test]
    fn net1_delete_preflight_timeout_rejects() {
        let (net, mut ipam, mut ports) = setup();
        let _unpassed = attached(&mut ipam, "c1");
        let fake = Fake {
            veth_lookup_err: Some(NetErrorCode::Timeout),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(e.step, DeleteStep::Preflight);
        assert_eq!(fake.calls().len(), 1);
    }

    /// NET-1・REPAIR-12・#3456: preflight の照会が復号の `DataLoss` で失敗しても、`Timeout` と同じく
    /// 有無を判定できないので拒否する（何も消さない）。
    #[test]
    fn net1_3456_delete_preflight_dataloss_rejects() {
        let (net, mut ipam, mut ports) = setup();
        let _unpassed = attached(&mut ipam, "c1");
        let fake = Fake {
            veth_lookup_err: Some(NetErrorCode::DataLoss),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(e.step, DeleteStep::Preflight);
        assert_eq!(fake.calls().len(), 1);
    }

    /// NET-1・TASK-139.4: 渡されていない endpoint の veth が無ければ（quarantine 中のアドレス）、
    /// テーブルの削除後に IPAM と予約を解放する。
    #[test]
    fn net1_delete_releases_quarantined_endpoint() {
        let (net, mut ipam, mut ports) = setup();
        let _q = attached(&mut ipam, "c1");
        reserve_port(&mut ports, "c1", 8080);
        let fake = Fake {
            absent_veths: vec![host_of("c1").as_str().to_owned()],
            ..Fake::default()
        };
        let report = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap();
        assert!(report.leftover.is_empty());
        assert_eq!(ipam.allocated_count(), 0);
        assert!(ports.is_empty());
    }

    /// NET-1・TASK-139.4: 検証違反は何も呼ばずに失敗する（IPAM 不一致・アドレス不一致・重複）。
    #[test]
    fn net1_delete_validation_touches_nothing() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let fake = Fake::default();

        // 別ネットワークの IPAM。
        let mut other = StaticIpam::new(
            &NetworkName::new("db").unwrap(),
            IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 90, 0, 1)), 24).unwrap(),
        )
        .unwrap();
        let e = delete_network_with(&fake, &net, vec![], &mut other, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::FailedPrecondition, DeleteStep::Validate)
        );

        // アドレス不一致。
        let mut bad = attached(&mut ipam, "c2");
        bad.address = c1.address;
        let e = delete_network_with(&fake, &net, vec![bad], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::FailedPrecondition, DeleteStep::Validate)
        );
        assert_eq!(e.retry.len(), 1);

        // host_veth 不一致。
        let mut bad = attached(&mut ipam, "c3");
        bad.host_veth = host_of("zzz");
        let e = delete_network_with(&fake, &net, vec![bad], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);

        // endpoint の重複。
        let dup = AttachedContainer {
            endpoint: c1.endpoint.clone(),
            host_veth: c1.host_veth.clone(),
            host_index: c1.host_index,
            host_token: c1.host_token.clone(),
            peer_veth: c1.peer_veth.clone(),
            container_ifname: c1.container_ifname.clone(),
            netns_path: c1.netns_path.clone(),
            address: c1.address,
            netns: (),
            published_ports: Vec::new(),
            pin_identity: None,
        };
        let e = delete_network_with(&fake, &net, vec![c1, dup], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::InvalidArgument, DeleteStep::Validate)
        );
        // 検証エラーでも渡した containers（netns ハンドル）は retry で返る。
        assert_eq!(e.retry.len(), 2);
        assert!(fake.calls().is_empty());
        assert_eq!(ipam.allocated_count(), 3);
    }

    /// NET-1・TASK-139.4: veth の ifindex が変わっていたら元の veth は消失済み。別 link は削除せず、unpin とアドレス解放に進む。
    #[test]
    fn net1_delete_veth_index_mismatch_is_treated_as_gone() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        // 同名で作り直された別 link（ifindex も別名も異なる）。
        let fake = Fake {
            veth_index: Some(99),
            veth_alias: Some(Some("someone-else".to_owned())),
            ..Fake::default()
        };
        let report = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap();
        assert!(report.leftover.is_empty());
        assert!(
            report
                .removed
                .contains(&DeleteResource::Veth(host_of("c1")))
        );
        assert!(fake.calls().contains(&"unpin_netns".to_owned()));
        assert!(!fake.calls().contains(&"delete_link 99".to_owned()));
        assert!(fake.calls().contains(&"delete_link 7".to_owned()));
        assert_eq!(ipam.allocated_count(), 0);
    }

    /// NET-1・NET-6・#2681: 同じ endpoint の別世代のトークンを持つ veth が居る（古い世代の handle）なら、
    /// 消失済みと扱わず、現在の pin を外さずにアドレスも保持する。
    #[test]
    fn net1_delete_refuses_stale_generation_handle() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let newer = host_owner_token(&net.bridge_token, &eid("c1"), OLD_GEN);
        assert_ne!(newer, c1.host_token);
        let fake = Fake {
            veth_index: Some(99),
            veth_alias: Some(Some(newer)),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::FailedPrecondition, DeleteStep::DeleteVeth)
        );
        assert_eq!(e.message(), "veth belongs to a different attach generation");
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
        assert!(!fake.calls().iter().any(|c| c == "unpin_netns"));
        assert_eq!(ipam.allocated_count(), 1);
    }

    /// NET-1・TASK-139.4・P0: 所有トークンが一致するのに ifindex だけが記録と異なる（渡された `host_index` が
    /// 実体と食い違う）場合は、生存 veth を消失済みとみなさず、削除も unpin もせずにアドレスを保持する。
    #[test]
    fn net1_delete_refuses_token_match_with_index_mismatch() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let fake = Fake {
            veth_index: Some(99),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::FailedPrecondition, DeleteStep::DeleteVeth)
        );
        assert_eq!(
            e.message(),
            "veth carries the ownership token but its ifindex differs"
        );
        assert!(
            e.report
                .leftover
                .contains(&(DeleteResource::Veth(host_of("c1")), ResourceState::Unknown))
        );
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
        assert!(!fake.calls().iter().any(|c| c == "unpin_netns"));
        assert_eq!(e.retry.len(), 1);
        assert_eq!(ipam.allocated_count(), 1);
    }

    /// NET-1・TASK-139.4・P0: `CreatedNetwork` の bridge 名・テーブル名・所有トークンがネットワーク名と
    /// 食い違えば（別ネットワークの値の組み合わせ）、何も呼ばずに入力検証で拒否する。
    #[test]
    fn net1_delete_rejects_inconsistent_network_handle() {
        let other = NetworkResourceNames::derive(&NetworkName::new("db").unwrap()).unwrap();
        for forge in ["bridge", "table", "token"] {
            let (mut net, mut ipam, mut ports) = setup();
            let c1 = attached(&mut ipam, "c1");
            match forge {
                "bridge" => net.bridge = other.bridge().clone(),
                "table" => net.table = other.table().clone(),
                _ => net.bridge_token = "fandhe-net:db:1:0:0".to_owned(),
            }
            let fake = Fake::default();
            let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
            assert_eq!(
                (e.code(), e.step),
                (NetErrorCode::FailedPrecondition, DeleteStep::Validate),
                "{forge}"
            );
            assert_eq!(e.message(), "network handle is inconsistent with its name");
            assert!(fake.calls().is_empty(), "{forge}");
            assert_eq!(e.retry.len(), 1);
            assert_eq!(ipam.allocated_count(), 1);
        }
    }

    /// NET-1・TASK-139.4・P0: 渡したコンテナの所有トークン・peer 名がネットワークと endpoint から再導出した
    /// 値と異なれば、何も呼ばずに入力検証で拒否する（書き換えたトークンを所有の証明に使わせない）。
    #[test]
    fn net1_delete_rejects_forged_host_token_or_peer() {
        for forge in ["token", "peer"] {
            let (net, mut ipam, mut ports) = setup();
            let mut c1 = attached(&mut ipam, "c1");
            match forge {
                "token" => {
                    c1.host_token =
                        "fandhe-net:other:9:9:9/ep/c1/g/0123456789abcdef0123456789abcdef".to_owned()
                }
                _ => c1.peer_veth = VethNames::derive(&eid("zzz")).unwrap().peer().clone(),
            }
            let fake = Fake {
                veth_alias: Some(Some(
                    "fandhe-net:other:9:9:9/ep/c1/g/0123456789abcdef0123456789abcdef".to_owned(),
                )),
                ..Fake::default()
            };
            let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
            assert_eq!(
                (e.code(), e.step),
                (NetErrorCode::FailedPrecondition, DeleteStep::Validate),
                "{forge}"
            );
            assert_eq!(e.message(), "container does not belong to the network");
            assert!(fake.calls().is_empty(), "{forge}");
            assert_eq!(e.retry.len(), 1);
            assert_eq!(ipam.allocated_count(), 1);
        }
    }

    /// NET-1・TASK-139.4・P1: ifindex が一致しても、所有トークンが無い・異なる link（ifindex の再利用）は
    /// 元の veth と証明できず、削除しない（unpin もしない）。
    #[test]
    fn net1_delete_refuses_veth_with_reused_ifindex_token_mismatch() {
        for alias in [None, Some("other".to_owned())] {
            let (net, mut ipam, mut ports) = setup();
            let c1 = attached(&mut ipam, "c1");
            let fake = Fake {
                veth_alias: Some(alias),
                ..Fake::default()
            };
            let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
            assert_eq!(
                (e.code(), e.step),
                (NetErrorCode::FailedPrecondition, DeleteStep::DeleteVeth)
            );
            assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
            assert!(!fake.calls().iter().any(|c| c == "unpin_netns"));
            assert_eq!(e.retry.len(), 1);
        }
    }

    /// NET-1・TASK-139.4: veth がすでに無ければ完了扱い（冪等）。
    #[test]
    fn net1_delete_veth_not_found_is_idempotent() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let fake = Fake {
            absent_veths: vec![host_of("c1").as_str().to_owned()],
            ..Fake::default()
        };
        let report = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap();
        assert!(
            report
                .removed
                .contains(&DeleteResource::Veth(host_of("c1")))
        );
        assert_eq!(ipam.allocated_count(), 0);
    }

    /// NET-1・TASK-139.4: veth 削除の `Timeout` は `Unknown`、`Internal` は `Present`。アドレスは保持する。
    #[test]
    fn net1_delete_veth_delete_errors() {
        for (code, state) in [
            (NetErrorCode::Timeout, ResourceState::Unknown),
            (NetErrorCode::Internal, ResourceState::Present),
        ] {
            let (net, mut ipam, mut ports) = setup();
            let c1 = attached(&mut ipam, "c1");
            let fake = Fake {
                veth_delete_err: Some(code),
                ..Fake::default()
            };
            let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
            assert_eq!(e.code(), code);
            assert_eq!(
                e.report.leftover,
                vec![
                    (DeleteResource::Veth(host_of("c1")), state),
                    (DeleteResource::Netns(pin("c1")), ResourceState::Present),
                    // コンテナ側の資源が残るので bridge は削除しない。
                    (
                        DeleteResource::Bridge(net.bridge.clone()),
                        ResourceState::Present
                    )
                ]
            );
            assert_eq!(ipam.allocated_count(), 1);
        }
    }

    /// NET-1・REPAIR-12: veth の所属照会が復号の `DataLoss`（重複 `IFLA_MASTER` 等）で
    /// 失敗したら、所有を証明できないので `Unknown` で報告し、名前でも ifindex でも消さず pin も外さない。
    /// アドレスと再試行の対象は保持する（fail-closed）。
    #[test]
    fn net1_3456_delete_veth_attachment_dataloss_is_unknown() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let fake = Fake {
            veth_lookup_err: Some(NetErrorCode::DataLoss),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.step, DeleteStep::DeleteVeth);
        assert_eq!(
            e.report.leftover,
            vec![
                (DeleteResource::Veth(host_of("c1")), ResourceState::Unknown),
                (DeleteResource::Netns(pin("c1")), ResourceState::Present),
                (
                    DeleteResource::Bridge(net.bridge.clone()),
                    ResourceState::Present
                )
            ]
        );
        let calls = fake.calls();
        assert!(calls.contains(&format!("link_attachment {}", host_of("c1").as_str())));
        assert!(!calls.iter().any(|c| c.starts_with("delete_link")));
        assert!(!calls.iter().any(|c| c.starts_with("unpin_path")));
        assert_eq!(ipam.allocated_count(), 1);
        assert_eq!(e.retry.len(), 1);
    }

    /// NET-1・REPAIR-12・#3456: attach の取り残しの回収でも、veth の所属照会の `DataLoss` は
    /// `Unknown` で報告し、veth を消さず、veth の消失を確認できないので netns の pin も外さない。
    #[test]
    fn net1_3456_reclaim_veth_attachment_dataloss_is_unknown() {
        let fake = Fake {
            veth_lookup_err: Some(NetErrorCode::DataLoss),
            ..Fake::default()
        };
        let e = reclaim_failed_attach_with(&fake, &attach_claim(true, true, false), &netns_dir())
            .unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteVeth);
        assert_eq!(e.error.code(), NetErrorCode::DataLoss);
        assert_eq!(
            e.report.leftover,
            vec![
                (DeleteResource::Veth(host_of("c1")), ResourceState::Unknown),
                (DeleteResource::Netns(pin("c1")), ResourceState::Unknown),
            ]
        );
        assert!(e.report.removed.is_empty());
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
        assert!(!fake.calls().iter().any(|c| c.starts_with("unpin_path")));
    }

    /// NET-1・TASK-139.4: unpin の失敗は pin パスを `Present` で報告し、アドレスは保持する。
    #[test]
    fn net1_delete_unpin_failure_reports_pin_path() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let fake = Fake {
            unpin_fails: true,
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::Internal, DeleteStep::UnpinNetns)
        );
        assert_eq!(
            e.report.leftover,
            vec![
                (DeleteResource::Netns(pin("c1")), ResourceState::Present),
                (
                    DeleteResource::Bridge(net.bridge.clone()),
                    ResourceState::Present
                )
            ]
        );
        assert_eq!(ipam.allocated_count(), 1);
        // テーブルが消えたので予約は解放される。
        assert!(
            e.report
                .removed
                .contains(&DeleteResource::PortReservation(net.name.clone()))
        );
    }

    /// NET-1・TASK-139.4: テーブルがすでに無い（`Aborted` + `NotFound`）なら完了扱い。
    #[test]
    fn net1_delete_table_not_found_is_idempotent() {
        let (net, mut ipam, mut ports) = setup();
        let fake = Fake {
            table_err: Some((NetErrorCode::NotFound, NftBatchOutcome::Aborted)),
            ..Fake::default()
        };
        let report = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap();
        assert!(
            report
                .removed
                .contains(&DeleteResource::NftTable(net.table.clone()))
        );
    }

    /// NET-1・TASK-139.4: テーブル削除の結果が不明なら、bridge は試すが IPAM・予約は一切解放しない。
    #[test]
    fn net1_delete_table_unknown_keeps_reservations() {
        let (net, mut ipam, mut ports) = setup();
        let _q = attached(&mut ipam, "c1");
        reserve_port(&mut ports, "c1", 8080);
        let fake = Fake {
            absent_veths: vec![host_of("c1").as_str().to_owned()],
            table_err: Some((NetErrorCode::Timeout, NftBatchOutcome::Unknown)),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::Timeout, DeleteStep::DeleteNftTable)
        );
        assert_eq!(
            e.report.leftover,
            vec![
                (
                    DeleteResource::NftTable(net.table.clone()),
                    ResourceState::Unknown
                ),
                (
                    DeleteResource::Bridge(net.bridge.clone()),
                    ResourceState::Present
                ),
            ]
        );
        // テーブルが消えたと確認できないので bridge は残す（再実行で所有の証明を使えるように）。
        assert!(!fake.calls().contains(&"delete_link 7".to_owned()));
        assert_eq!(ipam.allocated_count(), 1);
        assert_eq!(ports.len(), 1);
    }

    /// NET-1・TASK-139.4: テーブルが拒否された（`Aborted` + `PermissionDenied`）なら `Present`。
    #[test]
    fn net1_delete_table_rejected_is_present() {
        let (net, mut ipam, mut ports) = setup();
        let fake = Fake {
            table_err: Some((NetErrorCode::PermissionDenied, NftBatchOutcome::Aborted)),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            e.report.leftover,
            vec![
                (
                    DeleteResource::NftTable(net.table.clone()),
                    ResourceState::Present
                ),
                (
                    DeleteResource::Bridge(net.bridge.clone()),
                    ResourceState::Present
                ),
            ]
        );
    }

    /// NET-1・TASK-139.4: 所有トークンが一致しない bridge は削除せず `Unknown`。
    #[test]
    fn net1_delete_bridge_token_mismatch_not_deleted() {
        let (mut net, mut ipam, mut ports) = setup();
        // 形式は正しい（同じネットワーク名）が、カーネル上の bridge の別名（`TOKEN`）とは異なるトークン。
        net.bridge_token = "fandhe-net:web:2:0:0".to_owned();
        // テーブルのトークンは一致する（テーブルの所有は bridge と独立に証明される）。
        let fake = Fake {
            table_userdata: Some(b"fandhe-net:web:2:0:0".to_vec()),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::FailedPrecondition, DeleteStep::DeleteBridge)
        );
        assert_eq!(
            e.report.leftover,
            vec![(
                DeleteResource::Bridge(net.bridge.clone()),
                ResourceState::Unknown
            )]
        );
        // 所有を証明できない bridge には触れない（P0）。
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
    }

    /// NET-1・TASK-139.4: bridge がすでに無ければ完了扱い。ifindex 不一致は削除しない。
    #[test]
    fn net1_delete_bridge_not_found_and_index_mismatch() {
        let (net, mut ipam, mut ports) = setup();
        let fake = Fake {
            bridge_lookup_err: Some(NetErrorCode::NotFound),
            ..Fake::default()
        };
        // bridge が無くても、テーブルは自分のトークンで所有を証明できれば削除して完了する。
        let report = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap();
        assert!(
            report
                .removed
                .contains(&DeleteResource::Bridge(net.bridge.clone()))
        );
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));

        let fake = Fake {
            bridge_index: Some(8),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteBridge);
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
    }

    /// NET-1・REPAIR-4・REPAIR-12: bridge の照会の復号の DataLoss（重複 IFLA_IFALIAS 等）は
    /// NotFound（完了扱い）と混同せず、bridge に触れず Unknown で報告する。
    #[test]
    fn net1_3484_delete_bridge_lookup_dataloss_keeps_bridge() {
        let (net, mut ipam, mut ports) = setup();
        let fake = Fake {
            bridge_lookup_err: Some(NetErrorCode::DataLoss),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteBridge);
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert!(e.report.leftover.contains(&(
            DeleteResource::Bridge(net.bridge.clone()),
            ResourceState::Unknown
        )));
        assert!(
            !e.report
                .removed
                .contains(&DeleteResource::Bridge(net.bridge))
        );
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
    }

    /// NET-1・REPAIR-4・REPAIR-12・#3484: 作成失敗の回収でも bridge の照会が DataLoss なら
    /// bridge に触れず Unknown（テーブルは独立に消える）。
    #[test]
    fn net1_3484_reclaim_create_bridge_dataloss_refuses_bridge() {
        let fake = Fake {
            bridge_lookup_err: Some(NetErrorCode::DataLoss),
            ..Fake::default()
        };
        let e = reclaim_failed_create_with(&fake, &claim(true, true)).unwrap_err();
        let net = created();
        assert_eq!(e.step, DeleteStep::DeleteBridge);
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Bridge(net.bridge), ResourceState::Unknown)]
        );
        assert_eq!(e.report.removed, vec![DeleteResource::NftTable(net.table)]);
        assert!(!fake.calls().iter().any(|c| c == "delete_link 7"));
    }

    /// NET-1・TASK-139.4・ERR-1: 最初のエラーを後続の失敗で上書きしない。
    #[test]
    fn net1_delete_keeps_first_error() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let fake = Fake {
            veth_delete_err: Some(NetErrorCode::Internal),
            table_err: Some((NetErrorCode::PermissionDenied, NftBatchOutcome::Aborted)),
            bridge_delete_err: Some(NetErrorCode::ResourceExhausted),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::Internal, DeleteStep::DeleteVeth)
        );
        assert_eq!(e.report.leftover.len(), 4);
    }

    /// NET-1・TASK-139.4: 取り残しを片付けた後、`containers` を空にして再実行すると成功に収束する。
    #[test]
    fn net1_delete_retry_converges() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let failing = Fake {
            bridge_delete_err: Some(NetErrorCode::Internal),
            ..Fake::default()
        };
        let e = delete_network_with(&failing, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteBridge);
        assert_eq!(ipam.allocated_count(), 0);
        // 再実行では veth・テーブルがすでに無く、bridge は所有を証明できる状態で残っている。
        let gone = Fake {
            table_err: Some((NetErrorCode::NotFound, NftBatchOutcome::Aborted)),
            ..Fake::default()
        };
        let report = delete_network_with(&gone, &net, vec![], &mut ipam, &mut ports).unwrap();
        assert!(report.leftover.is_empty());
    }

    /// NET-1・TASK-139.4: unpin に失敗したコンテナは netns ハンドルごとエラーで返り、再実行に渡せる。
    #[test]
    fn net1_delete_unpin_failure_returns_handle_for_retry() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let failing = Fake {
            unpin_fails: true,
            ..Fake::default()
        };
        let mut e =
            delete_network_with(&failing, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.retry.len(), 1);
        let kept = e.retry.pop().unwrap();
        assert_eq!(
            (kept.endpoint.clone(), kept.netns_path.clone()),
            (eid("c1"), pin("c1"))
        );
        // 返されたコンテナを渡して再実行すると、unpin が成功して収束する。
        let ok = Fake::default();
        let report = delete_network_with(&ok, &net, vec![kept], &mut ipam, &mut ports).unwrap();
        assert!(report.leftover.is_empty());
        assert_eq!(ipam.allocated_count(), 0);
    }

    /// NET-1・TASK-139.4: veth が無くても pin が残る（または判定できない）未指定 endpoint のアドレスは保持する。
    #[test]
    fn net1_delete_keeps_address_when_unpassed_pin_remains() {
        for (present, check_err, state) in [
            (true, false, ResourceState::Present),
            (false, true, ResourceState::Unknown),
        ] {
            let (net, mut ipam, mut ports) = setup();
            let _q = attached(&mut ipam, "c1");
            let fake = Fake {
                absent_veths: vec![host_of("c1").as_str().to_owned()],
                pins_present: if present { vec![pin("c1")] } else { vec![] },
                pin_check_err: check_err,
                ..Fake::default()
            };
            let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
            assert_eq!(e.step, DeleteStep::Preflight);
            assert_eq!(
                e.report.leftover,
                vec![
                    (DeleteResource::Netns(pin("c1")), state),
                    (
                        DeleteResource::Bridge(net.bridge.clone()),
                        ResourceState::Present
                    )
                ]
            );
            assert_eq!(ipam.allocated_count(), 1);
        }
    }

    /// NET-1・TASK-139.4・P1: 未指定 endpoint の pin 置き場が接続時に記録したものと同じ実体と確認できない
    /// （差し替え・移動・消失）場合は、pin の残存を見落としうるので何も変更せずに `Preflight` で拒否する。
    /// 渡したコンテナの veth も消さず、netns ハンドルは `retry` で返る。
    #[test]
    fn net1_delete_rejects_when_pin_dir_differs_from_attach() {
        for (dir_id_now, dir_open_err, code) in [
            (Some((8, 10)), None, NetErrorCode::FailedPrecondition),
            (None, Some(NetErrorCode::NotFound), NetErrorCode::NotFound),
        ] {
            let (net, mut ipam, mut ports) = setup();
            let _q = attached(&mut ipam, "q1");
            let c2 = attached(&mut ipam, "c2");
            reserve_port(&mut ports, "q1", 8080);
            let fake = Fake {
                absent_veths: vec![host_of("q1").as_str().to_owned()],
                pins_present: vec![pin("q1")],
                dir_id_now,
                dir_open_err,
                ..Fake::default()
            };
            let e = delete_network_with(&fake, &net, vec![c2], &mut ipam, &mut ports).unwrap_err();
            assert_eq!((e.code(), e.step), (code, DeleteStep::Preflight));
            assert_eq!(
                fake.calls(),
                vec![
                    format!("link_index {}", host_of("q1").as_str()),
                    format!("veth_aliases {TOKEN}"),
                    format!("pin_exists {}", pin("q1").display()),
                ]
            );
            assert_eq!(e.report, NetworkDeleteReport::default());
            assert_eq!(e.retry.len(), 1);
            assert_eq!(e.retry[0].endpoint, eid("c2"));
            assert_eq!(ipam.allocated_count(), 2);
            assert_eq!(ports.len(), 1);
        }
    }

    /// NET-1・TASK-139.4: pin 置き場の記録が無い払い出し（`reserve` で復元）は pin の有無を判定できないため、
    /// アドレスを保持して `Unknown` で報告し、bridge も残す（fail-closed）。
    #[test]
    fn net1_delete_keeps_address_without_pin_dir_record() {
        let (net, mut ipam, mut ports) = setup();
        let addr = IpPrefix::new(IpAddr::V4(Ipv4Addr::new(10, 89, 0, 5)), 24).unwrap();
        ipam.reserve(&eid("r1"), addr).unwrap();
        let fake = Fake {
            absent_veths: vec![host_of("r1").as_str().to_owned()],
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::FailedPrecondition, DeleteStep::Preflight)
        );
        assert_eq!(
            e.message(),
            "netns directory of an unpassed endpoint is not recorded"
        );
        assert_eq!(
            e.report.leftover,
            vec![
                (
                    DeleteResource::Address(eid("r1"), addr),
                    ResourceState::Unknown
                ),
                (
                    DeleteResource::Bridge(net.bridge.clone()),
                    ResourceState::Present
                ),
            ]
        );
        assert!(!fake.calls().iter().any(|c| c.starts_with("pin_exists")));
        assert!(!fake.calls().iter().any(|c| c == "delete_link 7"));
        assert_eq!(ipam.address_of(&eid("r1")), Some(addr));
    }

    /// NET-1・TASK-139.4: 渡したコンテナの `netns_path` が接続時に記録した置き場の直下でなければ、
    /// 何も呼ばずに入力検証で拒否する。
    #[test]
    fn net1_delete_rejects_container_with_foreign_netns_path() {
        let (net, mut ipam, mut ports) = setup();
        let mut c1 = attached(&mut ipam, "c1");
        c1.netns_path = std::env::temp_dir().join("elsewhere").join("c1");
        let fake = Fake::default();
        let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::FailedPrecondition, DeleteStep::Validate)
        );
        assert_eq!(e.message(), "container does not belong to the network");
        assert!(fake.calls().is_empty());
        assert_eq!(e.retry.len(), 1);
        assert_eq!(ipam.allocated_count(), 1);
    }

    /// NET-1・TASK-139.4・P0: テーブルの所有トークンが一致しない（別者の同名テーブル）・ハンドルが無い場合は
    /// 削除せず、予約・アドレスを保持する。bridge の所有確認が通っていても同じ。
    #[test]
    fn net1_delete_refuses_table_without_ownership_token() {
        for fake in [
            Fake {
                table_userdata: Some(b"someone-else".to_vec()),
                ..Fake::default()
            },
            Fake {
                table_no_handle: true,
                ..Fake::default()
            },
            Fake {
                bridge_lookup_err: Some(NetErrorCode::NotFound),
                table_userdata: Some(b"someone-else".to_vec()),
                ..Fake::default()
            },
        ] {
            let (net, mut ipam, mut ports) = setup();
            reserve_port(&mut ports, "c1", 8080);
            let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
            assert_eq!(
                (e.code(), e.step),
                (NetErrorCode::FailedPrecondition, DeleteStep::DeleteNftTable)
            );
            assert_eq!(
                e.report.leftover.first(),
                Some(&(
                    DeleteResource::NftTable(net.table.clone()),
                    ResourceState::Unknown
                ))
            );
            assert!(!fake.calls().iter().any(|c| c.starts_with("delete_")));
            assert_eq!(ports.len(), 1);
        }
    }

    /// NET-1・TASK-139.4: 所有を確認したテーブルは、照会で得たハンドル指定で削除する（名前では消さない）。
    #[test]
    fn net1_delete_table_by_proven_handle() {
        let (net, mut ipam, mut ports) = setup();
        let fake = Fake::default();
        delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap();
        let calls = fake.calls();
        let q = calls.iter().position(|c| c.starts_with("table_info"));
        let d = calls
            .iter()
            .position(|c| c == &format!("delete_table {} handle=99", net.table.as_str()));
        assert!(q.is_some() && d.is_some() && q < d, "{calls:?}");
    }

    /// NET-1・TASK-139.4・P0: 名前と ifindex が一致しても bridge に属していない link は元の veth と証明できず、
    /// 削除しない（unpin もしない）。
    #[test]
    fn net1_delete_refuses_veth_not_attached_to_bridge() {
        for master in [None, Some(8)] {
            let (net, mut ipam, mut ports) = setup();
            let c1 = attached(&mut ipam, "c1");
            let fake = Fake {
                veth_master: Some(master),
                ..Fake::default()
            };
            let e = delete_network_with(&fake, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
            assert_eq!(
                (e.code(), e.step),
                (NetErrorCode::FailedPrecondition, DeleteStep::DeleteVeth)
            );
            assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
            assert!(!fake.calls().iter().any(|c| c == "unpin_netns"));
            assert_eq!(e.retry.len(), 1);
        }
    }

    /// NET-1・TASK-139.4: 削除成功後の再実行（bridge もテーブルも無い）は成功に収束する（冪等）。
    #[test]
    fn net1_delete_rerun_after_success_is_idempotent() {
        let (net, mut ipam, mut ports) = setup();
        let first = Fake::default();
        delete_network_with(&first, &net, vec![], &mut ipam, &mut ports).unwrap();
        let rerun = Fake {
            bridge_lookup_err: Some(NetErrorCode::NotFound),
            table_absent: true,
            ..Fake::default()
        };
        let report = delete_network_with(&rerun, &net, vec![], &mut ipam, &mut ports).unwrap();
        assert!(report.leftover.is_empty());
        assert!(
            report
                .removed
                .contains(&DeleteResource::NftTable(net.table.clone()))
        );
        assert!(!rerun.calls().iter().any(|c| c.starts_with("delete_")));
    }

    /// NET-1・TASK-139.4: bridge が無く、テーブルの有無も確認できない場合は fail-closed（`Unknown`）。
    #[test]
    fn net1_delete_bridge_gone_table_query_failure_is_unknown() {
        let (net, mut ipam, mut ports) = setup();
        let fake = Fake {
            bridge_lookup_err: Some(NetErrorCode::NotFound),
            table_query_err: Some(NetErrorCode::Timeout),
            ..Fake::default()
        };
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(
            (e.code(), e.step),
            (NetErrorCode::Timeout, DeleteStep::DeleteNftTable)
        );
        assert_eq!(
            e.report.leftover,
            vec![(
                DeleteResource::NftTable(net.table.clone()),
                ResourceState::Unknown
            )]
        );
    }

    /// NET-1・TASK-139.4: veth 削除失敗や unpin 失敗、未指定 pin の残存があるあいだは bridge を削除せず、
    /// 再実行で所有を証明して収束できる。
    #[test]
    fn net1_delete_keeps_bridge_while_container_resources_remain() {
        // veth 削除失敗。
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let failing = Fake {
            veth_delete_err: Some(NetErrorCode::Internal),
            ..Fake::default()
        };
        let mut e =
            delete_network_with(&failing, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert!(!failing.calls().iter().any(|c| c == "delete_link 7"));
        assert!(e.report.leftover.contains(&(
            DeleteResource::Bridge(net.bridge.clone()),
            ResourceState::Present
        )));
        // 再実行: bridge の所有を証明でき、テーブルはすでに無く、全体が収束する。
        let kept = e.retry.pop().unwrap();
        let ok = Fake {
            table_err: Some((NetErrorCode::NotFound, NftBatchOutcome::Aborted)),
            ..Fake::default()
        };
        let report = delete_network_with(&ok, &net, vec![kept], &mut ipam, &mut ports).unwrap();
        assert!(report.leftover.is_empty());
        assert!(ok.calls().iter().any(|c| c == "delete_link 7"));
        assert_eq!(ipam.allocated_count(), 0);

        // unpin 失敗。
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let failing = Fake {
            unpin_fails: true,
            ..Fake::default()
        };
        let e = delete_network_with(&failing, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert!(!failing.calls().iter().any(|c| c == "delete_link 7"));
        assert_eq!(e.retry.len(), 1);

        // 未指定 endpoint の pin が残る。
        let (net, mut ipam, mut ports) = setup();
        let _q = attached(&mut ipam, "c1");
        let fake = Fake {
            absent_veths: vec![host_of("c1").as_str().to_owned()],
            pins_present: vec![pin("c1")],
            ..Fake::default()
        };
        let _ = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert!(!fake.calls().iter().any(|c| c == "delete_link 7"));
    }

    /// NET-1・TASK-139.4: veth の削除に失敗したら unpin せずハンドルを返し、再実行で収束する。
    #[test]
    fn net1_delete_veth_failure_keeps_handle_for_retry() {
        let (net, mut ipam, mut ports) = setup();
        let c1 = attached(&mut ipam, "c1");
        let failing = Fake {
            veth_delete_err: Some(NetErrorCode::Internal),
            ..Fake::default()
        };
        let mut e =
            delete_network_with(&failing, &net, vec![c1], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteVeth);
        assert!(!failing.calls().iter().any(|c| c == "unpin_netns"));
        assert_eq!(e.retry.len(), 1);
        assert_eq!(ipam.allocated_count(), 1);
        let kept = e.retry.pop().unwrap();
        let ok = Fake::default();
        let report = delete_network_with(&ok, &net, vec![kept], &mut ipam, &mut ports).unwrap();
        assert!(report.leftover.is_empty());
        assert_eq!(ipam.allocated_count(), 0);
    }

    /// NET-1・TASK-139.4: 共有予約ファイルの解放に失敗したら `PortReservation` を `Present` で報告する。
    #[test]
    fn net1_delete_reservation_release_failure_is_reported() {
        // 前回の残骸の `ports.reg` ディレクトリ等の上で進めない（REPAIR-12・#3375）。
        let dir = crate::test_root::test_root("fc-delete", "relfail");
        // ファイルの代わりにディレクトリを共有パスに指定し、ロックの open を失敗させる。
        let path = dir.join("ports.reg");
        std::fs::create_dir_all(&path).unwrap();
        let (net, mut ipam, _) = setup();
        let mut ports = PortRegistry::with_shared_file(path);
        let fake = Fake::default();
        let e = delete_network_with(&fake, &net, vec![], &mut ipam, &mut ports).unwrap_err();
        assert_eq!(e.step, DeleteStep::ReleaseReservations);
        assert_eq!(
            e.report.leftover,
            vec![(
                DeleteResource::PortReservation(net.name.clone()),
                ResourceState::Present
            )]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn claim(bridge: bool, table: bool) -> FailedCreateClaim {
        FailedCreateClaim::for_test(NetworkName::new("web").unwrap(), TOKEN, bridge, table)
    }

    /// NET-1・#2467: 両方トークン一致なら、テーブル → bridge の順に照会して ifindex・ハンドル指定で消す。
    #[test]
    fn net1_reclaim_removes_owned_table_and_bridge() {
        let fake = Fake::default();
        let report = reclaim_failed_create_with(&fake, &claim(true, true)).unwrap();
        let net = created();
        assert_eq!(
            fake.calls(),
            vec![
                format!("owned_bridge_index {}", net.bridge.as_str()),
                format!("table_info {}", net.table.as_str()),
                format!("delete_table {} handle=99", net.table.as_str()),
                format!("owned_bridge_index {}", net.bridge.as_str()),
                "delete_link 7".to_owned(),
            ]
        );
        assert_eq!(
            report.removed,
            vec![
                DeleteResource::NftTable(net.table.clone()),
                DeleteResource::Bridge(net.bridge.clone())
            ]
        );
        assert!(report.leftover.is_empty());
    }

    /// NET-1・#2467: すでに無い資源は成功扱い（冪等）で、削除は 1 回も呼ばない。
    #[test]
    fn net1_reclaim_not_found_is_idempotent() {
        let fake = Fake {
            table_absent: true,
            bridge_lookup_err: Some(NetErrorCode::NotFound),
            ..Fake::default()
        };
        let report = reclaim_failed_create_with(&fake, &claim(true, true)).unwrap();
        assert_eq!(report.removed.len(), 2);
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_")));
    }

    /// NET-1・#2467: bridge の別名が不一致なら bridge に触れず Unknown。テーブルは独立に消える。
    #[test]
    fn net1_reclaim_refuses_bridge_without_token_but_removes_table() {
        let fake = Fake {
            bridge_lookup_err: Some(NetErrorCode::FailedPrecondition),
            ..Fake::default()
        };
        let e = reclaim_failed_create_with(&fake, &claim(true, true)).unwrap_err();
        let net = created();
        assert_eq!(e.step, DeleteStep::DeleteBridge);
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Bridge(net.bridge), ResourceState::Unknown)]
        );
        assert_eq!(e.report.removed, vec![DeleteResource::NftTable(net.table)]);
        assert!(!fake.calls().iter().any(|c| c == "delete_link 7"));
    }

    /// NET-1・#2467: テーブルの userdata 不一致・ハンドル無しは削除せず Unknown。
    #[test]
    fn net1_reclaim_refuses_unproven_table() {
        for fake in [
            Fake {
                table_userdata: Some(b"other".to_vec()),
                ..Fake::default()
            },
            Fake {
                table_no_handle: true,
                ..Fake::default()
            },
        ] {
            let e = reclaim_failed_create_with(&fake, &claim(false, true)).unwrap_err();
            assert_eq!(e.step, DeleteStep::DeleteNftTable);
            assert_eq!(
                e.report.leftover,
                vec![(
                    DeleteResource::NftTable(created().table),
                    ResourceState::Unknown
                )]
            );
            assert!(!fake.calls().iter().any(|c| c.starts_with("delete_table")));
        }
    }

    /// NET-1・#2467: 請求書に載っていない資源は照会もしない。
    #[test]
    fn net1_reclaim_skips_resources_not_in_claim() {
        let fake = Fake::default();
        reclaim_failed_create_with(&fake, &claim(true, false)).unwrap();
        assert!(!fake.calls().iter().any(|c| c.contains("table")));
        let fake = Fake::default();
        reclaim_failed_create_with(&fake, &claim(false, true)).unwrap();
        assert!(!fake.calls().iter().any(|c| c.contains("bridge")));
    }

    /// NET-1・#2467: 削除の失敗の状態。delete_link の Internal は Present、Timeout は Unknown。
    #[test]
    fn net1_reclaim_delete_failures_are_classified() {
        let net = created();
        for (code, state) in [
            (NetErrorCode::Internal, ResourceState::Present),
            (NetErrorCode::Timeout, ResourceState::Unknown),
        ] {
            let fake = Fake {
                bridge_delete_err: Some(code),
                ..Fake::default()
            };
            let e = reclaim_failed_create_with(&fake, &claim(true, false)).unwrap_err();
            assert_eq!(e.step, DeleteStep::DeleteBridge);
            assert_eq!(
                e.report.leftover,
                vec![(DeleteResource::Bridge(net.bridge.clone()), state)]
            );
        }
        let fake = Fake {
            table_err: Some((NetErrorCode::Timeout, NftBatchOutcome::Unknown)),
            ..Fake::default()
        };
        let e = reclaim_failed_create_with(&fake, &claim(false, true)).unwrap_err();
        assert_eq!(
            e.report.leftover,
            vec![(
                DeleteResource::NftTable(net.table.clone()),
                ResourceState::Unknown
            )]
        );
        let fake = Fake {
            table_err: Some((NetErrorCode::NotFound, NftBatchOutcome::Aborted)),
            ..Fake::default()
        };
        let report = reclaim_failed_create_with(&fake, &claim(false, true)).unwrap();
        assert_eq!(report.removed, vec![DeleteResource::NftTable(net.table)]);
    }

    /// NET-1・ERR-1・#2467: 2 段とも失敗したとき最初のエラーと手順を保持し、もう一方も試す。
    #[test]
    fn net1_reclaim_keeps_first_error() {
        let fake = Fake {
            table_query_err: Some(NetErrorCode::Timeout),
            bridge_lookup_err: Some(NetErrorCode::FailedPrecondition),
            ..Fake::default()
        };
        let e = reclaim_failed_create_with(&fake, &claim(true, true)).unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteNftTable);
        assert_eq!(e.code(), NetErrorCode::Timeout);
        assert_eq!(e.report.leftover.len(), 2);
    }

    /// NET-1・#2467: 別ネットワークのトークンや空トークンの請求書は ops を呼ぶ前に拒否する。
    #[test]
    fn net1_reclaim_rejects_foreign_or_empty_token_before_io() {
        for token in ["fandhe-net:other:1:0:0", "", "fandhe-net:web2:1:0:0"] {
            let fake = Fake::default();
            let c =
                FailedCreateClaim::for_test(NetworkName::new("web").unwrap(), token, true, true);
            let e = reclaim_failed_create_with(&fake, &c).unwrap_err();
            assert_eq!(e.step, DeleteStep::Validate);
            assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
            assert!(fake.calls().is_empty());
        }
    }

    fn attach_claim(veth: bool, netns: bool, quarantine: bool) -> FailedAttachClaim {
        FailedAttachClaim::for_test(
            NetworkName::new("web").unwrap(),
            eid("c1"),
            TOKEN,
            GEN,
            veth,
            netns,
            quarantine,
        )
    }

    fn rule_of(host_port: u16, pre: u64, out: u64) -> RecordedPublish {
        RecordedPublish::new(
            PortPublish::new(
                crate::network::PortProtocol::Tcp,
                Ipv4Addr::new(192, 0, 2, 10),
                host_port,
                80,
            )
            .unwrap(),
            NftRuleHandle::new(pre).unwrap(),
            NftRuleHandle::new(out).unwrap(),
        )
    }

    fn rule_port(host_port: u16) -> PortPublish {
        *rule_of(host_port, 2, 3).publish()
    }

    /// DNAT ルール 2 件（8080: 2/3、8081: 4/5。テーブルハンドル 99）を持つ請求書。
    fn rules_claim(veth: bool, netns: bool) -> FailedAttachClaim {
        attach_claim(veth, netns, true).with_rules_for_test(
            crate::network::attach_claim::ClaimedRules::new(
                NftTableHandle::new(99).unwrap(),
                vec![rule_of(8080, 2, 3), rule_of(8081, 4, 5)],
            )
            .unwrap(),
        )
    }

    fn port_res(host_port: u16) -> DeleteResource {
        DeleteResource::PortRules(eid("c1"), rule_port(host_port))
    }

    /// NET-1・NET-3・#3285: 所有が証明でき、ハンドルが一致するときだけ、請求書のルールをハンドル指定で消す。
    /// 呼び出し列は 照会 → 2 本の一括削除（公開ごと）の順。
    #[test]
    fn net1_3285_reclaim_deletes_rules_by_handle_after_proving_table() {
        let fake = Fake::default();
        let tbl = created().table;
        let report =
            reclaim_failed_attach_with(&fake, &rules_claim(false, false), &netns_dir()).unwrap();
        assert_eq!(
            fake.calls(),
            vec![
                format!("table_info {}", tbl.as_str()),
                format!("delete_rules {} 2/3", tbl.as_str()),
                format!("delete_rules {} 4/5", tbl.as_str()),
            ]
        );
        assert_eq!(report.removed, vec![port_res(8080), port_res(8081)]);
        assert!(report.leftover.is_empty());
    }

    /// NET-1・#3285: テーブルが無ければルールも無い。DELRULE を送らず回収済みにする（冪等）。
    #[test]
    fn net1_3285_reclaim_absent_table_means_rules_gone() {
        let fake = Fake {
            table_absent: true,
            ..Fake::default()
        };
        let report =
            reclaim_failed_attach_with(&fake, &rules_claim(false, false), &netns_dir()).unwrap();
        assert_eq!(
            fake.calls(),
            vec![format!("table_info {}", created().table.as_str())]
        );
        assert_eq!(report.removed, vec![port_res(8080), port_res(8081)]);
    }

    /// NET-1・SEC-1・#3285: 所有を証明できない（userdata の不一致・照会の失敗・ハンドル欠落）なら DELRULE を送らず、
    /// `Unknown` の取り残しにする。
    #[test]
    fn net1_3285_reclaim_unproven_table_sends_nothing() {
        let cases = [
            Fake {
                table_userdata: Some(b"someone-else".to_vec()),
                ..Fake::default()
            },
            Fake {
                table_query_err: Some(NetErrorCode::Timeout),
                ..Fake::default()
            },
            Fake {
                table_no_handle: true,
                ..Fake::default()
            },
        ];
        for fake in cases {
            let e = reclaim_failed_attach_with(&fake, &rules_claim(false, false), &netns_dir())
                .unwrap_err();
            assert_eq!(e.step, DeleteStep::UnpublishPorts);
            assert_eq!(
                e.report.leftover,
                vec![
                    (port_res(8080), ResourceState::Unknown),
                    (port_res(8081), ResourceState::Unknown),
                ]
            );
            assert_eq!(fake.calls().len(), 1, "{:?}", fake.calls());
        }
    }

    /// NET-1・SEC-1・#3285: 生きたテーブルのハンドルが請求書と違う（同名で作り直された）なら、記録した実体はもう無い。
    /// DELRULE を送らず回収済みにし、他の資源（veth・pin）の回収は続ける。
    #[test]
    fn net1_3285_reclaim_recreated_table_sends_no_delrule() {
        let fake = Fake {
            table_handle_now: Some(100),
            ..Fake::default()
        };
        let report =
            reclaim_failed_attach_with(&fake, &rules_claim(true, false), &netns_dir()).unwrap();
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_rule")));
        assert!(report.removed.contains(&port_res(8080)));
        assert!(report.removed.contains(&port_res(8081)));
        assert!(
            report
                .removed
                .contains(&DeleteResource::Veth(host_of("c1")))
        );
    }

    /// NET-1・SEC-1・#3285: テーブルのハンドルが 0（userdata は一致）でも作り直しと読まない。DELRULE を送らず
    /// `Unknown` の取り残しにし、請求書のルールのハンドルを保つ（fail-closed）。
    #[test]
    fn net1_3285_reclaim_zero_table_handle_is_unverifiable() {
        let fake = Fake {
            table_handle_now: Some(0),
            ..Fake::default()
        };
        let e = reclaim_failed_attach_with(&fake, &rules_claim(false, false), &netns_dir())
            .unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpublishPorts);
        assert_eq!(
            e.report.leftover,
            vec![
                (port_res(8080), ResourceState::Unknown),
                (port_res(8081), ResourceState::Unknown),
            ]
        );
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_rule")));
        assert!(!e.report.removed.contains(&port_res(8080)));
    }

    /// NET-1・NET-3・#3285: 2 本の一括削除が ENOENT で中止されたら 1 本ずつ消し直す。片方が既に無く、
    /// もう片方を消せたなら回収済み。
    #[test]
    fn net1_3285_reclaim_enoent_pair_falls_back_to_single_deletes() {
        let fake = Fake {
            rules_err: Some((NetErrorCode::NotFound, NftBatchOutcome::Aborted)),
            rule_errs: vec![(
                "prerouting",
                NetErrorCode::NotFound,
                NftBatchOutcome::Aborted,
            )],
            ..Fake::default()
        };
        let tbl = created().table;
        let report =
            reclaim_failed_attach_with(&fake, &rules_claim(false, false), &netns_dir()).unwrap();
        assert_eq!(
            fake.calls(),
            vec![
                format!("table_info {}", tbl.as_str()),
                format!("delete_rules {} 2/3", tbl.as_str()),
                format!("delete_rule {} prerouting 2", tbl.as_str()),
                format!("delete_rule {} output 3", tbl.as_str()),
                format!("delete_rules {} 4/5", tbl.as_str()),
                format!("delete_rule {} prerouting 4", tbl.as_str()),
                format!("delete_rule {} output 5", tbl.as_str()),
            ]
        );
        assert_eq!(report.removed, vec![port_res(8080), port_res(8081)]);
    }

    /// NET-1・#3285: 一括削除が ENOENT で中止された後、残っている 1 本の削除が別の理由で失敗したら、
    /// 取り残し（`Present`）として報告し、最初のエラーを保持する。
    #[test]
    fn net1_3285_reclaim_single_delete_failure_is_left_over() {
        let fake = Fake {
            rules_err: Some((NetErrorCode::NotFound, NftBatchOutcome::Aborted)),
            rule_errs: vec![
                (
                    "prerouting",
                    NetErrorCode::NotFound,
                    NftBatchOutcome::Aborted,
                ),
                ("output", NetErrorCode::Internal, NftBatchOutcome::Aborted),
            ],
            ..Fake::default()
        };
        let e = reclaim_failed_attach_with(&fake, &rules_claim(false, false), &netns_dir())
            .unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpublishPorts);
        assert_eq!(e.code(), NetErrorCode::Internal);
        assert_eq!(
            e.report.leftover,
            vec![
                (port_res(8080), ResourceState::Present),
                (port_res(8081), ResourceState::Present),
            ]
        );
    }

    /// NET-1・REPAIR-5・#3285: 一括削除の確定的な失敗は `Present`、結果不明は `Unknown` の取り残しにする。
    #[test]
    fn net1_3285_reclaim_delete_failure_classification() {
        for (code, outcome, state) in [
            (
                NetErrorCode::Internal,
                NftBatchOutcome::Aborted,
                ResourceState::Present,
            ),
            (
                NetErrorCode::Timeout,
                NftBatchOutcome::Unknown,
                ResourceState::Unknown,
            ),
        ] {
            let fake = Fake {
                rules_err: Some((code, outcome)),
                ..Fake::default()
            };
            let e = reclaim_failed_attach_with(&fake, &rules_claim(false, false), &netns_dir())
                .unwrap_err();
            assert_eq!(e.step, DeleteStep::UnpublishPorts);
            assert_eq!(
                e.report.leftover,
                vec![(port_res(8080), state), (port_res(8081), state)]
            );
        }
    }

    /// NET-1・#3285: ルールの回収は veth より前に行い、失敗しても veth と pin の回収は続ける。pin の識別子が
    /// 無く早期に戻る請求書でも、ルールの回収は先に済んでいる。
    #[test]
    fn net1_3285_reclaim_rules_precede_veth_and_do_not_block_it() {
        let fake = Fake {
            rules_err: Some((NetErrorCode::Internal, NftBatchOutcome::Aborted)),
            ..Fake::default()
        };
        let claim = rules_claim(true, true).with_pin_for_test(None);
        let e = reclaim_failed_attach_with(&fake, &claim, &netns_dir()).unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpublishPorts);
        let calls = fake.calls();
        assert!(calls[0].starts_with("table_info"), "{calls:?}");
        assert!(calls[1].starts_with("delete_rules"), "{calls:?}");
        assert!(
            calls.iter().any(|c| c.starts_with("link_attachment")),
            "{calls:?}"
        );
        assert!(
            calls.iter().any(|c| c.starts_with("pin_absent")),
            "{calls:?}"
        );
    }

    /// NET-1・#3285: ルールを持たない（v1 の）請求書では、テーブルを照会しない。
    #[test]
    fn net1_3285_reclaim_v1_claim_never_queries_the_table() {
        let fake = Fake::default();
        reclaim_failed_attach_with(&fake, &attach_claim(true, false, false), &netns_dir()).unwrap();
        assert!(!fake.calls().iter().any(|c| c.starts_with("table_info")));
    }

    /// NET-1・#2681: 同じ endpoint・置き場に作り直された新しい pin（識別子が請求書と違う）は、veth が無くても
    /// 旧い請求書では解除されず、取り残しとして保持される。
    #[test]
    fn net1_reclaim_attach_keeps_pin_of_a_newer_generation() {
        let fake = Fake {
            // veth は既に無い（旧接続の回収後）。現在の pin は新しい世代のもの。
            absent_veths: vec![host_of("c1").as_str().to_owned()],
            pin_now: Some(PinIdentity {
                dev: 1,
                ino: 2,
                serial: 99,
            }),
            ..Default::default()
        };
        let e = reclaim_failed_attach_with(&fake, &attach_claim(false, true, false), &netns_dir())
            .unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpinNetns);
        assert_eq!(e.error.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Netns(pin("c1")), ResourceState::Present)]
        );
        assert!(e.report.removed.is_empty());
    }

    /// NET-1・REPAIR-3・#2681: netns のみの請求書でも、同じ endpoint の host veth が（同世代でも）残っていれば
    /// pin を外さず、成功も返さない（請求書を消費させない）。
    #[test]
    fn net1_reclaim_attach_netns_only_keeps_pin_while_veth_remains() {
        let fake = Fake::default();
        let e = reclaim_failed_attach_with(&fake, &attach_claim(false, true, false), &netns_dir())
            .unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpinNetns);
        assert_eq!(e.error.code(), NetErrorCode::FailedPrecondition);
        assert!(!fake.calls().iter().any(|c| c.starts_with("unpin_path")));
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
        assert!(e.report.removed.is_empty());
    }

    /// NET-1・#2681: pin の識別子を控えていない請求書では、pin が残っていれば触れず拒否する。
    #[test]
    fn net1_reclaim_attach_without_pin_identity_leaves_pin() {
        let fake = Fake {
            absent_veths: vec![host_of("c1").as_str().to_owned()],
            pins_present: vec![pin("c1")],
            ..Default::default()
        };
        let claim = attach_claim(false, true, false).with_pin_for_test(None);
        let e = reclaim_failed_attach_with(&fake, &claim, &netns_dir()).unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpinNetns);
        assert!(!fake.calls().iter().any(|c| c.starts_with("unpin_path")));
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Netns(pin("c1")), ResourceState::Unknown)]
        );
    }

    /// NET-1・SEC-1・#6059: 識別子の無い請求書は置き場も控えていないので、pin が見つからなくても回収済みとしない。
    #[test]
    fn net1_6059_reclaim_attach_without_pin_identity_is_refused_when_pin_absent() {
        let fake = Fake {
            absent_veths: vec![host_of("c1").as_str().to_owned()],
            ..Default::default()
        };
        let claim = attach_claim(false, true, false).with_pin_for_test(None);
        let e = reclaim_failed_attach_with(&fake, &claim, &netns_dir()).unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpinNetns);
        assert_eq!(e.error.code(), NetErrorCode::FailedPrecondition);
        assert_eq!(e.error.message(), UNPROVEN_PIN_DIR);
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Netns(pin("c1")), ResourceState::Unknown)]
        );
        assert!(!fake.calls().iter().any(|c| c.starts_with("unpin_path")));
    }

    /// NET-1・SEC-1・#6059: 置き場が違えば pin だけを断り、独立した veth の回収は進める。再起動の後（v4）は、設定の
    /// 置き場に同名の pin が無いときだけ回収済みとする。
    #[test]
    fn net1_6059_reclaim_attach_in_another_directory() {
        let v3 = attach_claim(true, true, false).with_pin_dir_for_test(DIR_ID);
        let v4 = v3.to_record().replace(" v3\n", " v4\n")
            + "boot-id=00000000-0000-4000-8000-000000000001\n";
        let v4 = FailedAttachClaim::from_record(&v4).unwrap();
        for (what, claim, rebooted, present, ok) in [
            ("no boot id", &v3, true, false, false),
            ("same boot", &v4, false, false, false),
            ("rebooted", &v4, true, false, true),
            ("rebooted, pin present", &v4, true, true, false),
        ] {
            let fake = Fake {
                dir_id_now: Some((8, 10)),
                rebooted,
                pins_present: present.then(|| pin("c1")).into_iter().collect(),
                ..Default::default()
            };
            let veth = DeleteResource::Veth(host_of("c1"));
            let netns = DeleteResource::Netns(pin("c1"));
            match reclaim_failed_attach_with(&fake, claim, &netns_dir()) {
                Ok(report) => {
                    assert!(ok, "{what}");
                    assert_eq!(report.removed, vec![veth, netns], "{what}");
                }
                Err(e) => {
                    assert!(!ok, "{what}");
                    assert_eq!(e.error.code(), NetErrorCode::FailedPrecondition, "{what}");
                    assert_eq!(e.report.removed, vec![veth], "{what}");
                    assert_eq!(e.report.leftover[0].0, netns, "{what}");
                }
            }
        }
    }

    /// NET-1・#2681: 不存在を確認できない（置き場の検査失敗）なら回収済みとせず拒否する。
    #[test]
    fn net1_reclaim_attach_without_pin_identity_unverifiable_is_refused() {
        let fake = Fake {
            pin_check_err: true,
            ..Default::default()
        };
        let claim = attach_claim(false, true, false).with_pin_for_test(None);
        let e = reclaim_failed_attach_with(&fake, &claim, &netns_dir()).unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpinNetns);
        assert_eq!(e.error.code(), NetErrorCode::Internal);
    }

    /// NET-1・#2681: 別名と master が一致する veth は、照会で得た ifindex で消え、pin はパス指定で外れる。
    #[test]
    fn net1_reclaim_attach_removes_owned_veth_and_pin() {
        let fake = Fake::default();
        let net = created();
        let dir = netns_dir();
        let report =
            reclaim_failed_attach_with(&fake, &attach_claim(true, true, true), &dir).unwrap();
        assert_eq!(
            fake.calls(),
            vec![
                format!("link_attachment {}", host_of("c1").as_str()),
                format!("owned_bridge_index {}", net.bridge.as_str()),
                "delete_link 21".to_owned(),
                format!("unpin_path {}", pin("c1").display()),
            ]
        );
        assert_eq!(
            report.removed,
            vec![
                DeleteResource::Veth(host_of("c1")),
                DeleteResource::Netns(pin("c1"))
            ]
        );
        assert!(report.leftover.is_empty());
    }

    /// NET-1・#2681: veth が既に無ければ回収済みとして成功し、削除は呼ばない（冪等）。
    #[test]
    fn net1_reclaim_attach_gone_veth_is_idempotent() {
        let fake = Fake {
            absent_veths: vec![host_of("c1").as_str().to_owned()],
            ..Default::default()
        };
        let report =
            reclaim_failed_attach_with(&fake, &attach_claim(true, false, false), &netns_dir())
                .unwrap();
        assert_eq!(report.removed, vec![DeleteResource::Veth(host_of("c1"))]);
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
    }

    /// NET-1: 別名の不一致・master の不一致・bridge 無しは Unknown で、削除しない。
    /// エラーコードも照合する（NET-1・REPAIR-12）。bridge の不存在（`NotFound`）は
    /// そのまま運ばれ、所有の不一致は `FailedPrecondition` になる（ERR-1: 最初の原因を保つ）。
    #[test]
    fn net1_reclaim_attach_refuses_unproven_veth() {
        let cases = [
            (
                Fake {
                    veth_alias: Some(Some("forged".to_owned())),
                    ..Default::default()
                },
                NetErrorCode::FailedPrecondition,
            ),
            (
                Fake {
                    veth_alias: Some(None),
                    ..Default::default()
                },
                NetErrorCode::FailedPrecondition,
            ),
            (
                Fake {
                    veth_master: Some(Some(8)),
                    ..Default::default()
                },
                NetErrorCode::FailedPrecondition,
            ),
            (
                Fake {
                    veth_master: Some(None),
                    ..Default::default()
                },
                NetErrorCode::FailedPrecondition,
            ),
            (
                Fake {
                    bridge_lookup_err: Some(NetErrorCode::NotFound),
                    ..Default::default()
                },
                NetErrorCode::NotFound,
            ),
        ];
        for (i, (fake, want)) in cases.into_iter().enumerate() {
            let e =
                reclaim_failed_attach_with(&fake, &attach_claim(true, false, false), &netns_dir())
                    .unwrap_err();
            assert_eq!(e.step, DeleteStep::DeleteVeth, "case {i}");
            assert_eq!(e.code(), want, "case {i}");
            assert!(e.report.removed.is_empty(), "case {i}");
            assert_eq!(
                e.report.leftover,
                vec![(DeleteResource::Veth(host_of("c1")), ResourceState::Unknown)],
                "case {i}"
            );
            assert!(
                !fake.calls().iter().any(|c| c.starts_with("delete_link")),
                "case {i}"
            );
        }
    }

    /// attach の回収で bridge の照会が復号の失敗（重複 `IFLA_IFALIAS` 等。#3309）の `DataLoss` になる場合の
    /// 期待される呼び出し列。bridge の照会は veth の所有証明の中だけで行うため 2 件で止まり、削除へ進まない。
    fn dataloss_probe_calls() -> Vec<String> {
        vec![
            format!("link_attachment {}", host_of("c1").as_str()),
            format!("owned_bridge_index {}", created().bridge.as_str()),
        ]
    }

    /// NET-1・REPAIR-4・REPAIR-12: attach の回収で bridge の照会が `DataLoss` になっても、
    /// `NotFound`（bridge 無し）と混同せず、所有未証明の veth を `Unknown` で取り残して消さない。
    /// この経路では bridge の `NotFound` も `Unknown` になるため、区別はエラーコードの照合で固定する。
    /// attach の回収の bridge 照会は veth の所有証明の中で行うので、失敗した手順は `DeleteVeth`。
    #[test]
    fn net1_3510_reclaim_attach_bridge_lookup_dataloss_keeps_veth() {
        let fake = Fake {
            bridge_lookup_err: Some(NetErrorCode::DataLoss),
            ..Default::default()
        };
        let e = reclaim_failed_attach_with(&fake, &attach_claim(true, false, false), &netns_dir())
            .unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteVeth);
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert!(e.report.removed.is_empty());
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Veth(host_of("c1")), ResourceState::Unknown)]
        );
        assert_eq!(fake.calls(), dataloss_probe_calls());

        // 対照: NotFound でも取り残しは同じ Unknown だが、コードは NotFound のまま運ばれ DataLoss と区別できる。
        let nf = Fake {
            bridge_lookup_err: Some(NetErrorCode::NotFound),
            ..Default::default()
        };
        let e = reclaim_failed_attach_with(&nf, &attach_claim(true, false, false), &netns_dir())
            .unwrap_err();
        assert_eq!(e.code(), NetErrorCode::NotFound);
        assert_eq!(nf.calls(), dataloss_probe_calls());
    }

    /// NET-1・REPAIR-4・REPAIR-12・#3510: bridge の照会が `DataLoss` のとき、veth・netns の pin・IPAM のいずれにも
    /// 触れない。最初のエラー（DataLoss・DeleteVeth）は後続の pin 側の前提違反で上書きされない（ERR-1）。
    /// 本関数は IPAM を受け取らず、アドレス・ポート予約の quarantine は請求書に残って `delete_network` が解放する。
    #[test]
    fn net1_3510_reclaim_attach_bridge_lookup_dataloss_touches_nothing() {
        let fake = Fake {
            bridge_lookup_err: Some(NetErrorCode::DataLoss),
            ..Default::default()
        };
        let claim = attach_claim(true, true, true);
        let e = reclaim_failed_attach_with(&fake, &claim, &netns_dir()).unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteVeth);
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert!(e.report.removed.is_empty());
        assert_eq!(
            e.report.leftover,
            vec![
                (DeleteResource::Veth(host_of("c1")), ResourceState::Unknown),
                (DeleteResource::Netns(pin("c1")), ResourceState::Unknown),
            ]
        );
        // カーネル操作は照会 2 件だけ（delete_link・unpin_path・pin_absent を呼ばない）。
        assert_eq!(fake.calls(), dataloss_probe_calls());
        assert!(!e.report.leftover.iter().any(|(r, _)| matches!(
            r,
            DeleteResource::Address(..) | DeleteResource::PortReservation(..)
        )));
        assert!(claim.quarantine_only().is_some());
    }

    /// NET-1・REPAIR-4・REPAIR-12・#3510: DNAT ルールの回収は bridge の照会と独立で、照会が `DataLoss` でも
    /// ルールは消え、veth だけが `Unknown` で残る。
    #[test]
    fn net1_3510_reclaim_attach_bridge_lookup_dataloss_rules_still_reclaimed() {
        let fake = Fake {
            bridge_lookup_err: Some(NetErrorCode::DataLoss),
            ..Default::default()
        };
        let e =
            reclaim_failed_attach_with(&fake, &rules_claim(true, false), &netns_dir()).unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteVeth);
        assert_eq!(e.code(), NetErrorCode::DataLoss);
        assert_eq!(e.report.removed, vec![port_res(8080), port_res(8081)]);
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Veth(host_of("c1")), ResourceState::Unknown)]
        );
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
    }

    /// NET-1・#2681: トークンが別ネットワークのものなら、ops を呼ばずに Validate で拒否する。
    #[test]
    fn net1_reclaim_attach_rejects_foreign_token_before_io() {
        let fake = Fake::default();
        let claim = FailedAttachClaim::for_test(
            NetworkName::new("web").unwrap(),
            eid("c1"),
            "fandhe-net:other:1:2:3",
            GEN,
            true,
            true,
            false,
        );
        let e = reclaim_failed_attach_with(&fake, &claim, &netns_dir()).unwrap_err();
        assert_eq!(e.step, DeleteStep::Validate);
        assert_eq!(e.code(), NetErrorCode::FailedPrecondition);
        assert!(fake.calls().is_empty());
    }

    /// 故障注入（attach_fault）が作る請求書の記録を復号する。記録の文字列は attach 側の試験が実際の
    /// 失敗から作った請求書と一致することを照合済み（`attach_tests::net1_attach_fault_leftover_matrix`）。
    fn injected_claim(veth: bool, netns: bool, quarantine: bool) -> FailedAttachClaim {
        let record = super::super::attach_fault::expected_record("c1", veth, netns, quarantine);
        FailedAttachClaim::from_record(&record).unwrap()
    }

    /// NET-1・REPAIR-3・#2971: 所有トークンを刻む前（`SetOwnerToken` の失敗）に巻き戻しも失敗して残った veth は、
    /// 別名が無く所有を証明できないため消さず、`DeleteVeth` の `Unknown` で取り残す（fail-closed）。
    /// 別名の有無は実カーネルの `network_attach_privileged` の S4 で裏付ける。
    #[test]
    fn net1_reclaim_injected_set_owner_token_veth_without_alias_is_kept() {
        let fake = Fake {
            veth_alias: Some(None),
            ..Default::default()
        };
        let e =
            reclaim_failed_attach_with(&fake, &injected_claim(true, false, false), &netns_dir())
                .unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteVeth);
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Veth(host_of("c1")), ResourceState::Unknown)]
        );
        assert!(e.report.removed.is_empty());
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
    }

    /// NET-1・REPAIR-3・#2971: `SetMaster` の失敗後に残った veth は、別名はあるが bridge に繋がっていないため
    /// 所有を証明できず、消さずに取り残す。
    #[test]
    fn net1_reclaim_injected_set_master_veth_without_master_is_kept() {
        let fake = Fake {
            veth_master: Some(None),
            ..Default::default()
        };
        let e =
            reclaim_failed_attach_with(&fake, &injected_claim(true, false, false), &netns_dir())
                .unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteVeth);
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Veth(host_of("c1")), ResourceState::Unknown)]
        );
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
    }

    /// NET-1・REPAIR-3・#2971: `SetUp` の失敗後に veth と pin の両方が残った請求書（pin の識別子なし）は、
    /// 所有を証明できる veth だけを消す。pin は、実在しても見つからなくても `UnpinNetns` の `Unknown` で取り残す。
    #[test]
    fn net1_reclaim_injected_set_up_veth_and_pin() {
        let claim = injected_claim(true, true, false);
        for pins_present in [vec![], vec![pin("c1")]] {
            let fake = Fake {
                pins_present,
                ..Default::default()
            };
            let e = reclaim_failed_attach_with(&fake, &claim, &netns_dir()).unwrap_err();
            assert_eq!(e.step, DeleteStep::UnpinNetns);
            assert_eq!(e.report.removed, vec![DeleteResource::Veth(host_of("c1"))]);
            assert_eq!(
                e.report.leftover,
                vec![(DeleteResource::Netns(pin("c1")), ResourceState::Unknown)]
            );
            assert!(!fake.calls().iter().any(|c| c.starts_with("unpin_path")));
        }
    }

    /// NET-1・REPAIR-3・#2971: `AddAddress` の失敗後（quarantine つき）は veth と pin だけを回収し、プロセス内の
    /// 保持（アドレス・予約）には触れない。quarantine は `quarantine_only` の請求書で `delete_network` の解放を待つ。
    #[test]
    fn net1_reclaim_injected_add_address_keeps_quarantine() {
        let claim = injected_claim(true, true, true)
            .with_pin_for_test(Some(crate::network::attach_claim::TEST_PIN));
        assert!(claim.quarantine_only().is_some());
        let report = reclaim_failed_attach_with(&Fake::default(), &claim, &netns_dir()).unwrap();
        assert_eq!(
            report.removed,
            vec![
                DeleteResource::Veth(host_of("c1")),
                DeleteResource::Netns(pin("c1"))
            ]
        );
        assert!(report.leftover.is_empty());
    }

    /// NET-1・REPAIR-3・#3040: 事前作成 netns の経路の失敗が作る請求書（`netns=0`・`pin=-`）は、呼び出し側が
    /// 持つ pin が実在していても触れない。回収は veth だけを消し、pin の確認・unpin の呼び出しを一切しない
    /// （pin の解放は呼び出し側の `release_container_netns` の責務。fail-closed）。quarantine つきでも同じ。
    #[test]
    fn net1_reclaim_injected_prepared_claim_keeps_caller_pin() {
        for quarantine in [false, true] {
            let fake = Fake {
                pins_present: vec![pin("c1")],
                ..Default::default()
            };
            let report = reclaim_failed_attach_with(
                &fake,
                &injected_claim(true, false, quarantine),
                &netns_dir(),
            )
            .unwrap();
            assert_eq!(
                report.removed,
                vec![DeleteResource::Veth(host_of("c1"))],
                "quarantine={quarantine}"
            );
            assert!(report.leftover.is_empty());
            let calls = fake.calls();
            assert!(
                !calls
                    .iter()
                    .any(|c| c.starts_with("unpin") || c.starts_with("pin_")),
                "{calls:?}"
            );
        }
    }

    /// NET-1・#2681: pin の解除に失敗したら Netns の取り残しで、veth の回収は続ける。最初のエラーを保持する。
    #[test]
    fn net1_reclaim_attach_unpin_failure_is_leftover() {
        let fake = Fake {
            unpin_path_err: Some(NetErrorCode::FailedPrecondition),
            ..Default::default()
        };
        let e = reclaim_failed_attach_with(&fake, &attach_claim(true, true, false), &netns_dir())
            .unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpinNetns);
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Netns(pin("c1")), ResourceState::Present)]
        );
        assert_eq!(e.report.removed, vec![DeleteResource::Veth(host_of("c1"))]);

        let fake = Fake {
            unpin_path_err: Some(NetErrorCode::Timeout),
            ..Default::default()
        };
        let e = reclaim_failed_attach_with(&fake, &attach_claim(false, true, false), &netns_dir())
            .unwrap_err();
        assert_eq!(
            e.report.leftover,
            vec![(DeleteResource::Netns(pin("c1")), ResourceState::Unknown)]
        );
    }

    /// NET-1・#2681: quarantine だけの請求書は、カーネルに触れずに成功する。
    #[test]
    fn net1_reclaim_attach_quarantine_only_touches_nothing() {
        let fake = Fake::default();
        let report =
            reclaim_failed_attach_with(&fake, &attach_claim(false, false, true), &netns_dir())
                .unwrap();
        assert!(fake.calls().is_empty());
        assert_eq!(report, NetworkDeleteReport::default());
    }

    /// NET-1・#2681: 回収 → 同じ endpoint の再接続 → 古い請求書での回収で、新しい接続の veth は消えない。
    /// 再接続した veth の別名は別の世代のトークンになるため、古い請求書では所有を証明できない。
    #[test]
    fn net1_reclaim_attach_stale_claim_keeps_reconnected_veth() {
        // fake の veth は現在の世代（GEN）のトークンを持つ。請求書は古い接続（OLD_GEN）のもの。
        let fake = Fake::default();
        let stale = FailedAttachClaim::for_test(
            NetworkName::new("web").unwrap(),
            eid("c1"),
            TOKEN,
            OLD_GEN,
            true,
            true,
            false,
        );
        let e = reclaim_failed_attach_with(&fake, &stale, &netns_dir()).unwrap_err();
        assert_eq!(e.step, DeleteStep::DeleteVeth);
        assert!(!fake.calls().iter().any(|c| c.starts_with("delete_link")));
        assert_eq!(
            e.report.leftover.first(),
            Some(&(DeleteResource::Veth(host_of("c1")), ResourceState::Unknown))
        );
        // 世代が合わない請求書は、同じ endpoint の新しい pin も外さない（fail-closed）。
        assert!(!fake.calls().iter().any(|c| c.starts_with("unpin_path")));
        assert_eq!(
            e.report.leftover.last(),
            Some(&(DeleteResource::Netns(pin("c1")), ResourceState::Unknown))
        );
        // netns のみの請求書でも、他の世代の veth が居れば pin を外さない。
        let fake = Fake::default();
        let stale_netns = FailedAttachClaim::for_test(
            NetworkName::new("web").unwrap(),
            eid("c1"),
            TOKEN,
            OLD_GEN,
            false,
            true,
            false,
        );
        let e = reclaim_failed_attach_with(&fake, &stale_netns, &netns_dir()).unwrap_err();
        assert_eq!(e.step, DeleteStep::UnpinNetns);
        assert!(!fake.calls().iter().any(|c| c.starts_with("unpin_path")));
        // 同じ世代の請求書なら消える（対照）。
        let fake = Fake::default();
        reclaim_failed_attach_with(&fake, &attach_claim(true, false, false), &netns_dir()).unwrap();
        assert!(fake.calls().iter().any(|c| c.starts_with("delete_link")));
    }

    /// NET-1・#2681: `delete_network` は、世代の形式が正しくない `host_token` を持つ記録を拒否する。
    #[test]
    fn net1_host_token_requires_generation_form() {
        let ep = eid("c1");
        assert!(host_token_is_for(TOKEN, &ep, &token_of("c1")));
        for bad in [
            format!("{TOKEN}/ep/c1"),
            format!("{TOKEN}/ep/c1/g/"),
            format!("{TOKEN}/ep/c1/g/ZZ"),
            format!("{TOKEN}/ep/c1/g/{GEN}0"),
            format!("{TOKEN}/ep/c2/g/{GEN}"),
        ] {
            assert!(!host_token_is_for(TOKEN, &ep, &bad), "{bad}");
        }
    }

    mod detach_tests;
    mod member_after_reboot_tests;
    mod member_detach_tests;
    mod renamed_bridge_tests;
    mod renamed_veth_tests;
    mod source_guard_tests;
}

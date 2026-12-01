//! バックエンド plugin へ転送するランタイム操作の要求・応答 DTO（#4662・#2232 の W1・PLUG-1・PLUG-2・REPAIR-2）。
//!
//! core 側 proxy（`ContainerRuntime` を plugin へ転送する側。docs/design/plugin-backend-wiring.md 4.3 の案 A）と
//! plugin バイナリの双方が、[`ControlMessage`](crate::message::ControlMessage) の本体 `T` に
//! [`RuntimeRequest`]・[`RuntimeResponse`] を載せて使う。版 1 の暫定本体（`Vec<String>`）を置き換えるため
//! [`PROTOCOL_VERSION`](crate::frame::PROTOCOL_VERSION) を 2 に上げた。plugin-macos・-windows・-microvm は
//! 切り替えまで（W7）版 2 のヘッダのまま `Vec<String>` を使う。取り違えは本体の形の違いで復号が落ちる（fail-closed）。
//!
//! # ワイヤー形（externally tagged・snake_case・未知フィールドは拒否）
//!
//! ```text
//! {"create":{"id":"web","bundle":"/b","annotations":{"k":"v"},"instance":7}}
//! {"kill":{"id":"web","signal":9,"target":"all_processes"}}
//! {"kill":{"id":"web","signal":15,"target":"init","stop_intent":true}}
//! "ping"
//! {"status":{"id":"web","state":"running","pid":42,"exit_code":null,"instance":7}}
//! ```
//!
//! # 信頼境界・上限（SEC-1・REPAIR-2）
//!
//! - 値の範囲は newtype（[`RuntimeId`]・[`RuntimeBundle`]・[`RuntimeAnnotations`]・[`RuntimeSignal`]・
//!   [`StopGraceMillis`]）が復号時に検証し、壊れた値を表現させない。上限は core の型
//!   （`ContainerId`・`Annotations`・`Signal`・`StopRequest` の猶予）と同じ値を写す（core はこの crate から
//!   参照できない向きのため値で揃える。ずれたら core の proxy の変換で `InvalidArgument` になる。#4664）
//! - [`RuntimeRequest`]・[`RuntimeResponse`] 経由で復号した本体の struct は JSON オブジェクトだけを受ける
//!   （serde の derive は配列形も受けるため `map_only` を通す。本体の struct を直接復号しない）
//! - `Option` の欄も省略を許さず、値か `null` を必須にする（`instance` が欄ごと落ちた応答を黙って受けない。契約 16）。
//!   例外は [`KillBody::stop_intent`] で、省略を偽とする（意図なしの kill のワイヤー形を変えないため。#4692）
//! - 検証エラーの文言は固定の英語で入力値を含めない。`decode_message` は分類と位置しか外へ出さない
//!
//! # 範囲外（REPAIR-3）
//!
//! - 状態と `pid`・`exit_code` の組み合わせ（created・running だけが pid を持つ等）の検査と、core の型との
//!   相互変換・エラーコードの写像は core の `plugin_backend` が行う（#4663・#4664）
//! - `StartRequest` の CRI 専用の欄（stdin・log_path・pod_shm・pid_target）は運ばない（CRI は Linux 専用で
//!   plugin 境界を通らない。CRI-5）
//! - `StatusBody` は core の `ContainerStatus` の `termination`・`exited_at` を運ばない（設計 4.3 どおり。足すなら版 3）
//! - stop の猶予は 24 時間まで受ける。1 往復の期限（設計 4.5・既定 10 秒）との関係は扱わない。core の
//!   proxy は stop を送らず、kill と state の往復に分ける（W9・#4692）

use std::collections::BTreeMap;
use std::fmt;
use std::num::{NonZeroU8, NonZeroU32};

use serde::de::{self, MapAccess, Visitor, value::MapAccessDeserializer};
use serde::{Deserialize, Deserializer, Serialize};

use crate::error::{PluginError, PluginErrorCode};

/// コンテナ ID の最大バイト数（core の `ContainerId` と同じ）。
pub const RUNTIME_ID_MAX_BYTES: usize = 255;
/// bundle パスの最大バイト数（core の state.json の bundle 上限と同じ）。
pub const RUNTIME_BUNDLE_MAX_BYTES: usize = 4096;
/// annotations の件数上限（core の `ANNOTATIONS_MAX_ENTRIES` と同じ）。
pub const RUNTIME_ANNOTATIONS_MAX_ENTRIES: usize = 64;
/// annotations のキー 1 件の最大バイト数（core の `ANNOTATION_MAX_KEY_BYTES` と同じ）。
pub const RUNTIME_ANNOTATION_KEY_MAX_BYTES: usize = 255;
/// annotations の全キー・値の合計最大バイト数（core の `ANNOTATIONS_MAX_TOTAL_BYTES` と同じ）。
pub const RUNTIME_ANNOTATIONS_MAX_TOTAL_BYTES: usize = 4096;
/// stop の猶予の上限（ミリ秒。core の `STOP_GRACE_MAX` の 24 時間と同じ）。
pub const RUNTIME_STOP_GRACE_MAX_MS: u64 = 24 * 60 * 60 * 1000;
/// シグナル番号の上限（core の `Signal` と同じ 1..=64）。
pub const RUNTIME_SIGNAL_MAX: u8 = 64;

fn invalid(message: &'static str) -> PluginError {
    PluginError::new(PluginErrorCode::InvalidArgument, message)
}

/// コンテナ ID。空・`.`・`..` を拒み、[`RUNTIME_ID_MAX_BYTES`] 以下の `[A-Za-z0-9._-]` に限る。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RuntimeId(String);

impl RuntimeId {
    /// 検証して作る。違反は `InvalidArgument`。
    pub fn new(id: impl Into<String>) -> Result<Self, PluginError> {
        let id = id.into();
        if id.is_empty() || id == "." || id == ".." {
            return Err(invalid("container id is empty or a dot path"));
        }
        if id.len() > RUNTIME_ID_MAX_BYTES {
            return Err(invalid("container id is too long"));
        }
        if !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(invalid("container id has an invalid character"));
        }
        Ok(Self(id))
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RuntimeId {
    type Error = PluginError;
    fn try_from(s: String) -> Result<Self, PluginError> {
        Self::new(s)
    }
}

impl From<RuntimeId> for String {
    fn from(v: RuntimeId) -> String {
        v.0
    }
}

/// bundle の絶対パス。`/` で始まり、NUL を含まず、[`RUNTIME_BUNDLE_MAX_BYTES`] 以下。
///
/// パスは文字列で運ぶ（plugin はゲスト側の位置へ写すため、ホストの `PathBuf` の OS 差を持ち込まない）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RuntimeBundle(String);

impl RuntimeBundle {
    /// 検証して作る。違反は `InvalidArgument`。
    pub fn new(path: impl Into<String>) -> Result<Self, PluginError> {
        let path = path.into();
        if !path.starts_with('/') || path.contains('\0') {
            return Err(invalid(
                "bundle path must be absolute and must not contain NUL",
            ));
        }
        if path.len() > RUNTIME_BUNDLE_MAX_BYTES {
            return Err(invalid("bundle path is too long"));
        }
        Ok(Self(path))
    }

    /// 文字列として返す。
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for RuntimeBundle {
    type Error = PluginError;
    fn try_from(s: String) -> Result<Self, PluginError> {
        Self::new(s)
    }
}

impl From<RuntimeBundle> for String {
    fn from(v: RuntimeBundle) -> String {
        v.0
    }
}

/// create が運ぶ annotations（ユーザー label と作成世代 `io.fandhe.container.options-generation` を含む。SUP-12）。
///
/// 規則は core の `Annotations::new` と同じ（キーは空でなく `=`・NUL・制御文字を含まず、値は NUL を含まない）。
/// 復号では重複キーを拒否し、件数・合計長を 1 件ごとに確かめてから入れる。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RuntimeAnnotations(BTreeMap<String, String>);

impl RuntimeAnnotations {
    /// (key, value) の列から作る。重複キー・規則違反・上限超過は `InvalidArgument`。
    pub fn new(entries: impl IntoIterator<Item = (String, String)>) -> Result<Self, PluginError> {
        let mut out = Self::default();
        let mut total = 0usize;
        for (k, v) in entries {
            out.insert(k, v, &mut total)?;
        }
        Ok(out)
    }

    fn insert(&mut self, key: String, value: String, total: &mut usize) -> Result<(), PluginError> {
        if key.is_empty() || key.contains(['=', '\0']) || key.chars().any(char::is_control) {
            return Err(invalid("annotation key is invalid"));
        }
        if key.len() > RUNTIME_ANNOTATION_KEY_MAX_BYTES {
            return Err(invalid("annotation key is too long"));
        }
        if value.contains('\0') {
            return Err(invalid("annotation value must not contain NUL"));
        }
        if self.0.contains_key(&key) {
            return Err(invalid("duplicate annotation key"));
        }
        if self.0.len() >= RUNTIME_ANNOTATIONS_MAX_ENTRIES {
            return Err(invalid("too many annotations"));
        }
        let next = total
            .checked_add(key.len())
            .and_then(|t| t.checked_add(value.len()))
            .filter(|t| *t <= RUNTIME_ANNOTATIONS_MAX_TOTAL_BYTES)
            .ok_or_else(|| invalid("annotations are too large"))?;
        *total = next;
        self.0.insert(key, value);
        Ok(())
    }

    /// 指定キーの値。
    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    /// キー昇順の (key, value) 列。
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

impl<'de> Deserialize<'de> for RuntimeAnnotations {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RuntimeAnnotations;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object of string annotations")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Self::Value, A::Error> {
                let mut out = RuntimeAnnotations::default();
                let mut total = 0usize;
                while let Some((k, v)) = m.next_entry::<String, String>()? {
                    out.insert(k, v, &mut total).map_err(de::Error::custom)?;
                }
                Ok(out)
            }
        }
        d.deserialize_map(V)
    }
}

/// シグナル番号（1..=[`RUNTIME_SIGNAL_MAX`]。core の `StopRequest::signal()`・`KillRequest::signal()` を運ぶ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u8", into = "u8")]
pub struct RuntimeSignal(NonZeroU8);

impl RuntimeSignal {
    /// 検証して作る。0 と上限超過は `InvalidArgument`。
    pub fn new(n: u8) -> Result<Self, PluginError> {
        NonZeroU8::new(n)
            .filter(|n| n.get() <= RUNTIME_SIGNAL_MAX)
            .map(Self)
            .ok_or_else(|| invalid("signal number is out of range"))
    }

    /// 番号を返す。
    pub fn get(self) -> u8 {
        self.0.get()
    }
}

impl TryFrom<u8> for RuntimeSignal {
    type Error = PluginError;
    fn try_from(n: u8) -> Result<Self, PluginError> {
        Self::new(n)
    }
}

impl From<RuntimeSignal> for u8 {
    fn from(v: RuntimeSignal) -> u8 {
        v.get()
    }
}

/// stop の猶予（ミリ秒。[`RUNTIME_STOP_GRACE_MAX_MS`] 以下）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u64", into = "u64")]
pub struct StopGraceMillis(u64);

impl StopGraceMillis {
    /// 検証して作る。上限超過は `InvalidArgument`。
    pub fn new(ms: u64) -> Result<Self, PluginError> {
        if ms > RUNTIME_STOP_GRACE_MAX_MS {
            return Err(invalid("stop grace period is too long"));
        }
        Ok(Self(ms))
    }

    /// ミリ秒を返す。
    pub fn get(self) -> u64 {
        self.0
    }
}

impl TryFrom<u64> for StopGraceMillis {
    type Error = PluginError;
    fn try_from(ms: u64) -> Result<Self, PluginError> {
        Self::new(ms)
    }
}

impl From<StopGraceMillis> for u64 {
    fn from(v: StopGraceMillis) -> u64 {
        v.0
    }
}

/// 本体の struct を JSON オブジェクトとしてだけ受ける（derive は配列形も受けるため。message.rs と同じ考え方）。
fn map_only<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    struct V<T>(std::marker::PhantomData<T>);
    impl<'de, T: Deserialize<'de>> Visitor<'de> for V<T> {
        type Value = T;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }
        fn visit_map<A: MapAccess<'de>>(self, m: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(m))
        }
    }
    d.deserialize_map(V(std::marker::PhantomData))
}

/// create の本体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBody {
    /// コンテナ ID。
    pub id: RuntimeId,
    /// bundle の絶対パス。
    pub bundle: RuntimeBundle,
    /// label と作成世代。空でも欄は必須。
    pub annotations: RuntimeAnnotations,
    /// インスタンス識別子（state.json の revision。契約 16）。plugin は等値の比較にだけ使う。段階 1 の
    /// core の proxy は `null` を送り、plugin が割り当てた値を status の応答で受けて落とさず返す（#4664）。
    #[serde(deserialize_with = "Option::deserialize")]
    pub instance: Option<u64>,
}

/// ID だけを持つ本体（start・state・deleted）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdBody {
    /// コンテナ ID。
    pub id: RuntimeId,
}

/// kill の送り先（core の `KillTarget`）。`all_processes` は SIGKILL のときだけ意味を持つ（検査は core 側）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeKillTarget {
    /// init だけ。
    Init,
    /// cgroup 内の全プロセス。
    AllProcesses,
}

/// kill の本体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KillBody {
    /// コンテナ ID。
    pub id: RuntimeId,
    /// 送るシグナル。
    pub signal: RuntimeSignal,
    /// 送り先。
    pub target: RuntimeKillTarget,
    /// 停止の意図つきか（core の proxy の stop が分けて送る kill。#4692）。受け手は外からの kill と区別し、
    /// 再起動の方針の対象から外す。欄の省略は偽（意図なし）。偽のときは送らないため、意図なしの kill の
    /// ワイヤー形は欄を足す前と同じ。意図つきの kill は、欄を知らない旧い plugin では未知フィールドとして
    /// 拒否される（fail-closed。黙って意図なしの kill にはならない）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub stop_intent: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// stop の本体（`StopRequest::signal()` と猶予を運ぶ）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StopBody {
    /// コンテナ ID。
    pub id: RuntimeId,
    /// 最初に送るシグナル。
    pub signal: RuntimeSignal,
    /// SIGKILL へ切り替えるまでの猶予。
    pub grace_ms: StopGraceMillis,
}

/// delete の本体。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteBody {
    /// コンテナ ID。
    pub id: RuntimeId,
    /// 稼働中でも消すか。
    pub force: bool,
}

/// コンテナの状態（core の `ContainerState`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeState {
    /// 作成中。
    Creating,
    /// 作成済み。
    Created,
    /// 稼働中。
    Running,
    /// 停止。
    Stopped,
}

/// 状態応答の本体（core の `ContainerStatus`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusBody {
    /// コンテナ ID。
    pub id: RuntimeId,
    /// 状態。
    pub state: RuntimeState,
    /// init の PID（0 は表現しない）。
    #[serde(deserialize_with = "Option::deserialize")]
    pub pid: Option<NonZeroU32>,
    /// 終了コード（stopped のとき）。
    #[serde(deserialize_with = "Option::deserialize")]
    pub exit_code: Option<i32>,
    /// インスタンス識別子（契約 16）。[`CreateBody::instance`] に値があればそれを、`null` なら plugin が
    /// 割り当てた値を返す。
    #[serde(deserialize_with = "Option::deserialize")]
    pub instance: Option<u64>,
}

/// core 側 proxy から plugin への要求（PLUG-1）。
///
/// 版を上げるときに plugin 側の `match` が全操作を扱うよう、`#[non_exhaustive]` は付けない。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeRequest {
    /// create。
    Create(#[serde(deserialize_with = "map_only")] CreateBody),
    /// start。
    Start(#[serde(deserialize_with = "map_only")] IdBody),
    /// kill。
    Kill(#[serde(deserialize_with = "map_only")] KillBody),
    /// stop。
    Stop(#[serde(deserialize_with = "map_only")] StopBody),
    /// delete。
    Delete(#[serde(deserialize_with = "map_only")] DeleteBody),
    /// state。
    State(#[serde(deserialize_with = "map_only")] IdBody),
    /// 死活確認。
    Ping,
}

/// plugin から core 側 proxy への正常応答（失敗は `ControlMessage::Error`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeResponse {
    /// create・start・kill・stop・state の結果の状態。
    Status(#[serde(deserialize_with = "map_only")] StatusBody),
    /// delete の完了。
    Deleted(#[serde(deserialize_with = "map_only")] IdBody),
    /// ping への応答。
    Pong,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Frame;
    use crate::message::{ControlMessage, MessageId, decode_message, encode_message};
    use serde_json::json;

    const GEN_KEY: &str = "io.fandhe.container.options-generation";

    fn id(s: &str) -> RuntimeId {
        RuntimeId::new(s).unwrap()
    }

    fn create_body() -> CreateBody {
        CreateBody {
            id: id("web-1"),
            bundle: RuntimeBundle::new("/var/lib/b").unwrap(),
            annotations: RuntimeAnnotations::new([
                ("app".to_string(), "front".to_string()),
                (GEN_KEY.to_string(), "3".to_string()),
            ])
            .unwrap(),
            instance: Some(7),
        }
    }

    fn status_body() -> StatusBody {
        StatusBody {
            id: id("web-1"),
            state: RuntimeState::Running,
            pid: NonZeroU32::new(42),
            exit_code: None,
            instance: Some(7),
        }
    }

    fn all_requests() -> Vec<(RuntimeRequest, serde_json::Value)> {
        vec![
            (
                RuntimeRequest::Create(create_body()),
                json!({"create":{"id":"web-1","bundle":"/var/lib/b",
                    "annotations":{"app":"front", GEN_KEY:"3"},"instance":7}}),
            ),
            (
                RuntimeRequest::Start(IdBody { id: id("web-1") }),
                json!({"start":{"id":"web-1"}}),
            ),
            (
                RuntimeRequest::Kill(KillBody {
                    id: id("web-1"),
                    signal: RuntimeSignal::new(9).unwrap(),
                    target: RuntimeKillTarget::AllProcesses,
                    stop_intent: false,
                }),
                json!({"kill":{"id":"web-1","signal":9,"target":"all_processes"}}),
            ),
            (
                RuntimeRequest::Kill(KillBody {
                    id: id("web-1"),
                    signal: RuntimeSignal::new(15).unwrap(),
                    target: RuntimeKillTarget::Init,
                    stop_intent: true,
                }),
                json!({"kill":{"id":"web-1","signal":15,"target":"init","stop_intent":true}}),
            ),
            (
                RuntimeRequest::Stop(StopBody {
                    id: id("web-1"),
                    signal: RuntimeSignal::new(15).unwrap(),
                    grace_ms: StopGraceMillis::new(10_000).unwrap(),
                }),
                json!({"stop":{"id":"web-1","signal":15,"grace_ms":10000}}),
            ),
            (
                RuntimeRequest::Delete(DeleteBody {
                    id: id("web-1"),
                    force: true,
                }),
                json!({"delete":{"id":"web-1","force":true}}),
            ),
            (
                RuntimeRequest::State(IdBody { id: id("web-1") }),
                json!({"state":{"id":"web-1"}}),
            ),
            (RuntimeRequest::Ping, json!("ping")),
        ]
    }

    fn all_responses() -> Vec<(RuntimeResponse, serde_json::Value)> {
        vec![
            (
                RuntimeResponse::Status(status_body()),
                json!({"status":{"id":"web-1","state":"running","pid":42,"exit_code":null,"instance":7}}),
            ),
            (
                RuntimeResponse::Status(StatusBody {
                    id: id("web-1"),
                    state: RuntimeState::Stopped,
                    pid: None,
                    exit_code: Some(137),
                    instance: None,
                }),
                json!({"status":{"id":"web-1","state":"stopped","pid":null,"exit_code":137,"instance":null}}),
            ),
            (
                RuntimeResponse::Deleted(IdBody { id: id("web-1") }),
                json!({"deleted":{"id":"web-1"}}),
            ),
            (RuntimeResponse::Pong, json!("pong")),
        ]
    }

    /// PLUG-2・#4662: 全 variant がワイヤーの JSON と完全一致し、復号で同じ値に戻る。
    #[test]
    fn plug2_4662_all_variants_roundtrip_with_exact_wire() {
        for (req, wire) in all_requests() {
            assert_eq!(serde_json::to_value(&req).unwrap(), wire);
            assert_eq!(serde_json::from_value::<RuntimeRequest>(wire).unwrap(), req);
        }
        for (resp, wire) in all_responses() {
            assert_eq!(serde_json::to_value(&resp).unwrap(), wire);
            assert_eq!(
                serde_json::from_value::<RuntimeResponse>(wire).unwrap(),
                resp
            );
        }
    }

    /// PLUG-2・#4662: エンベロープを通した encode・decode の往復（request・response の全 variant）。
    #[test]
    fn plug2_4662_control_message_roundtrip() {
        for (i, (req, _)) in all_requests().into_iter().enumerate() {
            let msg = ControlMessage::Request {
                id: MessageId::new(i as u64),
                body: req,
            };
            let frame = encode_message(&msg).unwrap();
            assert_eq!(decode_message::<RuntimeRequest>(&frame).unwrap(), msg);
        }
        for (resp, _) in all_responses() {
            let msg = ControlMessage::Response {
                id: MessageId::new(9),
                body: resp,
            };
            let frame = encode_message(&msg).unwrap();
            assert_eq!(decode_message::<RuntimeResponse>(&frame).unwrap(), msg);
        }
    }

    /// PLUG-2・SEC-1: 未知フィールド・未知 variant・配列形の本体・必須欄の欠けを拒否する。
    #[test]
    fn plug2_4662_rejects_unknown_fields_and_array_forms() {
        for bad in [
            json!({"start":{"id":"web-1","extra":1}}),
            json!({"create":{"id":"web-1","bundle":"/b","annotations":{},"instance":null,"label":"x"}}),
            json!({"start":["web-1"]}),
            json!({"create":["web-1","/b",{},7]}),
            json!({"kill":{"id":"web-1","signal":9}}),
            json!({"create":{"id":"c","bundle":"/b","annotations":{}}}),
            json!({"exec":{"id":"web-1"}}),
            json!({"kill":{"id":"web-1","signal":9,"target":"pod"}}),
            json!(["ping"]),
        ] {
            assert!(
                serde_json::from_value::<RuntimeRequest>(bad.clone()).is_err(),
                "{bad}"
            );
        }
        for bad in [
            json!({"status":{"id":"web-1","state":"running","pid":42,"exit_code":null,"instance":7,"x":0}}),
            json!({"status":["web-1","running",42,null,7]}),
            json!({"status":{"id":"web-1","state":"running"}}),
            json!({"status":{"id":"web-1","state":"running","pid":42,"exit_code":null}}),
            json!({"deleted":["web-1"]}),
            json!({"status":{"id":"web-1","state":"paused","pid":null,"exit_code":null,"instance":null}}),
            json!({"status":{"id":"web-1","state":"running","pid":0,"exit_code":null,"instance":null}}),
        ] {
            assert!(
                serde_json::from_value::<RuntimeResponse>(bad.clone()).is_err(),
                "{bad}"
            );
        }
        // エンベロープの body が配列のときも落ちる。
        let frame =
            Frame::new(br#"{"request":{"id":1,"body":["start","web-1"]}}"#.to_vec()).unwrap();
        let e = decode_message::<RuntimeRequest>(&frame).unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
    }

    /// PLUG-2・#4692: 停止の意図の欄の互換。省略は偽、意図なしの kill のワイヤー形は欄を足す前と同じで
    /// 旧い形（欄なし・未知フィールド拒否）でも復号でき、意図つきの kill は旧い形では拒否される（fail-closed）。
    #[test]
    fn plug2_4692_kill_stop_intent_is_backward_compatible() {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct OldKillBody {
            id: RuntimeId,
            signal: RuntimeSignal,
            target: RuntimeKillTarget,
        }
        let plain = json!({"id":"web-1","signal":9,"target":"init"});
        let RuntimeRequest::Kill(k) =
            serde_json::from_value::<RuntimeRequest>(json!({ "kill": plain.clone() })).unwrap()
        else {
            panic!("not a kill request");
        };
        assert!(!k.stop_intent);
        assert_eq!(serde_json::to_value(&k).unwrap(), plain);
        let old: OldKillBody = serde_json::from_value(plain).unwrap();
        assert_eq!(
            (old.id, old.signal, old.target),
            (k.id.clone(), k.signal, k.target)
        );
        let intent = serde_json::to_value(KillBody {
            stop_intent: true,
            ..k
        })
        .unwrap();
        assert_eq!(intent["stop_intent"], json!(true));
        assert!(serde_json::from_value::<OldKillBody>(intent).is_err());
        assert_rejected(
            json!({"kill":{"id":"web-1","signal":9,"target":"init","stop_intent":null}}),
        );
    }

    /// SUP-12・#4662: create の往復でユーザー label と作成世代の 2 キーが残る。
    #[test]
    fn sup12_4662_create_keeps_label_and_generation_annotations() {
        let msg = ControlMessage::Request {
            id: MessageId::new(1),
            body: RuntimeRequest::Create(create_body()),
        };
        let got = decode_message::<RuntimeRequest>(&encode_message(&msg).unwrap()).unwrap();
        let ControlMessage::Request {
            body: RuntimeRequest::Create(c),
            ..
        } = got
        else {
            panic!("not a create request");
        };
        assert_eq!(c.annotations.get("app"), Some("front"));
        assert_eq!(c.annotations.get(GEN_KEY), Some("3"));
        assert_eq!(c.annotations.iter().count(), 2);
    }

    /// 契約 16・#4662: create で渡したインスタンス識別子が state の応答と一致する。
    #[test]
    fn plug1_4662_instance_matches_between_create_and_state() {
        let sent = RuntimeRequest::Create(CreateBody {
            instance: Some(u64::MAX),
            ..create_body()
        });
        let req: RuntimeRequest =
            serde_json::from_slice(&serde_json::to_vec(&sent).unwrap()).unwrap();
        let RuntimeRequest::Create(c) = req else {
            panic!("not a create request");
        };
        let resp = RuntimeResponse::Status(StatusBody {
            instance: c.instance,
            ..status_body()
        });
        let got: RuntimeResponse =
            serde_json::from_slice(&serde_json::to_vec(&resp).unwrap()).unwrap();
        let RuntimeResponse::Status(s) = got else {
            panic!("not a status response");
        };
        assert_eq!(s.instance, Some(u64::MAX));
        assert_eq!(s.instance, c.instance);
    }

    fn create_json(id: &str, bundle: &str, annotations: serde_json::Value) -> serde_json::Value {
        json!({"create":{"id":id,"bundle":bundle,"annotations":annotations,"instance":null}})
    }

    fn assert_rejected(v: serde_json::Value) {
        assert!(serde_json::from_value::<RuntimeRequest>(v).is_err());
    }

    fn assert_accepted(v: serde_json::Value) {
        serde_json::from_value::<RuntimeRequest>(v).unwrap();
    }

    /// REPAIR-2・SEC-1・#4662: 各上限はちょうどを受け、1 超えを拒否する。
    #[test]
    fn repair2_4662_limits_accept_boundary_and_reject_over() {
        // ID: 255 バイトまで。空・ドット・不正文字は拒否。
        let max_id = "a".repeat(RUNTIME_ID_MAX_BYTES);
        assert_accepted(create_json(&max_id, "/b", json!({})));
        assert_rejected(create_json(&format!("{max_id}a"), "/b", json!({})));
        for bad in ["", ".", "..", "a/b", "a b", "あ"] {
            assert_rejected(create_json(bad, "/b", json!({})));
        }
        // bundle: 4096 バイトまでの絶対パス。
        let max_bundle = format!("/{}", "b".repeat(RUNTIME_BUNDLE_MAX_BYTES - 1));
        assert_accepted(create_json("c", &max_bundle, json!({})));
        assert_rejected(create_json("c", &format!("{max_bundle}b"), json!({})));
        assert_rejected(create_json("c", "rel/path", json!({})));
        assert_rejected(create_json("c", "/a\0b", json!({})));
        // annotations: 64 件まで。
        let many = |n: usize| -> serde_json::Value {
            (0..n)
                .map(|i| (format!("k{i}"), json!("")))
                .collect::<serde_json::Map<_, _>>()
                .into()
        };
        assert_accepted(create_json(
            "c",
            "/b",
            many(RUNTIME_ANNOTATIONS_MAX_ENTRIES),
        ));
        assert_rejected(create_json(
            "c",
            "/b",
            many(RUNTIME_ANNOTATIONS_MAX_ENTRIES + 1),
        ));
        // annotations: キー 255 バイトまで。
        let key = "k".repeat(RUNTIME_ANNOTATION_KEY_MAX_BYTES);
        assert_accepted(create_json("c", "/b", json!({ key.clone(): "" })));
        assert_rejected(create_json("c", "/b", json!({ format!("{key}k"): "" })));
        // annotations: 合計 4096 バイトまで。
        let fill = "v".repeat(RUNTIME_ANNOTATIONS_MAX_TOTAL_BYTES - 1);
        assert_accepted(create_json("c", "/b", json!({ "k": fill.clone() })));
        assert_rejected(create_json("c", "/b", json!({ "k": format!("{fill}v") })));
        // annotations: キー・値の規則。
        for bad in [
            json!({"": "v"}),
            json!({"a=b": "v"}),
            json!({"a\nb": "v"}),
            json!({"k": "a\0b"}),
        ] {
            assert_rejected(create_json("c", "/b", bad));
        }
        // シグナル: 1..=64。
        let kill = |n: u64| json!({"kill":{"id":"c","signal":n,"target":"init"}});
        assert_accepted(kill(1));
        assert_accepted(kill(u64::from(RUNTIME_SIGNAL_MAX)));
        assert_rejected(kill(0));
        assert_rejected(kill(u64::from(RUNTIME_SIGNAL_MAX) + 1));
        assert_rejected(kill(256));
        // 猶予: 24 時間まで。
        let stop = |ms: u64| json!({"stop":{"id":"c","signal":15,"grace_ms":ms}});
        assert_accepted(stop(RUNTIME_STOP_GRACE_MAX_MS));
        assert_rejected(stop(RUNTIME_STOP_GRACE_MAX_MS + 1));
    }

    /// SEC-1・#4662: 重複キーの annotations を後勝ちで黙って受けない。
    #[test]
    fn sec1_4662_rejects_duplicate_annotation_keys() {
        let frame = Frame::new(
            br#"{"request":{"id":1,"body":{"create":{"id":"c","bundle":"/b","annotations":{"k":"1","k":"2"},"instance":null}}}}"#
                .to_vec(),
        )
        .unwrap();
        let e = decode_message::<RuntimeRequest>(&frame).unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
    }

    /// SEC-1: 検証エラーの文言に入力値を含めない。
    #[test]
    fn sec1_4662_validation_error_omits_input() {
        let e = RuntimeId::new("secret/value").unwrap_err();
        assert_eq!(e.code(), PluginErrorCode::InvalidArgument);
        assert_eq!(e.message(), "container id has an invalid character");
    }
}

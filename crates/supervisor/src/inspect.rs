//! コンテナ状態の `inspect` 相当の機械可読出力（SUP-11・TASK-168.1・MS-9）。
//!
//! 自動化・AI 自己補修（REPAIR-4）や CLI の `inspect` コマンド（`crates/cli`）から呼ばれ、`state.json` の
//! 1 レコードを 1 個の JSON オブジェクトへ整形する。CLI の `inspect` コマンドがこの出力をそのまま stdout へ書く（2 つ目の整形は持たない）。
//! 出力を機械的にパースして型・値域・キー順・値を検証する結合テストは `tests/inspect_output.rs` に置く（TASK-168.2）。
//!
//! 契約:
//! - 読み取りは core の [`StateStore`] 経由のみで、`state.json` の復号・所有者 / 権限 / symlink / サイズ上限 /
//!   ロック待ち上限（REPAIR-5）の検査は core 側の実装に委ねる。本モジュールは 2 つ目の復号実装・状態型を
//!   持たない（crate-naming.md 決定 6・TASK-157.3・OCI-5）。状態は書き換えない。
//! - キー名は `state.json` と同じ camelCase。spec の `supervisor_pid` / `restart_count` は論理名で、
//!   出力キーは `supervisorPid` / `restartCount` になる。
//! - 値を持たない項目はキーを省略せず `null` を出す（`state.json` は `None` を書かない点との差。項目の
//!   存在を機械照合できるようにするため）。
//! - 出力は 1 個の JSON オブジェクト + 末尾 LF 1 個（1 行。改行は LF 固定）。キー順は固定。
//! - 各キーの意味と `null` の読み方: `idMapping`・`auditCoverage`・`explicitStop`・`exitedAtNanos`・`capabilities`・`rootReadonly` は
//!   それぞれの整形関数・アクセサの doc と `InspectReport::to_json` の doc。いずれも観測専用で推測しない（SEC-5・SEC-4・CLI-1）。
//! - `supervisorPid`・`pid` は記録値でありシグナル送信先・権限判断に使わない（SUP-5・SUP-8）。
//! - Linux 以外では core が `Unimplemented` を返し、そのまま伝播する（CLI-1）。
//! - `state <id>`（CLI-1・SUP-11・TASK-79 追補）は同じ [`InspectReport`] を OCI Runtime Spec の state の項目へ寄せた
//!   [`InspectReport::to_oci_state_json`] で出す（キー・`pid`・`annotations` の扱いは同関数の doc）。macOS の VM 保持役の
//!   経路は記録を持たないため、中継で得た状態を [`relayed_oci_state_json`] で同じ形に寄せる（#2281・MAC-4）。
//! - 出力は有界: ID 255 バイト・bundle / cgroupScope 各 4096 バイト以下（core が検証）、
//!   エスケープで最大 6 倍。untrusted 値（bundle・cgroupScope）は必ずエスケープする。

use std::fmt::Write as _;
use std::io;
use std::num::NonZeroU32;
use std::path::Path;

use fandhe_container_core::traits::{
    CgroupPlacement, ContainerId, ContainerState, ContainerStatus, ErrorCode, ExitTime,
    ExplicitStop, GetStateRequest, HealthStatus, StateRecord, StateRevision, StateStore,
    TraitError,
};

/// bundle・cgroupScope の最大バイト数（出力有界化の上限。core の `state.json` 検証値と揃える）。
const MAX_FIELD_BYTES: usize = 4096;

/// `state` が出す `ociVersion`（このランタイムが準拠する OCI Runtime Spec の版。CORE-1・CLI-1・#1903）。
/// bundle の `config.json` の `ociVersion` ではなく、ランタイム側の値である。
pub const OCI_STATE_VERSION: &str = "1.3.0";

/// 1 コンテナ分の inspect 出力の内容（SUP-11）。[`StateRecord`] のスナップショット。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct InspectReport {
    record: StateRecord,
}

impl InspectReport {
    /// レコードから出力内容を作る。
    ///
    /// 公開 API 経由の任意の [`StateRecord`] でも出力サイズを有界に保つため、bundle・cgroupScope が
    /// 各 `MAX_FIELD_BYTES` バイトを超えるレコードは [`ErrorCode::InvalidArgument`] で拒否する
    /// （`StateRecord::new` は絶対パスしか検証しない。無制限確保の防止。SUP-11・TASK-168.1）。
    /// また bundle が UTF-8 でない場合も拒否する（`to_string_lossy` が不正バイトを置換文字へ変え、
    /// 元のパスと一致しない値を黙って出力するのを防ぐ。core の state.json も同入力を拒否する）。
    /// ID は [`ContainerId`] 構築時に 255 バイト以下へ検証済み。
    pub fn from_record(record: &StateRecord) -> Result<Self, TraitError> {
        if record.bundle().to_str().is_none() {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "bundle path must be valid UTF-8",
            ));
        }
        if record.bundle().as_os_str().len() > MAX_FIELD_BYTES {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                format!("bundle path must be at most {MAX_FIELD_BYTES} bytes"),
            ));
        }
        if let Some(c) = record.cgroup()
            && c.scope().as_str().len() > MAX_FIELD_BYTES
        {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                format!("cgroup scope must be at most {MAX_FIELD_BYTES} bytes"),
            ));
        }
        Ok(Self {
            record: record.clone(),
        })
    }

    /// コンテナ ID。
    pub fn id(&self) -> &ContainerId {
        self.record.id()
    }

    /// コンテナ状態。
    pub fn status(&self) -> ContainerState {
        self.record.status().state()
    }

    /// init プロセスの PID（記録値）。
    pub fn pid(&self) -> Option<NonZeroU32> {
        self.record.status().pid()
    }

    /// 終了コード。
    pub fn exit_code(&self) -> Option<i32> {
        self.record.status().exit_code()
    }

    /// OCI bundle の絶対パス。
    pub fn bundle(&self) -> &Path {
        self.record.bundle()
    }

    /// レコードの revision。
    pub fn revision(&self) -> StateRevision {
        self.record.revision()
    }

    /// cgroup の配置。
    pub fn cgroup(&self) -> Option<&CgroupPlacement> {
        self.record.cgroup()
    }

    /// 監視プロセスの PID（記録値。SUP-5・SUP-8 のとおり信頼しない）。
    pub fn supervisor_pid(&self) -> Option<NonZeroU32> {
        self.record.supervisor_pid()
    }

    /// healthcheck の結果。
    pub fn health(&self) -> Option<HealthStatus> {
        self.record.health()
    }

    /// 再起動回数。
    pub fn restart_count(&self) -> u32 {
        self.record.restart_count()
    }

    /// 明示 stop の記録（SUP-9・REPAIR-4）。出力の `explicitStop` は `"recorded"` / `"not_recorded"` の固定語彙。
    /// `"not_recorded"` は「明示 stop ではない」を意味しない。キー無しの旧 `state.json`・クラッシュ等の明示 stop でない終了・
    /// `stopped` 以外の状態を区別しない。`"recorded"` は `status` が `stopped` のときだけ現れる。
    pub fn explicit_stop(&self) -> ExplicitStop {
        self.record.explicit_stop()
    }

    /// 終了検知時刻（CLI-1・SUP-11・OCI-5）。`stopped` で記録があるときだけ `Some`。
    ///
    /// 出力の `exitedAtNanos` は supervisor が終了を回収した時点の壁時計（UNIX epoch からのナノ秒の正の整数。`state.json` の
    /// `exitedAtNanos` と同じ名前・単位）。記録があるときだけ数値、それ以外（`created`・`running`・記録の無い旧 `state.json`・
    /// 記録失敗）は `null`。`null` は「終了していない」ことの保証ではない。カーネル上の正確な終了時刻ではなく、
    /// 時計の変更で起動時刻より前になりうる。最大 19 桁で 2^53 を超えうる（倍精度で読む利用者は精度を落とす）。観測専用で、
    /// 権限判断・タイムアウト判定に使わない。
    pub fn exited_at(&self) -> Option<ExitTime> {
        self.record.status().exited_at()
    }

    /// 1 個の JSON オブジェクト（末尾改行なし）へ整形する。
    ///
    /// `rootReadonly`（CLI-1・SUP-12・REPAIR-4）は launcher が実際に適用した `root.readonly` の実効値（config の値と
    /// `create --read-only` の OR。mount の RDONLY・Landlock の root 規則と同じ値）で、`true` / `false`。記録が無ければ
    /// （未 start・旧 `state.json`・`launchIsolation` なし）`null` で、書き込み可能とは推測しない。
    pub fn to_json(&self) -> String {
        let mut s = String::with_capacity(256);
        s.push_str("{\"id\":");
        push_str_value(&mut s, self.id().as_str());
        s.push_str(",\"status\":");
        push_str_value(&mut s, self.status().as_str());
        s.push_str(",\"pid\":");
        push_opt_num(&mut s, self.pid().map(NonZeroU32::get));
        s.push_str(",\"exitCode\":");
        match self.exit_code() {
            Some(c) => {
                let _ = write!(s, "{c}");
            }
            None => s.push_str("null"),
        }
        s.push_str(",\"bundle\":");
        push_str_value(&mut s, &self.bundle().to_string_lossy());
        let _ = write!(s, ",\"revision\":{}", self.revision().value());
        s.push_str(",\"cgroupScope\":");
        match self.cgroup() {
            Some(c) => push_str_value(&mut s, c.scope().as_str()),
            None => s.push_str("null"),
        }
        s.push_str(",\"cgroupInstance\":");
        match self.cgroup() {
            Some(c) => {
                let _ = write!(s, "{}", c.instance().value());
            }
            None => s.push_str("null"),
        }
        s.push_str(",\"supervisorPid\":");
        push_opt_num(&mut s, self.supervisor_pid().map(NonZeroU32::get));
        s.push_str(",\"health\":");
        match self.health() {
            Some(h) => push_str_value(&mut s, h.as_str()),
            None => s.push_str("null"),
        }
        let _ = write!(s, ",\"restartCount\":{}", self.restart_count());
        s.push_str(",\"auditCoverage\":");
        self.push_audit_coverage(&mut s);
        s.push_str(",\"idMapping\":");
        self.push_id_mapping(&mut s);
        s.push_str(",\"explicitStop\":");
        push_str_value(&mut s, self.explicit_stop().as_str());
        s.push_str(",\"capabilities\":");
        self.push_capabilities(&mut s);
        s.push_str(",\"rootReadonly\":");
        match self
            .record
            .launch_isolation()
            .and_then(|l| l.root_readonly())
        {
            Some(true) => s.push_str("true"),
            Some(false) => s.push_str("false"),
            None => s.push_str("null"),
        }
        s.push_str(",\"exitedAtNanos\":");
        match self.exited_at() {
            Some(t) => {
                let _ = write!(s, "{}", t.as_unix_nanos());
            }
            None => s.push_str("null"),
        }
        s.push('}');
        s
    }

    /// launch が実際に適用した capability 集合（CLI-1・SEC-1・REPAIR-4）。記録が無ければ（未 start・旧 `state.json`・
    /// `launchIsolation` なし）`null` で、OCI 既定とは推測しない。値は固定語彙の `CAP_*` だけ（エスケープ不要）。
    /// 出すのは launcher が適用前に保存した許可上限（`create --cap-drop` で狭めた後の値）の `{"bounding":[..]}` だけ
    /// （番号順。最大 41 件）。effective / permitted / inheritable / ambient は適用結果を記録していないため出さない。
    /// 非 root の `process.user` で ambient が空のまま exec すると実効集合は上限より小さく（空にも）なるため、
    /// `bounding` を「コンテナのプロセスが今持つ集合」と読んではならない。
    fn push_capabilities(&self, s: &mut String) {
        let Some(caps) = self
            .record
            .launch_isolation()
            .and_then(|l| l.capabilities())
        else {
            s.push_str("null");
            return;
        };
        let list = |s: &mut String| {
            s.push('[');
            for (i, c) in caps.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                s.push('"');
                s.push_str(c.as_str());
                s.push('"');
            }
            s.push(']');
        };
        s.push_str("{\"bounding\":");
        list(s);
        s.push('}');
    }

    /// 選ばれた ID 写像のモデルと範囲（CORE-6・SEC-5・REPAIR-4）。launch が実際に使った写像で、記録が無ければ
    /// （旧 `state.json`・`launchIsolation` なし）`null` で、「1 対 1」とは推測しない。あるときは
    /// `{"model":"single"|"subordinate","uid":[{"containerId":N,"hostId":N,"size":N},...],"gid":[...]}`。
    /// 値はすべて数値と core の固定語彙（エスケープ不要）。行数は uid・gid とも最大 340 で出力は有界。`hostId` は記録値で、
    /// 権限判断・シグナル送信先に使わない（観測専用）。
    fn push_id_mapping(&self, s: &mut String) {
        use fandhe_container_core::launch_isolation::RecordedIdExtent;
        let Some(m) = self.record.launch_isolation().and_then(|l| l.id_mapping()) else {
            s.push_str("null");
            return;
        };
        let extents = |s: &mut String, v: &[RecordedIdExtent]| {
            s.push('[');
            for (i, e) in v.iter().enumerate() {
                if i > 0 {
                    s.push(',');
                }
                let _ = write!(
                    s,
                    "{{\"containerId\":{},\"hostId\":{},\"size\":{}}}",
                    e.container_id, e.host_id, e.size
                );
            }
            s.push(']');
        };
        s.push_str("{\"model\":");
        push_str_value(s, m.model().as_str());
        s.push_str(",\"uid\":");
        extents(s, m.uid());
        s.push_str(",\"gid\":");
        extents(s, m.gid());
        s.push('}');
    }

    /// 監査の網羅（SEC-4）。launch が評価した方針とカーネル監査頼みの 2 層の状態。記録が無ければ `null`。
    /// 値はすべて core の固定語彙（エスケープ不要）。`kernel_audit_requested` は「要求した」だけで「記録された」ではない。
    /// `auditCoverage.record`（REPAIR-4）は縮退の監査記録を記録先へ書けなかったときだけ `"failed"`、それ以外は `null`。
    /// `null` は「記録された」保証ではない（縮退なし・記録成功・旧記録を区別しない）。
    /// `auditCoverage` 自体が `null` のときは出ない。
    fn push_audit_coverage(&self, s: &mut String) {
        use fandhe_container_core::launch_isolation::RecordedAuditCoverage;
        let Some(RecordedAuditCoverage::Evaluated { policy, coverage }) =
            self.record.launch_isolation().map(|l| l.audit_coverage())
        else {
            s.push_str("null");
            return;
        };
        let layer =
            |s: &mut String, st: fandhe_container_core::audit_log::KernelAuditLayerStatus| {
                s.push_str("{\"mode\":");
                push_str_value(s, st.mode());
                s.push_str(",\"reason\":");
                match st.reason() {
                    Some(r) => push_str_value(s, r.as_str()),
                    None => s.push_str("null"),
                }
                s.push('}');
            };
        s.push_str("{\"policy\":");
        push_str_value(s, policy.as_str());
        s.push_str(",\"seccompKill\":");
        layer(s, coverage.seccomp_kill());
        s.push_str(",\"landlock\":");
        layer(s, coverage.landlock());
        s.push_str(",\"record\":");
        match self
            .record
            .launch_isolation()
            .map(|l| l.audit_coverage_record().as_str())
        {
            Some(Some(r)) => push_str_value(s, r),
            _ => s.push_str("null"),
        }
        s.push('}');
    }

    /// OCI Runtime Spec の state の項目へ寄せた 1 個の JSON オブジェクト（末尾改行なし。CLI-1・#1903）。
    ///
    /// キーは `ociVersion`・`id`・`status`・`pid`（記録があるときだけ）・`bundle`・`annotations` の固定順。
    /// `pid` は観測専用の記録値でシグナル送信先・権限判断に使わない（SUP-5・SUP-8）。
    ///
    /// SUP-11 の拡張項目は `inspect` だけで、`state` には入れない（オーナー決定）。`ociVersion` はランタイムの準拠版
    /// [`OCI_STATE_VERSION`]（`state.json` 由来ではない）。`pid` は記録があるときだけ出し、無ければキーごと省く（`null` は
    /// OCI schema の integer に違反し、推測・捏造もしない。start 前の `created` に init の pid は無い）。OCI の本文は Linux の
    /// `created` / `running` で pid を REQUIRED とするため、start 前だけ差がある（オーナー報告事項）。`annotations` は
    /// `create --label` の label で（bundle の `config.json` の annotations ではない）、無ければ `{}`。値の上限検証は
    /// `from_record`（bundle）と core の `Annotations`（64 件・キー 255 B・合計 4 KiB）が持ち、ここでは二重に検証しない。
    pub fn to_oci_state_json(&self) -> String {
        let mut s = oci_state_head(self.id(), self.status(), self.pid());
        s.push_str(",\"bundle\":");
        push_str_value(&mut s, &self.bundle().to_string_lossy());
        s.push_str(",\"annotations\":{");
        for (i, (k, v)) in self.record.annotations().iter().enumerate() {
            if i > 0 {
                s.push(',');
            }
            push_str_value(&mut s, k);
            s.push(':');
            push_str_value(&mut s, v);
        }
        s.push_str("}}");
        s
    }

    /// [`Self::to_oci_state_json`] に LF を 1 個付けて書き出す（文字列を作り切ってから 1 回だけ書く）。
    pub fn write_oci_state_json(&self, w: &mut (impl io::Write + ?Sized)) -> io::Result<()> {
        let mut line = self.to_oci_state_json();
        line.push('\n');
        w.write_all(line.as_bytes())
    }

    /// [`Self::to_json`] に LF を 1 個付けて書き出す。
    pub fn write_json(&self, w: &mut (impl io::Write + ?Sized)) -> io::Result<()> {
        let mut line = self.to_json();
        line.push('\n');
        w.write_all(line.as_bytes())
    }
}

/// VM 保持役の中継で得た状態の OCI state（末尾改行なし。MAC-4・CLI-1・#2281）。
///
/// キーの順は [`InspectReport::to_oci_state_json`] と同じ。`pid` は応答にあるときだけ出す（ゲスト側の記録値）。
/// 応答に無い `bundle`・`annotations` は作らず `null` にする（空の値で「無い」と読ませない。OCI schema の型とは違う）。
pub fn relayed_oci_state_json(status: &ContainerStatus) -> String {
    let mut s = oci_state_head(status.id(), status.state(), status.pid());
    s.push_str(",\"bundle\":null,\"annotations\":null}");
    s
}

/// OCI state の `ociVersion`・`id`・`status`・`pid`（あるときだけ）までを、閉じ括弧なしで組む。
fn oci_state_head(id: &ContainerId, status: ContainerState, pid: Option<NonZeroU32>) -> String {
    let mut s = String::with_capacity(256);
    s.push_str("{\"ociVersion\":");
    push_str_value(&mut s, OCI_STATE_VERSION);
    s.push_str(",\"id\":");
    push_str_value(&mut s, id.as_str());
    s.push_str(",\"status\":");
    push_str_value(&mut s, status.as_str());
    if let Some(p) = pid {
        let _ = write!(s, ",\"pid\":{p}");
    }
    s
}

/// ストアから 1 件読んで [`InspectReport`] を作る（読み取りのみ）。
///
/// エラー（`NotFound`・破損の `Internal`・`PermissionDenied`・Linux 以外の `Unimplemented`）は
/// core の [`TraitError`] をそのまま返し、部分的な出力は作らない。
pub fn inspect(store: &dyn StateStore, id: &ContainerId) -> Result<InspectReport, TraitError> {
    let record = store.get(&GetStateRequest::new(id.clone()))?;
    InspectReport::from_record(&record)
}

fn push_opt_num(out: &mut String, v: Option<u32>) {
    match v {
        Some(n) => {
            let _ = write!(out, "{n}");
        }
        None => out.push_str("null"),
    }
}

fn push_str_value(out: &mut String, v: &str) {
    out.push('"');
    out.push_str(&json_escape(v));
    out.push('"');
}

/// JSON 文字列用のエスケープ（`"`・`\`・制御文字）。cli・io と同じ規則のローカル実装。
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::traits::{
        CgroupScope, ContainerStatus, CreateStateRequest, DeleteStateRequest, DeleteStateResponse,
        ListStateRequest, StateList, SupervisionState, UpdateStateRequest,
    };

    /// 固定レコードまたは固定エラーを返すメモリ上のフェイク。
    struct FakeStore(Result<StateRecord, ErrorCode>);

    fn unimpl() -> TraitError {
        TraitError::new(ErrorCode::Unimplemented, "fake")
    }

    impl StateStore for FakeStore {
        fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            Err(unimpl())
        }
        fn update(&self, _: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            Err(unimpl())
        }
        fn get(&self, _: &GetStateRequest) -> Result<StateRecord, TraitError> {
            self.0.clone().map_err(|c| TraitError::new(c, "fake error"))
        }
        fn list(&self, _: &ListStateRequest) -> Result<StateList, TraitError> {
            Err(unimpl())
        }
        fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
            Err(unimpl())
        }
    }

    fn cid(s: &str) -> ContainerId {
        ContainerId::new(s).unwrap()
    }

    fn nz(n: u32) -> Option<NonZeroU32> {
        NonZeroU32::new(n)
    }

    fn bundle() -> std::path::PathBuf {
        std::env::temp_dir().join("b")
    }

    fn labels(e: &[(&str, &str)]) -> fandhe_container_core::traits::Annotations {
        fandhe_container_core::traits::Annotations::new(
            e.iter().map(|(k, v)| (k.to_string(), v.to_string())),
        )
        .unwrap()
    }

    /// CLI-1・SUP-11(#1903): running・pid あり・annotations 2 件の OCI state は完全一致する。
    #[test]
    fn cli1_sup11_oci_state_running_exact() {
        let b = bundle();
        let rec = StateRecord::new(
            ContainerStatus::running(cid("web-1"), nz(42)),
            b.clone(),
            StateRevision::from_raw(5),
        )
        .unwrap()
        .with_annotations(labels(&[("b", "2"), ("a", "1")]));
        let expected = format!(
            "{{\"ociVersion\":\"1.3.0\",\"id\":\"web-1\",\"status\":\"running\",\"pid\":42,\"bundle\":\"{}\",\"annotations\":{{\"a\":\"1\",\"b\":\"2\"}}}}",
            json_escape(&b.to_string_lossy())
        );
        assert_eq!(
            InspectReport::from_record(&rec)
                .unwrap()
                .to_oci_state_json(),
            expected
        );
    }

    /// CLI-1(#1903): pid の記録が無ければキーごと省き(null を出さない)、annotations は `{}`。
    #[test]
    fn cli1_oci_state_omits_pid_and_empty_annotations() {
        let b = bundle();
        for st in [
            ContainerStatus::created(cid("c"), None),
            ContainerStatus::stopped(cid("c"), Some(0)),
        ] {
            let name = st.state().as_str();
            let rec = StateRecord::new(st, b.clone(), StateRevision::from_raw(1)).unwrap();
            let expected = format!(
                "{{\"ociVersion\":\"1.3.0\",\"id\":\"c\",\"status\":\"{name}\",\"bundle\":\"{}\",\"annotations\":{{}}}}",
                json_escape(&b.to_string_lossy())
            );
            assert_eq!(
                InspectReport::from_record(&rec)
                    .unwrap()
                    .to_oci_state_json(),
                expected
            );
        }
    }

    /// CLI-1(#1903): pid の記録がある created は pid を出す。
    #[test]
    fn cli1_oci_state_created_with_pid() {
        let rec = StateRecord::new(
            ContainerStatus::created(cid("c"), nz(9)),
            bundle(),
            StateRevision::from_raw(1),
        )
        .unwrap();
        let j = InspectReport::from_record(&rec)
            .unwrap()
            .to_oci_state_json();
        assert!(
            j.contains("\"status\":\"created\",\"pid\":9,\"bundle\""),
            "{j}"
        );
    }

    /// CLI-1(#1903): annotations のキー・値は必ずエスケープされ、生の制御文字が残らない。
    #[test]
    fn cli1_oci_state_escapes_annotations() {
        let rec = StateRecord::new(
            ContainerStatus::created(cid("c"), None),
            bundle(),
            StateRevision::from_raw(1),
        )
        .unwrap()
        .with_annotations(labels(&[("k\"\\", "v\n\u{1}\u{1b}x")]));
        let j = InspectReport::from_record(&rec)
            .unwrap()
            .to_oci_state_json();
        assert!(
            j.ends_with("\"annotations\":{\"k\\\"\\\\\":\"v\\n\\u0001\\u001bx\"}}"),
            "{j}"
        );
        assert!(!j.chars().any(|c| (c as u32) < 0x20), "{j}");
    }

    /// CLI-1(#1903): LF は末尾に 1 個だけ。
    #[test]
    fn cli1_oci_state_write_appends_single_lf() {
        let rec = StateRecord::new(
            ContainerStatus::created(cid("c"), None),
            bundle(),
            StateRevision::from_raw(1),
        )
        .unwrap();
        let r = InspectReport::from_record(&rec).unwrap();
        let mut out = Vec::new();
        r.write_oci_state_json(&mut out).unwrap();
        let mut want = r.to_oci_state_json().into_bytes();
        want.push(b'\n');
        assert_eq!(out, want);
        assert_eq!(out.iter().filter(|b| **b == b'\n').count(), 1);
    }

    /// MAC-4・CLI-1(#2281): 中継で得た状態は同じキー順で、bundle・annotations は null、pid は応答にあるときだけ出す。
    #[test]
    fn mac4_cli1_2281_relayed_oci_state_exact() {
        assert_eq!(
            relayed_oci_state_json(&ContainerStatus::running(cid("web-1"), nz(42))),
            "{\"ociVersion\":\"1.3.0\",\"id\":\"web-1\",\"status\":\"running\",\"pid\":42,\"bundle\":null,\"annotations\":null}"
        );
        assert_eq!(
            relayed_oci_state_json(&ContainerStatus::stopped(cid("c"), Some(137))),
            "{\"ociVersion\":\"1.3.0\",\"id\":\"c\",\"status\":\"stopped\",\"bundle\":null,\"annotations\":null}"
        );
    }

    /// CLI-1(#1903): ストアのエラーは `inspect` と同じ経路でそのまま返る(`state` も同じ読み口)。
    #[test]
    fn cli1_oci_state_store_errors_propagate() {
        for c in [
            ErrorCode::NotFound,
            ErrorCode::Internal,
            ErrorCode::PermissionDenied,
        ] {
            let e = inspect(&FakeStore(Err(c)), &cid("x")).unwrap_err();
            assert_eq!(e.code(), c);
        }
    }

    #[test]
    fn sup11_task168_1_full_record_json_is_exact() {
        let b = bundle();
        let rec = StateRecord::new(
            ContainerStatus::running(cid("web-1"), nz(42)),
            b.clone(),
            StateRevision::from_raw(5),
        )
        .unwrap()
        .with_supervision(SupervisionState::new(nz(7), Some(HealthStatus::Healthy), 2));
        let expected = format!(
            "{{\"id\":\"web-1\",\"status\":\"running\",\"pid\":42,\"exitCode\":null,\"bundle\":\"{}\",\"revision\":5,\"cgroupScope\":null,\"cgroupInstance\":null,\"supervisorPid\":7,\"health\":\"healthy\",\"restartCount\":2,\"auditCoverage\":null,\"idMapping\":null,\"explicitStop\":\"not_recorded\",\"capabilities\":null,\"rootReadonly\":null,\"exitedAtNanos\":null}}",
            json_escape(&b.to_string_lossy())
        );
        assert_eq!(
            InspectReport::from_record(&rec).unwrap().to_json(),
            expected
        );
    }

    #[test]
    fn sup11_task168_1_absent_values_are_null() {
        let b = bundle();
        let rec = StateRecord::new(
            ContainerStatus::created(cid("c"), None),
            b.clone(),
            StateRevision::from_raw(1),
        )
        .unwrap();
        let expected = format!(
            "{{\"id\":\"c\",\"status\":\"created\",\"pid\":null,\"exitCode\":null,\"bundle\":\"{}\",\"revision\":1,\"cgroupScope\":null,\"cgroupInstance\":null,\"supervisorPid\":null,\"health\":null,\"restartCount\":0,\"auditCoverage\":null,\"idMapping\":null,\"explicitStop\":\"not_recorded\",\"capabilities\":null,\"rootReadonly\":null,\"exitedAtNanos\":null}}",
            json_escape(&b.to_string_lossy())
        );
        assert_eq!(
            InspectReport::from_record(&rec).unwrap().to_json(),
            expected
        );
    }

    #[test]
    fn sup11_task168_1_stopped_negative_exit_code_and_cgroup() {
        let b = bundle();
        let rec = StateRecord::new(
            ContainerStatus::stopped(cid("c"), Some(-9)),
            b.clone(),
            StateRevision::from_raw(3),
        )
        .unwrap()
        .with_cgroup(CgroupPlacement::new(
            CgroupScope::new("/a/b").unwrap(),
            StateRevision::from_raw(2),
        ));
        let expected = format!(
            "{{\"id\":\"c\",\"status\":\"stopped\",\"pid\":null,\"exitCode\":-9,\"bundle\":\"{}\",\"revision\":3,\"cgroupScope\":\"/a/b\",\"cgroupInstance\":2,\"supervisorPid\":null,\"health\":null,\"restartCount\":0,\"auditCoverage\":null,\"idMapping\":null,\"explicitStop\":\"not_recorded\",\"capabilities\":null,\"rootReadonly\":null,\"exitedAtNanos\":null}}",
            json_escape(&b.to_string_lossy())
        );
        assert_eq!(
            InspectReport::from_record(&rec).unwrap().to_json(),
            expected
        );
    }

    /// 明示 stop の記録は `explicitStop` に `"recorded"` で出る（SUP-9・#2601）。
    #[test]
    fn sup9_2601_explicit_stop_recorded_json_is_exact() {
        let b = bundle();
        let rec = StateRecord::new(
            ContainerStatus::stopped(cid("c"), Some(0)),
            b.clone(),
            StateRevision::from_raw(4),
        )
        .unwrap()
        .with_explicit_stop(fandhe_container_core::traits::ExplicitStop::Recorded);
        let expected = format!(
            "{{\"id\":\"c\",\"status\":\"stopped\",\"pid\":null,\"exitCode\":0,\"bundle\":\"{}\",\"revision\":4,\"cgroupScope\":null,\"cgroupInstance\":null,\"supervisorPid\":null,\"health\":null,\"restartCount\":0,\"auditCoverage\":null,\"idMapping\":null,\"explicitStop\":\"recorded\",\"capabilities\":null,\"rootReadonly\":null,\"exitedAtNanos\":null}}",
            json_escape(&b.to_string_lossy())
        );
        assert_eq!(
            InspectReport::from_record(&rec).unwrap().to_json(),
            expected
        );
    }

    /// 終了検知時刻は `exitedAtNanos` に整数で出る。OCI state には出ない（SUP-11・CLI-1・#4057）。
    #[test]
    fn sup11_4057_exited_at_nanos_json_is_exact() {
        let b = bundle();
        let t = ExitTime::from_unix_nanos(1_700_000_000_000_000_005);
        let rec = StateRecord::new(
            ContainerStatus::stopped_at(cid("c"), Some(0), t),
            b.clone(),
            StateRevision::from_raw(4),
        )
        .unwrap();
        let expected = format!(
            "{{\"id\":\"c\",\"status\":\"stopped\",\"pid\":null,\"exitCode\":0,\"bundle\":\"{}\",\"revision\":4,\"cgroupScope\":null,\"cgroupInstance\":null,\"supervisorPid\":null,\"health\":null,\"restartCount\":0,\"auditCoverage\":null,\"idMapping\":null,\"explicitStop\":\"not_recorded\",\"capabilities\":null,\"rootReadonly\":null,\"exitedAtNanos\":1700000000000000005}}",
            json_escape(&b.to_string_lossy())
        );
        let report = InspectReport::from_record(&rec).unwrap();
        assert_eq!(report.exited_at(), t);
        assert_eq!(report.to_json(), expected);
        let plain = StateRecord::new(
            ContainerStatus::stopped(cid("c"), Some(0)),
            b,
            StateRevision::from_raw(4),
        )
        .unwrap();
        assert_eq!(
            report.to_oci_state_json(),
            InspectReport::from_record(&plain)
                .unwrap()
                .to_oci_state_json()
        );
    }

    #[test]
    fn sup11_task168_1_from_record_rejects_oversized_bundle() {
        let ok = bundle().join("a".repeat(MAX_FIELD_BYTES - bundle().as_os_str().len() - 1));
        let mk = |b: std::path::PathBuf| {
            StateRecord::new(
                ContainerStatus::created(cid("c"), None),
                b,
                StateRevision::from_raw(1),
            )
            .unwrap()
        };
        assert!(InspectReport::from_record(&mk(ok.clone())).is_ok());
        let e = InspectReport::from_record(&mk(ok.join("x"))).unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
    }

    #[cfg(unix)]
    #[test]
    fn sup11_task168_1_from_record_rejects_non_utf8_bundle() {
        use std::os::unix::ffi::OsStringExt;
        let mut raw = b"/b".to_vec();
        raw.push(0xff);
        let rec = StateRecord::new(
            ContainerStatus::created(cid("c"), None),
            std::path::PathBuf::from(std::ffi::OsString::from_vec(raw)),
            StateRevision::from_raw(1),
        )
        .unwrap();
        let e = InspectReport::from_record(&rec).unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn sup11_task168_1_escape_is_exact() {
        assert_eq!(
            json_escape("a\"b\\c\nd\re\tf\u{1}"),
            "a\\\"b\\\\c\\nd\\re\\tf\\u0001"
        );
    }

    #[test]
    fn sup11_task168_1_untrusted_bundle_stays_one_line() {
        // StateRecord::new は絶対パスのみ許可するため、Windows でも絶対になる接頭辞を使う。
        let b = bundle().join("x\"y\nz\u{2}");
        let rec = StateRecord::new(
            ContainerStatus::created(cid("c"), None),
            b,
            StateRevision::from_raw(1),
        )
        .unwrap();
        let json = InspectReport::from_record(&rec).unwrap().to_json();
        assert!(json.contains("x\\\"y\\nz\\u0002\""), "{json}");
        assert!(!json.contains('\n'));
    }

    #[test]
    fn sup11_task168_1_write_json_appends_single_lf() {
        let rec = StateRecord::new(
            ContainerStatus::created(cid("c"), None),
            bundle(),
            StateRevision::from_raw(1),
        )
        .unwrap();
        let report = InspectReport::from_record(&rec).unwrap();
        let mut buf = Vec::new();
        report.write_json(&mut buf).unwrap();
        assert_eq!(buf, format!("{}\n", report.to_json()).into_bytes());
    }

    #[test]
    fn sup11_task168_1_inspect_reads_and_propagates_errors() {
        let rec = StateRecord::new(
            ContainerStatus::running(cid("c"), nz(9)),
            bundle(),
            StateRevision::from_raw(4),
        )
        .unwrap()
        .with_supervision(SupervisionState::new(
            nz(3),
            Some(HealthStatus::Starting),
            1,
        ));
        let r = inspect(&FakeStore(Ok(rec)), &cid("c")).unwrap();
        assert_eq!(r.id().as_str(), "c");
        assert_eq!(r.status(), ContainerState::Running);
        assert_eq!(r.pid(), nz(9));
        assert_eq!(r.revision().value(), 4);
        assert_eq!(r.supervisor_pid(), nz(3));
        assert_eq!(r.health(), Some(HealthStatus::Starting));
        assert_eq!(r.restart_count(), 1);

        for code in [ErrorCode::NotFound, ErrorCode::Internal] {
            let e = inspect(&FakeStore(Err(code)), &cid("c")).unwrap_err();
            assert_eq!(e.code(), code);
        }
    }
}

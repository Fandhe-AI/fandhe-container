//! compose のキー分類テーブル（TASK-151.2・STACK-3・STACK-10・MS-12）。
//!
//! [`crate::compose_convert`] が読んだ単一モデルのキーパスを、STACK-3 の 4 分類
//! （convert / warning / error-incompatible / error-unsupported-yet）と、どれにも当たらない
//! `unrecognized` に振り分ける純粋関数と表を持つ。後段（TOML 変換・value_drops・走査・
//! `--downgrade` TASK-182）が呼ぶ。
//!
//! # 呼び出し側との契約
//! 呼び出し側の走査器は `key_scan`（TASK-151.6）。降下規則はそちらの `//!` を参照。
//!
//! - 引数のパスは、ユーザー定義名（サービス名・ネットワーク名・環境変数名等）を `*` にした正規形
//!   （例 `services.*.privileged`）。この関数は正規化しない（識別子を集計に混ぜない走査側の責務）。
//! - 表と同じ粒度のパスで分類する。Convert の入れ物キー（`healthcheck`・`deploy.resources.limits` 等）の
//!   子は渡さない（渡すと Unrecognized）。降りない接頭辞は [`UNSCANNED_KEY_PREFIXES`]。そこでの `x-*` は
//!   [`EXTENSION_KEY_PARENTS`] の親に限って走査器が Warning として記録する。
//! - `deploy` の子（`placement`・`replicas` 等）と `network_mode` の値は走査側が明示的に引く
//!   （値は [`classify_network_mode_value`]）。
//! - 同じキーパスで分類が混ざったら [`KeyClass::heavier`] で重い方へ寄せる（fail-closed）。
//! - [`KeyClass::is_error`] は Unrecognized でも true。表に無いキーを黙って通さない（fail-closed）。
//!
//! # PoC-16 との違い
//! - 表は列挙できる const（受け入れ条件との機械照合のため。REPAIR-12）。
//! - トップレベル `profiles` は stack スキーマに行き先が無い（#584）ため ErrorUnsupportedYet。
//! - 分類の重さは `Ord` の宣言順ではなく [`KeyClass::severity`] で決める。
//! - `x-*` の扱いは `classify_key_path`、`network_mode` の値の扱いは `classify_network_mode_value` の doc を参照。
//!
//! # 出典
//! compose-spec のキー名は compose-spec/compose-spec（Apache-2.0）の `schema/compose-spec.json` による。
//! commit と帰属はルートの `NOTICE` に記す（OSS-5）。

use std::fmt;

/// キーの分類。語彙は STACK-3 と一致する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyClass {
    /// TOML へそのまま変換できる。
    Convert,
    /// 変換結果に影響しないため警告のみ。
    Warning,
    /// Docker Engine 固有の機構に依存し、変換できない（D-16）。
    ErrorIncompatible,
    /// 現スキーマ・現実装では対応していない（将来対応の余地あり）。
    ErrorUnsupportedYet,
    /// 表のどれにも当たらない。エラー扱い。
    Unrecognized,
}

impl KeyClass {
    /// 変換レポートに出す固定の語彙。
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Convert => "convert",
            Self::Warning => "warning",
            Self::ErrorIncompatible => "error-incompatible",
            Self::ErrorUnsupportedYet => "error-unsupported-yet",
            Self::Unrecognized => "unrecognized",
        }
    }

    /// エラーとして扱う分類か（Unrecognized を含む。STACK-5）。
    pub fn is_error(self) -> bool {
        matches!(
            self,
            Self::ErrorIncompatible | Self::ErrorUnsupportedYet | Self::Unrecognized
        )
    }

    /// 重さ。convert < warning < unsupported-yet < unrecognized < incompatible。
    pub fn severity(self) -> u8 {
        match self {
            Self::Convert => 0,
            Self::Warning => 1,
            Self::ErrorUnsupportedYet => 2,
            Self::Unrecognized => 3,
            Self::ErrorIncompatible => 4,
        }
    }

    /// 重い方を返す。同じキーパスで分類が混ざったときに使う。
    pub fn heavier(self, other: Self) -> Self {
        if other.severity() > self.severity() {
            other
        } else {
            self
        }
    }
}

impl fmt::Display for KeyClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 分類表。キーパスはユーザー定義名を `*` にした形。Unrecognized の行は置かない。
pub const KEY_CLASS_TABLE: &[(&str, KeyClass)] = &[
    // Convert: stack スキーマ（ComposeToml）のフィールドと一対一に対応するキー。
    ("name", KeyClass::Convert),
    ("services", KeyClass::Convert),
    ("services.*", KeyClass::Convert),
    ("networks", KeyClass::Convert),
    ("networks.*", KeyClass::Convert),
    ("networks.*.driver", KeyClass::Convert),
    ("networks.*.external", KeyClass::Convert),
    ("volumes", KeyClass::Convert),
    ("volumes.*", KeyClass::Convert),
    ("volumes.*.driver", KeyClass::Convert),
    ("volumes.*.external", KeyClass::Convert),
    ("secrets", KeyClass::Convert),
    ("secrets.*", KeyClass::Convert),
    ("secrets.*.file", KeyClass::Convert),
    ("secrets.*.external", KeyClass::Convert),
    ("configs", KeyClass::Convert),
    ("configs.*", KeyClass::Convert),
    ("configs.*.file", KeyClass::Convert),
    ("configs.*.external", KeyClass::Convert),
    ("services.*.image", KeyClass::Convert),
    ("services.*.command", KeyClass::Convert),
    ("services.*.entrypoint", KeyClass::Convert),
    ("services.*.environment", KeyClass::Convert),
    ("services.*.env_file", KeyClass::Convert),
    ("services.*.ports", KeyClass::Convert),
    ("services.*.networks", KeyClass::Convert),
    ("services.*.volumes", KeyClass::Convert),
    ("services.*.depends_on", KeyClass::Convert),
    ("services.*.healthcheck", KeyClass::Convert),
    ("services.*.restart", KeyClass::Convert),
    ("services.*.secrets", KeyClass::Convert),
    ("services.*.configs", KeyClass::Convert),
    ("services.*.labels", KeyClass::Convert),
    ("services.*.ulimits", KeyClass::Convert),
    ("services.*.shm_size", KeyClass::Convert),
    ("services.*.tmpfs", KeyClass::Convert),
    ("services.*.devices", KeyClass::Convert),
    ("services.*.profiles", KeyClass::Convert),
    // TASK-153.1（STACK-6）: PoC-16 で出現の多かった 2 キー。
    ("services.*.container_name", KeyClass::Convert),
    ("services.*.working_dir", KeyClass::Convert),
    // TASK-153.2（STACK-6）: cap_drop・cap_add は CLI の --cap-drop・--cap-add へ、security_opt は未検証の文字列で持つ。
    ("services.*.cap_drop", KeyClass::Convert),
    // cap_add の名前は変換では調べず、`up` の事前検査で OCI 既定 14 個の外と ALL を PERMISSION_DENIED で拒否する
    // （core の resolve_add_drop が唯一の許可リスト。SEC-1・#3611）。
    ("services.*.cap_add", KeyClass::Convert),
    ("services.*.security_opt", KeyClass::Convert),
    // TASK-153.3（STACK-6）: 真偽値のみ。create への写しは未実装（REPAIR-3）。
    ("services.*.stdin_open", KeyClass::Convert),
    ("services.*.tty", KeyClass::Convert),
    // SUP-9: TOML の stop_signal・stop_timeout へ。シグナルの名前は変換では調べず、`up` の事前検査が拒否する。
    ("services.*.stop_signal", KeyClass::Convert),
    ("services.*.stop_grace_period", KeyClass::Convert),
    ("services.*.deploy", KeyClass::Convert),
    ("services.*.deploy.resources", KeyClass::Convert),
    ("services.*.deploy.resources.limits", KeyClass::Convert),
    (
        "services.*.deploy.resources.reservations",
        KeyClass::Convert,
    ),
    (
        "services.*.deploy.resources.reservations.devices",
        KeyClass::Convert,
    ),
    // Warning: 変換結果に影響しない互換キー（x-* は表でなく規則で判定する）。
    ("version", KeyClass::Warning),
    // ErrorIncompatible: Docker Engine 固有の機構に依存する（D-16）。
    ("services.*.build", KeyClass::ErrorIncompatible),
    ("services.*.privileged", KeyClass::ErrorIncompatible),
    ("services.*.deploy.placement", KeyClass::ErrorIncompatible),
    // compose-spec の既知キーのうち D-16 に当たる 6 キー（#4632 のオーナー判断）。値によらずキーだけで決まり、
    // 葉の行だけを置く。出典は下の compose-spec の 51 キーと同じ。
    // Docker Engine API のソケットと認証情報をコンテナへ渡す指定。
    ("services.*.use_api_socket", KeyClass::ErrorIncompatible),
    // サービスの管理を docker compose の外部 provider へ任せる指定。
    ("services.*.provider", KeyClass::ErrorIncompatible),
    // Docker のモデル実行機構（model runner）が動かす AI モデルの定義と、サービスからの参照。
    ("models", KeyClass::ErrorIncompatible),
    ("services.*.models", KeyClass::ErrorIncompatible),
    // Docker Engine に登録した OCI ランタイムを名前で選ぶ指定。
    ("services.*.runtime", KeyClass::ErrorIncompatible),
    // Docker Engine が Windows コンテナへ渡す管理サービスアカウントの資格情報の指定。
    ("services.*.credential_spec", KeyClass::ErrorIncompatible),
    // ErrorUnsupportedYet: 現スキーマに行き先が無い。黙って落とさずエラーにする。
    ("include", KeyClass::ErrorUnsupportedYet),
    ("extends", KeyClass::ErrorUnsupportedYet),
    ("profiles", KeyClass::ErrorUnsupportedYet),
    // Warning から再分類した 13 キー（STACK-3）のうち container_name（TASK-153.1）・stdin_open・tty
    // （TASK-153.3）は convert へ移した（STACK-6）。残り 10 キーが error-unsupported-yet。
    ("services.*.hostname", KeyClass::ErrorUnsupportedYet),
    ("services.*.domainname", KeyClass::ErrorUnsupportedYet),
    ("services.*.mac_address", KeyClass::ErrorUnsupportedYet),
    ("services.*.scale", KeyClass::ErrorUnsupportedYet),
    ("services.*.pull_policy", KeyClass::ErrorUnsupportedYet),
    ("services.*.isolation", KeyClass::ErrorUnsupportedYet),
    ("services.*.oom_kill_disable", KeyClass::ErrorUnsupportedYet),
    ("services.*.oom_score_adj", KeyClass::ErrorUnsupportedYet),
    ("services.*.cgroup_parent", KeyClass::ErrorUnsupportedYet),
    ("services.*.platform", KeyClass::ErrorUnsupportedYet),
    // その他の未対応キー。
    ("services.*.extends", KeyClass::ErrorUnsupportedYet),
    ("services.*.network_mode", KeyClass::ErrorUnsupportedYet),
    ("services.*.user", KeyClass::ErrorUnsupportedYet),
    ("services.*.read_only", KeyClass::ErrorUnsupportedYet),
    ("services.*.logging", KeyClass::ErrorUnsupportedYet),
    ("services.*.dns", KeyClass::ErrorUnsupportedYet),
    ("services.*.dns_search", KeyClass::ErrorUnsupportedYet),
    ("services.*.dns_opt", KeyClass::ErrorUnsupportedYet),
    ("services.*.sysctls", KeyClass::ErrorUnsupportedYet),
    ("services.*.extra_hosts", KeyClass::ErrorUnsupportedYet),
    ("services.*.init", KeyClass::ErrorUnsupportedYet),
    ("services.*.pid", KeyClass::ErrorUnsupportedYet),
    ("services.*.ipc", KeyClass::ErrorUnsupportedYet),
    ("services.*.uts", KeyClass::ErrorUnsupportedYet),
    ("services.*.group_add", KeyClass::ErrorUnsupportedYet),
    ("services.*.links", KeyClass::ErrorUnsupportedYet),
    ("services.*.external_links", KeyClass::ErrorUnsupportedYet),
    ("services.*.expose", KeyClass::ErrorUnsupportedYet),
    ("services.*.deploy.replicas", KeyClass::ErrorUnsupportedYet),
    (
        "services.*.deploy.restart_policy",
        KeyClass::ErrorUnsupportedYet,
    ),
    (
        "services.*.deploy.update_config",
        KeyClass::ErrorUnsupportedYet,
    ),
    (
        "services.*.deploy.endpoint_mode",
        KeyClass::ErrorUnsupportedYet,
    ),
    ("services.*.deploy.labels", KeyClass::ErrorUnsupportedYet),
    ("services.*.blkio_config", KeyClass::ErrorUnsupportedYet),
    ("services.*.cpus", KeyClass::ErrorUnsupportedYet),
    ("services.*.mem_limit", KeyClass::ErrorUnsupportedYet),
    ("services.*.mem_reservation", KeyClass::ErrorUnsupportedYet),
    ("services.*.cpu_shares", KeyClass::ErrorUnsupportedYet),
    (
        "services.*.device_cgroup_rules",
        KeyClass::ErrorUnsupportedYet,
    ),
    ("services.*.volumes_from", KeyClass::ErrorUnsupportedYet),
    // STACK-3・STACK-10（TASK-151 追補）: key_scan が降りる段の compose-spec 既知キーのうち、
    // ほかの行に当たらない 51 キー。分類の規定が無いため、黙って落とさない安全側の
    // ErrorUnsupportedYet に統一する（出典 compose-spec/compose-spec の schema/compose-spec.json、
    // commit 3a4a6995e4a971f6173dff9130cb3e38e6738651。NOTICE 参照）。葉の行だけを置き、中身へは降りない。
    // トップレベル（子へ降りない葉。ユーザー定義名をパスへ入れない）
    ("jobs", KeyClass::ErrorUnsupportedYet),
    // services.*（葉のみ。develop・post_start 等の中身へは降りない）
    ("services.*.annotations", KeyClass::ErrorUnsupportedYet),
    ("services.*.attach", KeyClass::ErrorUnsupportedYet),
    ("services.*.cgroup", KeyClass::ErrorUnsupportedYet),
    ("services.*.cpu_count", KeyClass::ErrorUnsupportedYet),
    ("services.*.cpu_percent", KeyClass::ErrorUnsupportedYet),
    ("services.*.cpu_period", KeyClass::ErrorUnsupportedYet),
    ("services.*.cpu_quota", KeyClass::ErrorUnsupportedYet),
    ("services.*.cpu_rt_period", KeyClass::ErrorUnsupportedYet),
    ("services.*.cpu_rt_runtime", KeyClass::ErrorUnsupportedYet),
    ("services.*.cpuset", KeyClass::ErrorUnsupportedYet),
    ("services.*.develop", KeyClass::ErrorUnsupportedYet),
    ("services.*.gpus", KeyClass::ErrorUnsupportedYet),
    ("services.*.label_file", KeyClass::ErrorUnsupportedYet),
    ("services.*.mem_swappiness", KeyClass::ErrorUnsupportedYet),
    ("services.*.memswap_limit", KeyClass::ErrorUnsupportedYet),
    ("services.*.pids_limit", KeyClass::ErrorUnsupportedYet),
    ("services.*.post_start", KeyClass::ErrorUnsupportedYet),
    ("services.*.pre_start", KeyClass::ErrorUnsupportedYet),
    ("services.*.pre_stop", KeyClass::ErrorUnsupportedYet),
    (
        "services.*.pull_refresh_after",
        KeyClass::ErrorUnsupportedYet,
    ),
    ("services.*.storage_opt", KeyClass::ErrorUnsupportedYet),
    ("services.*.umask", KeyClass::ErrorUnsupportedYet),
    ("services.*.userns_mode", KeyClass::ErrorUnsupportedYet),
    // services.*.deploy
    ("services.*.deploy.mode", KeyClass::ErrorUnsupportedYet),
    (
        "services.*.deploy.rollback_config",
        KeyClass::ErrorUnsupportedYet,
    ),
    // services.*.deploy.resources.reservations
    (
        "services.*.deploy.resources.reservations.cpus",
        KeyClass::ErrorUnsupportedYet,
    ),
    (
        "services.*.deploy.resources.reservations.generic_resources",
        KeyClass::ErrorUnsupportedYet,
    ),
    (
        "services.*.deploy.resources.reservations.memory",
        KeyClass::ErrorUnsupportedYet,
    ),
    // networks.*
    ("networks.*.attachable", KeyClass::ErrorUnsupportedYet),
    ("networks.*.driver_opts", KeyClass::ErrorUnsupportedYet),
    ("networks.*.enable_ipv4", KeyClass::ErrorUnsupportedYet),
    ("networks.*.enable_ipv6", KeyClass::ErrorUnsupportedYet),
    ("networks.*.internal", KeyClass::ErrorUnsupportedYet),
    ("networks.*.ipam", KeyClass::ErrorUnsupportedYet),
    ("networks.*.labels", KeyClass::ErrorUnsupportedYet),
    ("networks.*.name", KeyClass::ErrorUnsupportedYet),
    // volumes.*
    ("volumes.*.driver_opts", KeyClass::ErrorUnsupportedYet),
    ("volumes.*.labels", KeyClass::ErrorUnsupportedYet),
    ("volumes.*.name", KeyClass::ErrorUnsupportedYet),
    // secrets.*
    ("secrets.*.driver", KeyClass::ErrorUnsupportedYet),
    ("secrets.*.driver_opts", KeyClass::ErrorUnsupportedYet),
    ("secrets.*.environment", KeyClass::ErrorUnsupportedYet),
    ("secrets.*.labels", KeyClass::ErrorUnsupportedYet),
    ("secrets.*.name", KeyClass::ErrorUnsupportedYet),
    ("secrets.*.template_driver", KeyClass::ErrorUnsupportedYet),
    // configs.*
    ("configs.*.content", KeyClass::ErrorUnsupportedYet),
    ("configs.*.environment", KeyClass::ErrorUnsupportedYet),
    ("configs.*.labels", KeyClass::ErrorUnsupportedYet),
    ("configs.*.name", KeyClass::ErrorUnsupportedYet),
    ("configs.*.template_driver", KeyClass::ErrorUnsupportedYet),
];

/// 分類表が子キーへ降りないと宣言するキーパスの接頭辞（未走査の明示）。
///
/// Convert の入れ物で子を型で変換するものだけを置く。ErrorUnsupportedYet の葉の行
/// （`networks.*.ipam`・`services.*.develop` 等）は、キー自体がエラー分類で子を列挙する意味が無いため置かない。
pub const UNSCANNED_KEY_PREFIXES: &[&str] = &[
    "services.*.healthcheck",
    "services.*.deploy.resources.limits",
    "services.*.deploy.resources.reservations.devices",
    "services.*.environment",
    "services.*.labels",
    "services.*.ulimits",
    "services.*.depends_on",
];

/// compose-spec が `^x-` の拡張キーを許す位置のうち、[`UNSCANNED_KEY_PREFIXES`] の段で子へ降りない代わりに
/// 走査器が `x-*` だけを限定して記録する親パス（STACK-3）。
///
/// 末尾が `.*` のものは、その手前のマッピングの値（ユーザー定義名の段）の中身が親（`depends_on` の long 形の
/// 条件・`ulimits` の `{soft, hard}`）。`devices` は要素（シーケンス）の中身が親。変換器はこれらの位置の
/// `x-*` を drop に数えず、ここで Warning として記録する（無視してよいキーであり `error_free` を妨げない）。
/// `environment`・`labels` のキー、`depends_on` の依存先名、ulimit 名は利用者のデータで拡張キーではないため含めない。
pub const EXTENSION_KEY_PARENTS: &[&str] = &[
    "services.*.healthcheck",
    "services.*.deploy.resources.limits",
    "services.*.deploy.resources.reservations.devices",
    "services.*.depends_on.*",
    "services.*.ulimits.*",
];

/// 静的な分類。表 → 最後のセグメントが `x-` なら Warning → それ以外は Unrecognized。
///
/// `x-` は最後のセグメントが `x-` で始まるときだけ Warning にする（非正規パスを Warning に化けさせない）。
pub fn classify_key_path(path: &str) -> KeyClass {
    if let Some((_, class)) = KEY_CLASS_TABLE.iter().find(|(p, _)| *p == path) {
        return *class;
    }
    match path.rsplit('.').next() {
        Some(last) if last.starts_with("x-") => KeyClass::Warning,
        _ => KeyClass::Unrecognized,
    }
}

/// `services.*.network_mode` の値による分類。`None` は文字列でない値。値は戻り値に載せない。
///
/// `network_mode: service:<name>` は ErrorUnsupportedYet（STACK-10 の期待欄・TASK-188 (5)。
/// PoC README は error-incompatible としており、spec 側の食い違い）。
pub fn classify_network_mode_value(value: Option<&str>) -> KeyClass {
    match value {
        Some(v) if v == "host" || v.starts_with("container:") => KeyClass::ErrorIncompatible,
        _ => KeyClass::ErrorUnsupportedYet,
    }
}

/// Docker ソケットの bind mount か（D-16 の影響指標）。値は保持しない。結線は `crate::key_scan`。
///
/// short syntax（`source:target[:mode]`）のマウント元（最初の `:` より前）がソケットのパス全体と
/// 一致するときだけ true。マウント先だけの一致や `docker.sock.backup` のような接頭辞一致は false。
/// `:` を含まない項目は匿名ボリュームのため false。
pub fn is_docker_socket_bind(volume_entry: &str) -> bool {
    match volume_entry.split_once(':') {
        Some((source, _)) => is_docker_socket_source(source),
        None => false,
    }
}

/// Docker ソケットのマウント元として扱うパス（D-16）。末尾の名前だけの一致は誤検出の範囲判断が要るため含めない。
const SOCKET_SOURCES: [&str; 4] = [
    "/var/run/docker.sock",
    // `/var/run` は `/run` への symlink が通例で、実体の表記も同じソケットを指す。
    "/run/docker.sock",
    "//./pipe/docker_engine",
    // long syntax の npipe の表記。
    r"\\.\pipe\docker_engine",
];

/// マウント元の文字列が Docker ソケットのパス全体と一致するか（D-16）。`docker.sock.backup` のような接頭辞一致は false。
/// short syntax は [`is_docker_socket_bind`] 経由、long syntax の `source` は `crate::key_scan` が直接呼ぶ。
pub fn is_docker_socket_source(source: &str) -> bool {
    SOCKET_SOURCES.contains(&source)
}

/// `ErrorIncompatible` のエラーに付ける外部手順の案内（TASK-154.1・#614・STACK-7・D-16）。
///
/// 変換器は `build:` と Docker ソケットの bind mount を変換せず、案内つきのエラーにする。案内は
/// 固定の語彙（[`Self::code`]）と固定の英語文（[`Self::message`]）だけで、入力の値・名前・パスは含まない。
/// `crate::report` が blocker に載せ、`crate::report_json` が 1 行 JSON の `guidance` へ出す。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IncompatibleGuidance {
    /// `services.*.build`。イメージのビルドは外部ツールで行う。案内する経路は registry のみで、
    /// ローカル取り込み（OCI レイアウト・tar）は未実装のため文言で未対応と明示する。入ったら文言を更新する（REPAIR-3・#3615）。
    ExternalBuild,
    /// Docker ソケットの bind mount（`services.*.volumes`）。
    DockerSocket,
}

impl IncompatibleGuidance {
    /// 機械可読な固定語彙。
    pub fn code(self) -> &'static str {
        match self {
            Self::ExternalBuild => "external-build",
            Self::DockerSocket => "docker-socket",
        }
    }

    /// 固定の英語文（ASCII）。
    pub fn message(self) -> &'static str {
        match self {
            Self::ExternalBuild => {
                "build is not supported because the Docker Engine build API is not provided (D-16); build the image with an external tool (for example docker build, podman build or buildah) as a separate step, push it to a registry (importing a locally built image is not supported yet), and reference it with image"
            }
            Self::DockerSocket => {
                "bind-mounting the Docker Engine socket is not supported because the Docker Engine API is not provided (D-16); run jobs that need the Docker API (for example CI runners or docker-in-docker builds) on a host with Docker Engine, or build images externally and reference them with image"
            }
        }
    }
}

/// `ErrorIncompatible` のキーパスに付ける案内を引く。呼び出し側は分類が `ErrorIncompatible` のときだけ呼ぶ。
///
/// `services.*.volumes` が `ErrorIncompatible` になるのはソケット bind の検出時だけなので、パスだけで判別できる。
/// それ以外の `ErrorIncompatible`（`privileged`・`network_mode`・`use_api_socket` 等）は STACK-7 の範囲外で `None`。
pub fn incompatible_guidance(key_path: &str) -> Option<IncompatibleGuidance> {
    match key_path {
        "services.*.build" => Some(IncompatibleGuidance::ExternalBuild),
        "services.*.volumes" => Some(IncompatibleGuidance::DockerSocket),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECLASSIFIED_13: [&str; 13] = [
        "container_name",
        "hostname",
        "domainname",
        "mac_address",
        "scale",
        "pull_policy",
        "isolation",
        "oom_kill_disable",
        "oom_score_adj",
        "cgroup_parent",
        "stdin_open",
        "tty",
        "platform",
    ];

    fn rows_of(class: KeyClass) -> Vec<&'static str> {
        KEY_CLASS_TABLE
            .iter()
            .filter(|(_, c)| *c == class)
            .map(|(p, _)| *p)
            .collect()
    }

    /// STACK-3・STACK-6: 再分類した 13 キーのうち container_name・stdin_open・tty は
    /// convert へ移動したため、それ以外が表の行として error-unsupported-yet。
    #[test]
    fn stack3_reclassified_keys_unsupported_yet_except_converted() {
        assert_eq!(RECLASSIFIED_13.len(), 13);
        for k in RECLASSIFIED_13 {
            let p = format!("services.*.{k}");
            assert!(KEY_CLASS_TABLE.iter().any(|(t, _)| *t == p), "{p}");
            let want = if matches!(k, "container_name" | "stdin_open" | "tty") {
                KeyClass::Convert
            } else {
                KeyClass::ErrorUnsupportedYet
            };
            assert_eq!(classify_key_path(&p), want, "{p}");
        }
    }

    /// STACK-6・TASK-153.1（#609）: container_name・working_dir は表にちょうど 1 行の convert。
    #[test]
    fn stack6_container_name_and_working_dir_are_convert() {
        for p in ["services.*.container_name", "services.*.working_dir"] {
            assert_eq!(
                KEY_CLASS_TABLE.iter().filter(|(t, _)| *t == p).count(),
                1,
                "{p}"
            );
            assert_eq!(classify_key_path(p), KeyClass::Convert, "{p}");
            assert!(!classify_key_path(p).is_error(), "{p}");
        }
    }

    /// STACK-6・TASK-153.2（#610・#3611）: cap_drop・cap_add・security_opt は表にちょうど 1 行の convert。
    #[test]
    fn stack6_capabilities_and_security_opt_are_convert() {
        for p in [
            "services.*.cap_drop",
            "services.*.cap_add",
            "services.*.security_opt",
        ] {
            assert_eq!(
                KEY_CLASS_TABLE.iter().filter(|(t, _)| *t == p).count(),
                1,
                "{p}"
            );
            assert_eq!(classify_key_path(p), KeyClass::Convert, "{p}");
            assert!(!classify_key_path(p).is_error(), "{p}");
        }
    }

    /// STACK-6・TASK-153.3（#611）: stdin_open・tty は表にちょうど 1 行の convert。
    #[test]
    fn stack6_stdin_open_and_tty_are_convert() {
        for p in ["services.*.stdin_open", "services.*.tty"] {
            assert_eq!(
                KEY_CLASS_TABLE.iter().filter(|(t, _)| *t == p).count(),
                1,
                "{p}"
            );
            assert_eq!(classify_key_path(p), KeyClass::Convert, "{p}");
            assert!(!classify_key_path(p).is_error(), "{p}");
        }
    }

    /// STACK-10・TASK-188 (5): サービス間参照のキーは error-unsupported-yet。
    #[test]
    fn stack10_service_reference_keys_are_unsupported_yet() {
        for p in [
            "services.*.links",
            "services.*.external_links",
            "extends",
            "services.*.extends",
            "services.*.volumes_from",
            "services.*.network_mode",
        ] {
            assert_eq!(classify_key_path(p), KeyClass::ErrorUnsupportedYet, "{p}");
        }
        assert_eq!(
            classify_network_mode_value(Some("service:db")),
            KeyClass::ErrorUnsupportedYet
        );
    }

    /// STACK-3・D-16: network_mode の値による分類。
    #[test]
    fn stack3_network_mode_value() {
        assert_eq!(
            classify_network_mode_value(Some("host")),
            KeyClass::ErrorIncompatible
        );
        assert_eq!(
            classify_network_mode_value(Some("container:abc")),
            KeyClass::ErrorIncompatible
        );
        for v in [
            Some("bridge"),
            Some("none"),
            None,
            Some("hostx"),
            Some("Container:x"),
        ] {
            assert_eq!(
                classify_network_mode_value(v),
                KeyClass::ErrorUnsupportedYet,
                "{v:?}"
            );
        }
    }

    /// STACK-3・D-16: error-incompatible の行は 9 つだけ。
    #[test]
    fn stack3_d16_incompatible_set() {
        assert_eq!(
            rows_of(KeyClass::ErrorIncompatible),
            [
                "services.*.build",
                "services.*.privileged",
                "services.*.deploy.placement",
                "services.*.use_api_socket",
                "services.*.provider",
                "models",
                "services.*.models",
                "services.*.runtime",
                "services.*.credential_spec",
            ]
        );
    }

    /// STACK-3: Warning の行は version だけ。x-* は規則。非正規パスは Warning にならない。
    #[test]
    fn stack3_warning_only_version_and_x() {
        assert_eq!(rows_of(KeyClass::Warning), ["version"]);
        for p in ["x-common", "services.*.x-foo", "networks.*.x-bar"] {
            assert_eq!(classify_key_path(p), KeyClass::Warning, "{p}");
        }
        for p in [
            "services.x-web.privileged",
            "x-common.foo",
            "services.web.image",
        ] {
            assert_eq!(classify_key_path(p), KeyClass::Unrecognized, "{p}");
        }
    }

    /// STACK-1: Convert のキーは stack スキーマ（Service / ComposeToml）の項目に対応する。
    #[test]
    fn stack1_convert_keys_mirror_stack_schema() {
        let mut svc: Vec<&str> = rows_of(KeyClass::Convert)
            .into_iter()
            .filter_map(|p| p.strip_prefix("services.*."))
            .filter(|k| !k.contains('.'))
            .collect();
        svc.sort_unstable();
        let mut want = vec![
            "image",
            "command",
            "entrypoint",
            "environment",
            "env_file",
            "ports",
            "networks",
            "volumes",
            "depends_on",
            "healthcheck",
            "restart",
            "secrets",
            "configs",
            "labels",
            "ulimits",
            "shm_size",
            "tmpfs",
            "devices",
            "profiles",
            "deploy",
            "container_name",
            "working_dir",
            "cap_drop",
            "cap_add",
            "security_opt",
            "stdin_open",
            "tty",
            "stop_signal",
            "stop_grace_period",
        ];
        want.sort_unstable();
        assert_eq!(svc, want);
        for t in [
            "name", "services", "networks", "volumes", "secrets", "configs",
        ] {
            assert_eq!(classify_key_path(t), KeyClass::Convert, "{t}");
        }
    }

    /// STACK-3: 表に無い・入れ物の子は Unrecognized。トップレベル profiles は unsupported-yet。
    #[test]
    fn stack3_unrecognized_fallthrough() {
        for p in [
            "",
            "unknown",
            "services.*.no_such_key",
            "services.*.log_driver",
            "services.*.healthcheck.test",
            "networks.*.ipam.config",
            "models.*",
        ] {
            assert_eq!(classify_key_path(p), KeyClass::Unrecognized, "{p:?}");
        }
        assert_eq!(classify_key_path("profiles"), KeyClass::ErrorUnsupportedYet);
    }

    /// #3614・#4695・STACK-3・D-16: 追加した compose-spec 既知キーは葉で、子の行を持たない。
    /// 6 キーは ErrorIncompatible、ほかは ErrorUnsupportedYet。
    #[test]
    fn stack3_3614_added_rows_are_leaves() {
        let incompatible = [
            "services.*.use_api_socket",
            "services.*.provider",
            "models",
            "services.*.models",
            "services.*.runtime",
            "services.*.credential_spec",
        ];
        let unsupported = [
            "jobs",
            "services.*.develop",
            "services.*.post_start",
            "services.*.gpus",
            "networks.*.ipam",
            "networks.*.name",
            "volumes.*.labels",
            "secrets.*.name",
            "configs.*.content",
            "services.*.deploy.mode",
            "services.*.deploy.rollback_config",
            "services.*.deploy.resources.reservations.cpus",
        ];
        let rows = incompatible
            .map(|p| (p, KeyClass::ErrorIncompatible))
            .into_iter()
            .chain(unsupported.map(|p| (p, KeyClass::ErrorUnsupportedYet)));
        for (p, want) in rows {
            assert_eq!(
                KEY_CLASS_TABLE.iter().filter(|(t, _)| *t == p).count(),
                1,
                "{p}"
            );
            let c = classify_key_path(p);
            assert_eq!(c, want, "{p}");
            assert!(c.is_error(), "{p}");
            let child = format!("{p}.");
            assert!(
                KEY_CLASS_TABLE.iter().all(|(t, _)| !t.starts_with(&child)),
                "{p} must stay a leaf row"
            );
        }
    }

    /// REPAIR-12・#4637: `UNSCANNED_KEY_PREFIXES` は走査器が降りない Convert 行（表に子の行を持たない）だけ。
    /// 旧値 `services.*.deploy.resources` は子の行（`limits`・`reservations`）があり降りるため載せない。
    #[test]
    fn repair12_unscanned_prefixes_match_scan_descent() {
        for p in UNSCANNED_KEY_PREFIXES {
            let row = KEY_CLASS_TABLE.iter().find(|(q, _)| q == p);
            assert_eq!(row.map(|(_, c)| *c), Some(KeyClass::Convert), "{p}");
            let child = format!("{p}.");
            assert!(
                KEY_CLASS_TABLE.iter().all(|(q, _)| !q.starts_with(&child)),
                "{p} has child rows"
            );
        }
        // 否定側: 子の行がある段は降りるので載せない。
        let resources = "services.*.deploy.resources";
        assert!(
            KEY_CLASS_TABLE
                .iter()
                .any(|(q, _)| q.starts_with(&format!("{resources}.")))
        );
        assert!(!UNSCANNED_KEY_PREFIXES.contains(&resources));
    }

    /// #4637: 拡張キーの親は UNSCANNED の段（名前の段 `.*` を除く）に一致する。
    #[test]
    fn extension_key_parents_are_unscanned_levels() {
        for p in EXTENSION_KEY_PARENTS {
            let base = p.strip_suffix(".*").unwrap_or(p);
            assert!(UNSCANNED_KEY_PREFIXES.contains(&base), "{p}");
        }
    }

    /// REPAIR-12: 表の整合（重複なし・往復一致・Unrecognized/x-/空セグメントの行なし）。
    #[test]
    fn repair12_table_integrity() {
        for (i, (p, c)) in KEY_CLASS_TABLE.iter().enumerate() {
            assert!(
                KEY_CLASS_TABLE[i + 1..].iter().all(|(q, _)| q != p),
                "dup {p}"
            );
            assert_eq!(classify_key_path(p), *c, "{p}");
            assert_ne!(*c, KeyClass::Unrecognized, "{p}");
            assert!(
                p.split('.').all(|s| !s.is_empty() && !s.starts_with("x-")),
                "{p}"
            );
        }
    }

    /// STACK-3: 語彙・重さ・is_error。
    #[test]
    fn stack3_class_labels_and_severity() {
        let all = [
            (KeyClass::Convert, "convert", false),
            (KeyClass::Warning, "warning", false),
            (KeyClass::ErrorUnsupportedYet, "error-unsupported-yet", true),
            (KeyClass::Unrecognized, "unrecognized", true),
            (KeyClass::ErrorIncompatible, "error-incompatible", true),
        ];
        for (n, (c, s, e)) in all.iter().enumerate() {
            assert_eq!(c.as_str(), *s);
            assert_eq!(c.to_string(), *s);
            assert_eq!(c.is_error(), *e);
            assert_eq!(usize::from(c.severity()), n);
        }
        assert_eq!(
            KeyClass::ErrorUnsupportedYet.heavier(KeyClass::ErrorIncompatible),
            KeyClass::ErrorIncompatible
        );
        assert_eq!(
            KeyClass::ErrorIncompatible.heavier(KeyClass::Warning),
            KeyClass::ErrorIncompatible
        );
    }

    /// D-16: Docker ソケットの bind mount の検出。
    #[test]
    fn stack3_docker_socket_bind() {
        assert!(is_docker_socket_bind(
            "/var/run/docker.sock:/var/run/docker.sock"
        ));
        assert!(is_docker_socket_bind(
            "//./pipe/docker_engine://./pipe/docker_engine"
        ));
        assert!(!is_docker_socket_bind("./data:/data"));
        assert!(!is_docker_socket_bind(
            "/var/run/docker.sock.backup:/backup"
        ));
        assert!(!is_docker_socket_bind("./dummy:/var/run/docker.sock"));
        assert!(!is_docker_socket_bind("/var/run/docker.sock"));
    }

    /// STACK-7・D-16: 案内は build とソケット bind のパスだけ。
    #[test]
    fn stack7_guidance_for_build_and_socket() {
        let b = incompatible_guidance("services.*.build").expect("build");
        assert_eq!(b.code(), "external-build");
        assert!(b.message().contains("external tool"));
        assert!(b.message().contains("reference it with image"));
        assert!(!b.message().contains("load it locally"));
        assert!(b.message().contains("push it to a registry"));
        assert!(b.message().contains("not supported yet"));
        let d = incompatible_guidance("services.*.volumes").expect("socket");
        assert_eq!(d.code(), "docker-socket");
        for p in [
            "services.*.privileged",
            "services.*.deploy.placement",
            "services.*.network_mode",
            "services.*.use_api_socket",
            "services.*.image",
            "",
        ] {
            assert_eq!(incompatible_guidance(p), None, "{p:?}");
        }
    }

    /// STACK-7: 文言は ASCII・非空で、code は一意。
    #[test]
    fn stack7_guidance_text_is_fixed_ascii() {
        let all = [
            IncompatibleGuidance::ExternalBuild,
            IncompatibleGuidance::DockerSocket,
        ];
        for g in all {
            assert!(g.message().is_ascii() && !g.message().is_empty());
            assert!(g.code().is_ascii() && !g.code().is_empty());
        }
        assert_ne!(all[0].code(), all[1].code());
    }

    /// D-16・STACK-7: ソケットのマウント元の判定。
    #[test]
    fn stack7_docker_socket_source() {
        for s in [
            "/var/run/docker.sock",
            "/run/docker.sock",
            "//./pipe/docker_engine",
            r"\\.\pipe\docker_engine",
        ] {
            assert!(is_docker_socket_source(s), "{s}");
        }
        for s in [
            "/var/run/docker.sock.backup",
            "./docker.sock",
            "docker.sock",
            "",
        ] {
            assert!(!is_docker_socket_source(s), "{s}");
        }
        assert!(is_docker_socket_bind("/run/docker.sock:/s"));
    }
}

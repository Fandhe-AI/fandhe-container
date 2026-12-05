//! compose 文書のキーパス走査器（TASK-151.6・STACK-3・REPAIR-12・MS-12）。
//!
//! 役割: [`crate::compose_convert::parse_compose_yaml`] が返した展開済み文書を歩き、出会ったキーを
//! ユーザー定義名を `*` にした正規形のパスにして [`crate::classify::classify_key_path`] で分類し、
//! [`KeyOccurrences`] に集計する。呼び出し元は結合試験（`unrecognized` 0 件の機械照合）、
//! bin のレポート出力、`--downgrade`（TASK-182）を想定する。値の検証・変換は
//! [`crate::convert`] と `ValueDrops` の担当で、本モジュールは値を集計にも返り値にも載せない
//! （`environment` に資格情報が入りうるため）。
//!
//! # 降下規則（分類表 [`crate::classify::KEY_CLASS_TABLE`] から導き、表とずれないようにする）
//!
//! 1. トップレベルの各キーを記録する。
//! 2. 値がマッピングで、表に `<P>.*` の行がある階層（`services`・`networks`・`volumes`・`secrets`・
//!    `configs`）は、子キーをユーザー定義名とみなして `<P>.*` で記録し、その値へ降りる。名前はパスに入れない。
//! 3. それ以外のマッピングは、表に `<P>.` で始まる行があるときだけ子 `<P>.<key>` を記録して降りる。
//!    表に行のある段より下には降りない（`healthcheck`・`environment`・`labels`・`ulimits`・`depends_on`・
//!    `deploy.resources.limits`・`deploy.resources.reservations.devices` の中身・`x-*` の中身。
//!    [`crate::classify::UNSCANNED_KEY_PREFIXES`] と整合し、試験で機械照合する）。
//!    表に無い子（例 `deploy.resources.foo`）は記録して Unrecognized になる（fail-closed）。
//!    降りない段の `x-*`（[`crate::classify::EXTENSION_KEY_PARENTS`]）は `record_extension_keys` の doc を参照。
//! 4. シーケンスとスカラーには降りない（要素の変換は `convert` の担当）。型が想定と違っても panic しない。
//! 5. `network_mode` の値と `volumes` の Docker ソケット bind による重み付けは `record_entry` の doc を参照。
//!
//! 再帰の深さはパーサーの深さ予算に、異なるパスの数は [`crate::report::MAX_KEY_PATHS`] に縛られる。

use crate::classify::{
    EXTENSION_KEY_PARENTS, KEY_CLASS_TABLE, KeyClass, classify_key_path,
    classify_network_mode_value, is_docker_socket_bind, is_docker_socket_source,
};
use crate::compose_convert::{ComposeDocument, ComposeMapping, ComposeValue};
use crate::gpu_reservation::DEVICES_KEY_PATH;
use crate::report::KeyOccurrences;

const NETWORK_MODE: &str = "services.*.network_mode";
const SERVICE_VOLUMES: &str = "services.*.volumes";

/// 文書を走査してキーパス別の分類と出現数を集計する。値は集計に載せない。
pub fn collect_key_occurrences(doc: &ComposeDocument) -> KeyOccurrences {
    let mut occ = KeyOccurrences::new();
    scan_mapping(doc.root(), None, &mut occ);
    occ
}

/// 表に `prefix.` で始まる行があるか（その段に降りてよいか）。
fn table_has_prefix(prefix: &str) -> bool {
    KEY_CLASS_TABLE.iter().any(|(p, _)| {
        p.strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('.'))
    })
}

/// 表に `path` の行そのものがあるか。
fn table_has_row(path: &str) -> bool {
    KEY_CLASS_TABLE.iter().any(|(p, _)| *p == path)
}

/// 入力キー 1 個分をパスの 1 セグメントにする。`.`・`*`・`%` を符号化し、キー内の区切り文字や
/// ワイルドカードが分類表の階層として解釈されて fail-closed を回避されるのを防ぐ（STACK-3）。
/// 符号化後のセグメントは表のどの行にも一致せず、末尾セグメントの `x-` 判定にも `.` で割れない。
fn escape_segment(key: &str) -> String {
    let mut out = String::with_capacity(key.len());
    for c in key.chars() {
        match c {
            '%' => out.push_str("%25"),
            '.' => out.push_str("%2E"),
            '*' => out.push_str("%2A"),
            c => out.push(c),
        }
    }
    out
}

/// `parent`（正規形。トップレベルは `None`）の子キーを記録し、降りてよい値へ再帰する。
fn scan_mapping(map: &ComposeMapping, parent: Option<&str>, occ: &mut KeyOccurrences) {
    // 親に `<parent>.*` の行があれば、子キーはユーザー定義名として `*` に潰す。
    let wildcard = parent.is_some_and(|p| table_has_row(&format!("{p}.*")));
    for (key, value) in map.iter() {
        let path = match (parent, wildcard) {
            (None, _) => escape_segment(key),
            (Some(p), true) => format!("{p}.*"),
            (Some(p), false) => format!("{p}.{}", escape_segment(key)),
        };
        record_entry(&path, value, occ);
        record_extension_keys(&path, value, occ);
        if let ComposeValue::Mapping(child) = value
            && table_has_prefix(&path)
        {
            scan_mapping(child, Some(&path), occ);
        }
    }
}

/// `x-` で始まる子キーだけを `<parent>.<key>` で Warning として記録する。値の中へは降りない。
fn record_extension_children(parent: &str, map: &ComposeMapping, occ: &mut KeyOccurrences) {
    for (key, value) in map.iter() {
        if key.starts_with("x-") {
            record_entry(&format!("{parent}.{}", escape_segment(key)), value, occ);
        }
    }
}

/// 降りない段のうち compose-spec が `^x-` を許す位置（[`EXTENSION_KEY_PARENTS`]）の `x-*` を限定して記録する
/// （STACK-3）。直下の `x-*` に限って `<親>.<x-キー>` を記録する（利用者定義の名前の段は `*`。値の中へは降りない）。
/// 変換器は同じキーを drop に数えないため（無視してよいキー。Warning）、レポートに痕跡を残す役を担う。
/// 型が想定と違えば何も記録しない。さらに下へは降りない。
fn record_extension_keys(path: &str, value: &ComposeValue, occ: &mut KeyOccurrences) {
    if EXTENSION_KEY_PARENTS.contains(&path) {
        match value {
            // `devices` 自体はシーケンス。マッピングなら要素ではないので親として扱わない。
            ComposeValue::Mapping(m) if path != DEVICES_KEY_PATH => {
                record_extension_children(path, m, occ);
            }
            // シーケンスは GPU 予約の要素だけ（healthcheck 等がシーケンスなら親ではない）。
            ComposeValue::Sequence(items) if path == DEVICES_KEY_PATH => {
                for item in items {
                    if let ComposeValue::Mapping(m) = item {
                        record_extension_children(path, m, occ);
                    }
                }
            }
            _ => {}
        }
        return;
    }
    let named = format!("{path}.*");
    if EXTENSION_KEY_PARENTS.contains(&named.as_str())
        && let ComposeValue::Mapping(m) = value
    {
        for (_, child) in m.iter() {
            if let ComposeValue::Mapping(c) = child {
                record_extension_children(&named, c, occ);
            }
        }
    }
}

/// volumes の要素 1 個が Docker ソケットの bind か。short は文字列、long はマッピングの `source`。
fn is_socket_volume_entry(v: &ComposeValue) -> bool {
    match v {
        ComposeValue::Mapping(m) => m
            .get("source")
            .and_then(ComposeValue::as_str)
            .is_some_and(is_docker_socket_source),
        other => other.as_str().is_some_and(is_docker_socket_bind),
    }
}

/// 1 キーを分類して記録する。値で分類が決まる 2 つのキーだけ値を引く。
///
/// - `services.*.network_mode`: 値で分類を重くする（`host`・`container:` は error-incompatible）。
/// - `services.*.volumes`: 要素が Docker ソケットの bind なら error-incompatible として重く記録する
///   （記録は 1 回。D-16・STACK-7）。short syntax は文字列のマウント元、long syntax はマッピングの
///   `source` で判定し、`type` は問わない（bind・npipe のどちらも対象。fail-closed）。
fn record_entry(path: &str, value: &ComposeValue, occ: &mut KeyOccurrences) {
    let mut class = classify_key_path(path);
    if path == NETWORK_MODE {
        class = class.heavier(classify_network_mode_value(value.as_str()));
    }
    if path == SERVICE_VOLUMES {
        let has_socket = value
            .as_sequence()
            .is_some_and(|items| items.iter().any(is_socket_volume_entry));
        if has_socket {
            class = class.heavier(KeyClass::ErrorIncompatible);
        }
    }
    // 出現数を正確に保つため、キーごとに 1 回だけ記録する。
    occ.record(path, class);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compose_convert::parse_compose_yaml;

    fn scan(yaml: &str) -> KeyOccurrences {
        collect_key_occurrences(&parse_compose_yaml(yaml).expect("fixture parses"))
    }

    /// STACK-3: サービス名は `*` に潰れ、名前はパスに入らない。
    #[test]
    fn service_names_collapse_to_wildcard() {
        let o = scan("services:\n  svcmarker:\n    image: a\n  other:\n    image: b\n");
        assert_eq!(o.get("services.*").map(|e| e.occurrences), Some(2));
        assert_eq!(o.get("services.*.image").map(|e| e.occurrences), Some(2));
        assert!(o.iter().all(|(p, _)| !p.contains("svcmarker")));
        assert_eq!(o.unrecognized_count(), 0);
    }

    /// STACK-3: 想定外の型でも panic せず、降りない。
    #[test]
    fn non_mapping_containers_do_not_descend() {
        let o = scan("services: 3\nnetworks:\n  n:\nvolumes: [a]\n");
        assert_eq!(o.get("services").map(|e| e.occurrences), Some(1));
        assert_eq!(o.get("networks.*").map(|e| e.occurrences), Some(1));
        assert_eq!(o.get("volumes").map(|e| e.occurrences), Some(1));
        assert_eq!(o.unrecognized_count(), 0);
        let o = scan("services:\n  a:\n    deploy: []\n");
        assert!(o.get("services.*.deploy").is_some());
    }

    /// REPAIR-12: 表に行のある段より下には降りない。表に無い子は fail-closed で Unrecognized。
    #[test]
    fn descends_only_where_table_has_rows() {
        let o = scan(
            "services:\n  a:\n    deploy:\n      resources:\n        limits:\n          cpus: '1'\n",
        );
        assert!(o.get("services.*.deploy.resources.limits").is_some());
        assert!(o.get("services.*.deploy.resources.limits.cpus").is_none());
        assert_eq!(o.unrecognized_count(), 0);
        let o = scan("services:\n  a:\n    deploy:\n      resources:\n        foo: 1\n");
        assert_eq!(o.unrecognized_count(), 1);
    }

    /// STACK-3: `deploy.resources` の子の分類と、降りない段の下を記録しないこと。
    #[test]
    fn stack3_deploy_resources_children_classified() {
        let o = scan(
            "services:\n  a:\n    deploy:\n      resources:\n        foo: 1\n        limits: {cpus: '1', bar: 2}\n        reservations:\n          cpus: 1\n          devices: [{driver: nvidia, qux: 1}]\n",
        );
        let class = |p: &str| o.get(p).map(|e| e.class);
        assert_eq!(
            class("services.*.deploy.resources.limits"),
            Some(KeyClass::Convert)
        );
        assert_eq!(
            class("services.*.deploy.resources.reservations"),
            Some(KeyClass::Convert)
        );
        assert_eq!(
            class("services.*.deploy.resources.reservations.devices"),
            Some(KeyClass::Convert)
        );
        assert_eq!(
            class("services.*.deploy.resources.reservations.cpus"),
            Some(KeyClass::ErrorUnsupportedYet)
        );
        assert_eq!(
            class("services.*.deploy.resources.foo"),
            Some(KeyClass::Unrecognized)
        );
        assert!(o.get("services.*.deploy.resources.limits.cpus").is_none());
        assert!(o.get("services.*.deploy.resources.limits.bar").is_none());
        assert!(
            o.get("services.*.deploy.resources.reservations.devices.qux")
                .is_none()
        );
    }

    /// STACK-3: 降りない段の `x-*` は Warning で記録する。名前の段は `*`、値の中へは降りない。
    #[test]
    fn stack3_extension_keys_recorded_as_warning() {
        let o = scan(
            "services:\n  a:\n    healthcheck: {test: [CMD, a], x-a: {inner: 1}}\n    depends_on:\n      db: {condition: service_started, x-c: 1}\n    ulimits:\n      nofile: {soft: 1, hard: 2, x-d: 1}\n    deploy:\n      resources:\n        limits: {x-b: 1}\n        reservations:\n          devices: [{driver: nvidia, x-e: 1}]\n",
        );
        for p in [
            "services.*.healthcheck.x-a",
            "services.*.deploy.resources.limits.x-b",
            "services.*.depends_on.*.x-c",
            "services.*.ulimits.*.x-d",
            "services.*.deploy.resources.reservations.devices.x-e",
        ] {
            let e = o.get(p).unwrap_or_else(|| panic!("missing {p}"));
            assert_eq!((e.class, e.occurrences), (KeyClass::Warning, 1), "{p}");
        }
        assert!(o.get("services.*.healthcheck.x-a.inner").is_none());
        assert!(
            o.iter()
                .all(|(p, _)| !p.contains("nofile") && !p.contains("db"))
        );
        assert_eq!(o.unrecognized_count(), 0);
    }

    /// STACK-3 陰性対照: 利用者のデータ側の `x-` や想定外の型では記録しない。
    #[test]
    fn stack3_extension_keys_not_recorded_for_user_data() {
        let o = scan(
            "services:\n  a:\n    environment: {x-foo: v}\n    labels: {x-l: v}\n    depends_on: {x-db: {condition: service_started}}\n    ulimits: {x-n: 1}\n",
        );
        assert!(o.iter().all(|(p, _)| !p.contains("x-")));
        let o = scan(
            "services:\n  a:\n    depends_on: [x-db]\n    ulimits: {nofile: 1}\n    healthcheck: [x-a]\n    deploy: {resources: {reservations: {devices: {x-e: 1}}}}\n",
        );
        assert!(o.iter().all(|(p, _)| !p.contains("x-")));
    }

    /// STACK-3: キー内の `.`・`*` を階層として解釈させて fail-closed を回避できない。
    #[test]
    fn dotted_or_star_keys_stay_unrecognized() {
        let o = scan("\"services.*.image\": x\nservices:\n  a:\n    \"unknown.x-note\": 1\n");
        assert_eq!(o.unrecognized_count(), 2);
        assert!(o.get("services.*.image").is_none());
        assert!(o.get("services").is_some());
    }

    /// STACK-3・D-16: ソケット bind があっても volumes の出現数は 1 回につき 1。
    #[test]
    fn socket_volumes_counted_once() {
        let o = scan("services:\n  a:\n    volumes:\n      - /var/run/docker.sock:/s\n");
        let e = o.get(SERVICE_VOLUMES).expect("recorded");
        assert_eq!((e.class, e.occurrences), (KeyClass::ErrorIncompatible, 1));
    }

    /// STACK-7・D-16: long syntax のソケット bind も error-incompatible。混在しても出現数は 1。
    #[test]
    fn stack7_long_syntax_socket_bind_is_incompatible() {
        let o = scan(
            "services:\n  a:\n    volumes:\n      - {type: bind, source: /var/run/docker.sock, target: /s}\n      - /var/run/docker.sock:/t\n",
        );
        let e = o.get(SERVICE_VOLUMES).expect("recorded");
        assert_eq!((e.class, e.occurrences), (KeyClass::ErrorIncompatible, 1));
        let o = scan(
            "services:\n  a:\n    volumes:\n      - {type: bind, source: ./data, target: /d}\n",
        );
        assert_eq!(
            o.get(SERVICE_VOLUMES).map(|e| e.class),
            Some(KeyClass::Convert)
        );
    }

    /// STACK-3・D-16: network_mode の値で分類が重くなる。文字列でない値は unsupported-yet。
    #[test]
    fn network_mode_value_raises_class() {
        let o =
            scan("services:\n  a:\n    network_mode: host\n  b:\n    network_mode: 'service:a'\n");
        let e = o.get(NETWORK_MODE).expect("recorded");
        assert_eq!((e.class, e.occurrences), (KeyClass::ErrorIncompatible, 2));
        let o = scan("services:\n  a:\n    network_mode: 3\n");
        assert_eq!(
            o.get(NETWORK_MODE).map(|e| e.class),
            Some(KeyClass::ErrorUnsupportedYet)
        );
    }
}

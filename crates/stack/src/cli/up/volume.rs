//! `up` のボリュームの計画（STACK-1・STACK-8・CRI-7・TASK-155・MS-12・#4950）。副作用の無い純関数。
//!
//! `[volumes.<name>]` と `[services.<name>].volumes` を起動前に検証し、作るボリュームの実体名と、サービスごとの
//! マウントを決める。作成と attach は core に依存する cli が行う（`stack -> core` の辺は張らない）。
//!
//! - 受けるのは宣言済みの名前だけで、形は `名前:/先`・`名前:/先:ro`・`名前:/先:rw`。ホストのパス・匿名・ほかの
//!   オプション・`external`・`local` 以外の driver は `UNIMPLEMENTED`（黙って捨てない）
//! - サービス名・要素・実体名の長さと件数は、複製や確保の前に上限で断る（SEC-1）
//! - 実体名は `<project>.<名前>`。`ProjectName` は `.` を含まないので、別のプロジェクトと重ならない
//! - マウント先は絶対パスであることだけを見る。正規化・重複・予約先の検査は後続の配線で core の部品が行う
//! - 未実装（REPAIR-3）: `up` への配線。[`create_argv`](super::create_argv) は今も `volumes` を断る。
//!   driver の `io-share`（I/O 共有層への結線）も未対応で、`UNIMPLEMENTED` を返す

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::num::NonZeroU8;

use super::identity::{MAX_SERVICE_PART_LEN, ProjectName};
use crate::schema::{Service, Volume};

/// 実体名の最大バイト数。SSOT は core の `VolumeName`（`crates/core/src/traits/volume_provider.rs`）。
const MAX_VOLUME_NAME_LEN: usize = 255;

/// マウント先の最大バイト数。SSOT は core の `CONFIG_MAX_PATH_BYTES`（`crates/core/src/oci_runtime/config.rs`）。
const MAX_DESTINATION_LEN: usize = 4096;

/// `volumes` の要素 1 つの最大バイト数（`名前:/先:ro`）。
const MAX_ENTRY_LEN: usize = MAX_VOLUME_NAME_LEN + 1 + MAX_DESTINATION_LEN + ":ro".len();

/// 1 つのサービスの `volumes` の件数の上限。SSOT は core の `CONFIG_MAX_MOUNTS`（`crates/core/src/oci_runtime/config.rs`）。
pub const MAX_SERVICE_VOLUMES: usize = 1024;

/// 計画全体（全サービスの合計）のマウントの件数の上限。
pub const MAX_PLAN_VOLUMES: usize = 4096;

/// サービスの 1 つのボリュームのマウント。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeMount {
    volume: String,
    destination: String,
    read_only: bool,
}

impl VolumeMount {
    /// ボリュームの実体名（`<project>.<名前>`）。
    pub fn volume(&self) -> &str {
        &self.volume
    }

    /// コンテナ内のマウント先（絶対パス。正規化していない）。
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// 読み取り専用か。
    pub fn read_only(&self) -> bool {
        self.read_only
    }
}

/// ボリューム計画の失敗。
///
/// 名前は TOML 由来で untrusted のため `Display` に出さず、フィールドに生のまま残す（ERR-1・SEC-1）。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VolumePlanError {
    /// `volumes` の要素の形が不正（空の名前・相対の先・`:` の過不足など）。
    InvalidEntry { service: String },
    /// ホストのパスの bind・匿名ボリューム・未対応のオプション。
    UnsupportedEntry { service: String },
    /// 参照名が `[volumes]` に無い。
    NotDefined { service: String, volume: String },
    /// 名前の規則に反するか、実体名が長すぎる。
    InvalidName { volume: String },
    /// `external = true` か、`local` 以外の driver。
    UnsupportedVolume { volume: String },
    /// `volumes` の件数が [`MAX_SERVICE_VOLUMES`] か、合計が [`MAX_PLAN_VOLUMES`] を超えた。
    TooManyVolumes { service: String },
    /// サービス名か `volumes` の要素が長すぎる。値は複製しない。
    TooLong,
}

impl VolumePlanError {
    /// 機械可読なエラーコード。
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidEntry { .. }
            | Self::NotDefined { .. }
            | Self::InvalidName { .. }
            | Self::TooManyVolumes { .. }
            | Self::TooLong => "INVALID_ARGUMENT",
            Self::UnsupportedEntry { .. } | Self::UnsupportedVolume { .. } => "UNIMPLEMENTED",
        }
    }

    /// 固定の英語メッセージ（名前は含めない）。
    pub fn message(&self) -> &'static str {
        match self {
            Self::InvalidEntry { .. } => "service volume must be <name>:<absolute path>[:ro|:rw]",
            Self::UnsupportedEntry { .. } => {
                "host paths, anonymous volumes, and mount options other than ro and rw are not supported"
            }
            Self::NotDefined { .. } => "service references an undefined volume",
            Self::InvalidName { .. } => "volume name is malformed or too long",
            Self::UnsupportedVolume { .. } => {
                "external volumes and drivers other than local are not supported"
            }
            Self::TooManyVolumes { .. } => "too many service volumes",
            Self::TooLong => "service name or service volume is too long",
        }
    }

    /// 非ゼロ終了コード（ERR-2 の表: `UNIMPLEMENTED` は 8、`INVALID_ARGUMENT` は 2）。
    pub fn exit_code(&self) -> NonZeroU8 {
        let n = match self {
            Self::InvalidEntry { .. }
            | Self::NotDefined { .. }
            | Self::InvalidName { .. }
            | Self::TooManyVolumes { .. }
            | Self::TooLong => 2,
            Self::UnsupportedEntry { .. } | Self::UnsupportedVolume { .. } => 8,
        };
        NonZeroU8::new(n).unwrap_or(NonZeroU8::MIN)
    }
}

impl fmt::Display for VolumePlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for VolumePlanError {}

/// 検証済みのボリューム計画。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VolumePlan {
    required: BTreeSet<String>,
    mounts: BTreeMap<String, Vec<VolumeMount>>,
}

impl VolumePlan {
    /// 用意するボリュームの実体名（昇順・重複なし）。
    pub fn required(&self) -> impl Iterator<Item = &str> {
        self.required.iter().map(String::as_str)
    }

    /// `service` のマウント（書かれた順）。無ければ空。
    pub fn mounts_for(&self, service: &str) -> &[VolumeMount] {
        self.mounts.get(service).map_or(&[], Vec::as_slice)
    }
}

/// サービスの `volumes` と `[volumes]` を検証し、用意するボリュームとマウントを決める（STACK-8）。
///
/// 失敗したら何も用意しない前提で、起動の前に呼ぶ。参照されない定義は用意も検証もしない。
pub fn plan_volumes(
    project: &ProjectName,
    services: &BTreeMap<String, Service>,
    volumes: &BTreeMap<String, Volume>,
) -> Result<VolumePlan, VolumePlanError> {
    let mut plan = VolumePlan::default();
    let mut total = 0usize;
    for (service, spec) in services {
        // 長さと件数は TOML 由来で untrusted。複製と確保の前に上限で断る。
        if service.len() > MAX_SERVICE_PART_LEN
            || spec.volumes.iter().any(|v| v.len() > MAX_ENTRY_LEN)
        {
            return Err(VolumePlanError::TooLong);
        }
        total = total.saturating_add(spec.volumes.len());
        if spec.volumes.len() > MAX_SERVICE_VOLUMES || total > MAX_PLAN_VOLUMES {
            return Err(VolumePlanError::TooManyVolumes {
                service: service.clone(),
            });
        }
        let mut mounts = Vec::with_capacity(spec.volumes.len());
        for entry in &spec.volumes {
            let (name, destination, read_only) = parse_entry(service, entry)?;
            let def = volumes
                .get(name)
                .ok_or_else(|| VolumePlanError::NotDefined {
                    service: service.clone(),
                    volume: name.to_owned(),
                })?;
            let volume = volume_id(project, name)?;
            if def.external == Some(true) || !matches!(def.driver.as_deref(), None | Some("local"))
            {
                return Err(VolumePlanError::UnsupportedVolume {
                    volume: name.to_owned(),
                });
            }
            plan.required.insert(volume.clone());
            mounts.push(VolumeMount {
                volume,
                destination: destination.to_owned(),
                read_only,
            });
        }
        if !mounts.is_empty() {
            plan.mounts.insert(service.clone(), mounts);
        }
    }
    Ok(plan)
}

/// `名前:/先[:ro|:rw]` を（名前・先・読み取り専用か）へ分ける。
fn parse_entry<'a>(
    service: &str,
    entry: &'a str,
) -> Result<(&'a str, &'a str, bool), VolumePlanError> {
    let invalid = || VolumePlanError::InvalidEntry {
        service: service.to_owned(),
    };
    let unsupported = || VolumePlanError::UnsupportedEntry {
        service: service.to_owned(),
    };
    // ホストのパス（`/a`・`./a`・`../a`・`~/a`・`a/b`・`a\b`・`C:\a`・`C:/a:/b`）。
    let (source, rest) = entry.split_once(':').unwrap_or((entry, ""));
    let drive = source.len() == 1
        && source.bytes().all(|b| b.is_ascii_alphabetic())
        && (rest.starts_with('\\') || (rest.starts_with('/') && rest.contains(":/")));
    if drive || source.starts_with(['.', '~']) || source.contains(['/', '\\']) {
        return Err(unsupported());
    }
    let mut parts = entry.split(':');
    let (name, destination, option) = match (parts.next(), parts.next(), parts.next(), parts.next())
    {
        (Some(name), Some(destination), option, None) => (name, destination, option),
        _ => return Err(invalid()),
    };
    if name.is_empty() || !destination.starts_with('/') || destination.contains('\\') {
        return Err(invalid());
    }
    match option {
        None | Some("rw") => Ok((name, destination, false)),
        Some("ro") => Ok((name, destination, true)),
        Some("") => Err(invalid()),
        Some(_) => Err(unsupported()),
    }
}

/// 実体名を作る。名前の部分は空・先頭の `.` を拒み、文字集合と長さは core の `VolumeName` に合わせる。
fn volume_id(project: &ProjectName, name: &str) -> Result<String, VolumePlanError> {
    let valid = !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && project.as_str().len() + 1 + name.len() <= MAX_VOLUME_NAME_LEN;
    if !valid {
        return Err(VolumePlanError::InvalidName {
            volume: name.to_owned(),
        });
    }
    Ok(format!("{}.{name}", project.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::ComposeToml;

    fn plan(src: &str) -> Result<VolumePlan, VolumePlanError> {
        let p: ComposeToml = toml::from_str(src).expect("toml");
        let project = ProjectName::new("app").expect("project");
        plan_volumes(&project, &p.services, &p.volumes)
    }

    /// サービス `a` が `entry` を 1 つ使い、`db` を宣言した定義。
    fn one(entry: &str) -> Result<VolumePlan, VolumePlanError> {
        plan(&format!(
            "[services.a]\nimage=\"x\"\nvolumes=['{entry}']\n[volumes.db]\n"
        ))
    }

    #[track_caller]
    fn assert_err(
        result: Result<VolumePlan, VolumePlanError>,
        code: &str,
        exit: u8,
        message: &str,
    ) {
        let e = result.unwrap_err();
        assert_eq!(
            (e.code(), e.exit_code().get(), e.message()),
            (code, exit, message)
        );
    }

    const ENTRY: &str = "service volume must be <name>:<absolute path>[:ro|:rw]";
    const NAME: &str = "volume name is malformed or too long";
    const UNSUPPORTED: &str =
        "host paths, anonymous volumes, and mount options other than ro and rw are not supported";

    /// STACK-8: 形の崩れた指定は `INVALID_ARGUMENT`。
    #[test]
    fn stack_8_4950_malformed_entries_are_rejected() {
        for entry in [
            "",
            "db",
            "db:",
            ":/data",
            "db:data",
            "db:/d:",
            "db:/d:ro:x",
            "::",
            r"db:/a\b",
            r"db:rel\x",
            "d:/data:",
        ] {
            assert_err(one(entry), "INVALID_ARGUMENT", 2, ENTRY);
        }
    }

    /// STACK-8: ホストのパス・匿名・未対応のオプションは黙って捨てず `UNIMPLEMENTED`。
    #[test]
    fn stack_8_4950_unsupported_entries_are_rejected() {
        for entry in [
            "/host:/data",
            "/data",
            "./x:/data",
            "../x:/data",
            "~/x:/data",
            "a/b:/data",
            r"C:\x:/data",
            r"C:\x:/data:ro",
            "C:/x:/data",
            "C:/x:/data:ro",
            r"a\b:/data",
            "db:/data:z",
            "db:/data:ro,z",
            "db:/data:RO",
        ] {
            assert_err(one(entry), "UNIMPLEMENTED", 8, UNSUPPORTED);
        }
    }

    /// STACK-8: 1 文字のボリューム名はドライブ文字と取り違えない。
    #[test]
    fn stack_8_4950_one_letter_volume_is_not_a_drive() {
        let plan = plan("[services.a]\nimage=\"x\"\nvolumes=[\"d:/data:ro\"]\n[volumes.d]\n")
            .expect("plan");
        assert_eq!(plan.required().collect::<Vec<_>>(), ["app.d"]);
    }

    /// ERR-1: 失敗はどのサービス・どのボリュームのものかをフィールドで示す。
    #[test]
    fn stack_8_4950_errors_name_the_service_and_volume() {
        let (service, volume) = (|| "a".to_owned(), |v: &str| v.to_owned());
        assert_eq!(
            one("db"),
            Err(VolumePlanError::InvalidEntry { service: service() })
        );
        assert_eq!(
            one("/h:/d"),
            Err(VolumePlanError::UnsupportedEntry { service: service() })
        );
        assert_eq!(
            one("zz:/d"),
            Err(VolumePlanError::NotDefined {
                service: service(),
                volume: volume("zz")
            })
        );
        let def = |name: &str, body: &str| {
            plan(&format!(
                "[services.a]\nimage=\"x\"\nvolumes=[\"{name}:/d\"]\n[volumes.\"{name}\"]\n{body}\n"
            ))
        };
        assert_eq!(
            def("a b", ""),
            Err(VolumePlanError::InvalidName {
                volume: volume("a b")
            })
        );
        assert_eq!(
            def("db", "external=true"),
            Err(VolumePlanError::UnsupportedVolume {
                volume: volume("db")
            })
        );
    }

    /// STACK-8・SEC-1: 未宣言の参照と、パス要素にできない名前を断る。
    #[test]
    fn stack_8_4950_names_are_validated() {
        assert_err(
            one("zz:/data"),
            "INVALID_ARGUMENT",
            2,
            "service references an undefined volume",
        );
        let named = |name: &str| {
            plan(&format!(
                "[services.a]\nimage=\"x\"\nvolumes=[\"{name}:/d\"]\n[volumes.\"{name}\"]\n"
            ))
        };
        // 実体名は `app.` を足して 255 バイトまで。
        assert!(named(&"a".repeat(251)).is_ok());
        for name in [&"a".repeat(252), "a b", "あ", "@x"] {
            assert_err(named(name), "INVALID_ARGUMENT", 2, NAME);
        }
        // `parse_entry` が先に断る形も、名前の規則だけで断れる。
        let project = ProjectName::new("app").expect("project");
        for name in ["", ".", "..", ".x", "a/b"] {
            assert_eq!(
                volume_id(&project, name),
                Err(VolumePlanError::InvalidName {
                    volume: name.to_owned()
                })
            );
        }
    }

    /// STACK-8: `external` と `local` 以外の driver は未対応。
    #[test]
    fn stack_8_4950_external_and_other_drivers_are_unsupported() {
        for def in [
            "external=true",
            "driver=\"nfs\"",
            "driver=\"io-share\"",
            "driver=\"\"",
        ] {
            assert_err(
                plan(&format!(
                    "[services.a]\nimage=\"x\"\nvolumes=[\"db:/d\"]\n[volumes.db]\n{def}\n"
                )),
                "UNIMPLEMENTED",
                8,
                "external volumes and drivers other than local are not supported",
            );
        }
    }

    /// SEC-1: サービスごとの件数と合計を上限で断る（上限ちょうどは通す）。
    #[test]
    fn stack_8_4950_volume_counts_are_bounded() {
        let services = |counts: &[usize]| {
            let mut src = String::from("[volumes.db]\n");
            for (i, n) in counts.iter().enumerate() {
                let entries = "'db:/d',".repeat(*n);
                src += &format!("[services.s{i}]\nimage=\"x\"\nvolumes=[{entries}]\n");
            }
            plan(&src)
        };
        let max = MAX_SERVICE_VOLUMES;
        assert_eq!(MAX_PLAN_VOLUMES, max * 4);
        let ok = services(&[max; 4]).expect("at the limits");
        assert_eq!(ok.mounts_for("s3").len(), max);
        for (counts, service) in [(vec![max + 1], "s0"), (vec![max, max, max, max, 1], "s4")] {
            let e = services(&counts);
            assert_eq!(
                e,
                Err(VolumePlanError::TooManyVolumes {
                    service: service.to_owned()
                })
            );
            assert_err(e, "INVALID_ARGUMENT", 2, "too many service volumes");
        }
    }

    /// SEC-1: サービス名と要素の長さを上限で断る（上限ちょうどは通す）。
    #[test]
    fn stack_8_4950_string_lengths_are_bounded() {
        let run = |service: usize, destination: usize| {
            let (service, dir) = ("s".repeat(service), "d".repeat(destination - 1));
            // 実体名は `app.` を足して 255 バイト。
            let name = "v".repeat(MAX_VOLUME_NAME_LEN - 4);
            let p = plan(&format!(
                "[services.{service}]\nimage=\"x\"\nvolumes=['{name}:/{dir}:ro']\n[volumes.{name}]\n"
            ))?;
            Ok(p.mounts_for(&service)[0].destination().len())
        };
        // 名前の部分は `app.` の 4 バイトぶん短いので、要素の上限までに先の側が 4 バイト余る。
        let max = MAX_DESTINATION_LEN + 4;
        assert_eq!(run(MAX_SERVICE_PART_LEN, max), Ok(max));
        for (service, destination) in [(MAX_SERVICE_PART_LEN + 1, 1), (1, max + 1)] {
            assert_eq!(run(service, destination), Err(VolumePlanError::TooLong));
        }
    }

    /// ERR-1・SEC-1: 悪意ある名前でも `Display` は固定文になり、名前はフィールドに生のまま残る。
    #[test]
    fn stack_8_4950_error_display_hides_names() {
        for evil in crate::cli::evil_names() {
            let e = VolumePlanError::NotDefined {
                service: evil.clone(),
                volume: evil.clone(),
            };
            assert_eq!(e.to_string(), "service references an undefined volume");
            let VolumePlanError::NotDefined { service, volume } = e else {
                unreachable!()
            };
            assert_eq!((service, volume), (evil.clone(), evil));
        }
    }
}

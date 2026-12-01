//! `mounts[]` の暗黙の供給済み項目（`/proc`・`/dev`・`/dev/pts`・`/dev/shm`）の options を、宛先ごとの許可表で照合する
//! （#2347 の A-2・#4714・OCI-4・SEC-1・SEC-2・CORE-5・TASK-29 追補・MS-2）。
//!
//! # 役割と呼び出し元
//!
//! 暗黙の供給済みの項目は、config の値で載せ直さず、本ランタイムが既に供給しているマウントで満たす。受けてよいのは、
//! 供給済みの属性を緩めず、供給側で満たせない制限も求めない指定だけである。本モジュールはその判定を純粋関数
//! [`check_implicit_options`] と宛先を列挙する型 [`ImplicitTarget`] に固定する。分類は
//! `sysfs_mount::OciMountKind::of` が [`ImplicitTarget::of`] で行う。その起動の供給（devpts の `gid=` と `/dev/shm`）は
//! [`ImplicitSupply::for_launch`] が起動オプションと gid の写像から導く（#4716）。
//!
//! start は fork の前、bind mount の検証（`BindMountSet::from_mounts_accepting`）より先に [`check_implicit_mounts`] を
//! 呼び、許可表に収まる項目の位置を [`AcceptedImplicitMounts`] として bind の検証へ渡して読み飛ばさせる（何も載せない。
//! #4717）。収まらない項目は拒否し、start が launcher の監査 sink へ記録する（SEC-4）。供給を示さない launcher
//! （`ProcessLauncher::implicit_mount_supply` が `None`）では何も受けず、従来どおり bind の検証が `UNIMPLEMENTED` で
//! 拒否する（fail-closed）。`/dev/mqueue`・`/sys/fs/cgroup`・表に無い tmpfs は本モジュールの対象外で、bind の検証が
//! `UNIMPLEMENTED` で拒否する。`cfg` を付けず 3 OS でビルドし、syscall・ファイルシステムへのアクセスをしない（CLI-1）。
//!
//! 未完（#4718）: 本番の launcher では、start を通った暗黙の項目を launch の Landlock の規則生成（`landlock::rules`）が
//! まだ拒否する（`/dev`・`/dev/pts`・`/dev/shm` は `ImplicitMountConflict`。`InvalidArgument` で、launcher が宛先つきで
//! 監査 sink に残す）。
//! 受理が本番で起動まで通るのは、規則生成が本モジュールの受理を読み飛ばすようになってから（#4718）。
//!
//! # 許可表（供給側の値は `dev_mounts.rs`・`tmpfs.rs`・`sys.rs` の `DevptsCreate`・`exec::mount_proc`）
//!
//! | 宛先 | 制限の flag（供給側） | 値つき option（受ける値） | その他 |
//! | -- | -- | -- | -- |
//! | `/proc` | `nosuid`・`nodev`・`noexec` | なし | — |
//! | `/dev` | `nosuid` | `mode=755`・`size=65536k`（64 MiB） | `strictatime` |
//! | `/dev/pts` | `nosuid`・`noexec` | `mode=0620`・`ptmxmode=0666`・`gid=`（供給側が 5 を渡すときの 5 だけ） | `newinstance` |
//! | `/dev/shm` | `nosuid`・`nodev`・`noexec` | `mode=1777`・`size=`（供給する大きさと同じ値だけ） | — |
//!
//! - 制限の flag（`nosuid`・`nodev`・`noexec`）は、供給側が付けているときだけ受ける（付けていない制限を求める指定は
//!   黙って満たさない起動をせず拒否する。SEC-1）。反対の flag（`suid`・`dev`・`exec`）は、供給側が制限を付けていない
//!   ときだけ受ける（緩める指定は拒否する）
//! - `ro` は拒否する（どれも読み書きで供給する）。`rw` は受ける
//! - `/dev/shm` の供給を `--tmpfs /dev/shm` などで変えた起動では、config の `/dev/shm` の tmpfs の項目を拒否する
//!   （既定の属性で照合できないため。[`DevShmSupply::Customized`]）
//! - `--ipc=host`（`/dev/shm` の tmpfs を載せない構成）では、config の `/dev/shm` の tmpfs の項目を拒否する（載らないものを
//!   受けたことにしない。[`ImplicitMountErrorKind::DevShmNotSupplied`]。#4716）。bind の `/dev/shm` は本表の対象外で、
//!   `--ipc=host` でも受ける（#4888）
//! - 数値の先頭ゼロ（2 桁以上）は拒否する（カーネルは `size=`・`gid=` を基数 0 で読み、8 進になる）
//! - `/dev/shm` の `size=` が供給する大きさ（`--shm-size` か既定の 64 MiB）と違えば、`--shm-size` の経路を案内する固定文言
//!   で拒否する（[`ImplicitMountErrorKind::ShmSizeMismatch`]。#4715）
//! - `/dev/shm` に `size=` が無い指定（moby の既定）は受ける。供給する大きさは変えない（#4715 で確定。大きさは供給側のまま）
//! - 値は数値として比べる（`mode=` は 8 進、`size=` は `k`・`m`・`g` の接尾辞か単位なしのバイト数、`gid=` は 10 進）
//! - 表に無い option・同じ option の重複・形式不正は拒否する。件数と長さは config の解析が上限を検証済み
//!   （`CONFIG_MAX_MOUNT_OPTIONS`）
//!
//! 一次資料（runc・moby・runtime-spec の既定）との対応は `docs/design/oci-mounts-implicit-entries.md`「一次資料の確認」。

use std::fmt;

use super::config::OciMount;
use super::launch_options::{LaunchIpcMode, LaunchOptions};
use super::sysfs_mount::OciMountKind;
use crate::dev_mounts::{
    DEV_TMPFS_MODE, DEV_TMPFS_SIZE_BYTES, DEVPTS_MODE, DEVPTS_PTMXMODE, DevptsGid,
    ImplicitDevMount, ImplicitMountAttrs,
};
use crate::tmpfs::{DEV_SHM_PATH, TmpfsMode, TmpfsMountSpec};
use crate::traits::{ErrorCode, TraitError};

/// 暗黙の供給済みの宛先（列挙にない宛先は表現できない。REPAIR-2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ImplicitTarget {
    /// `/proc`（proc。`exec::mount_proc` が載せる）。
    Proc,
    /// `/dev` 系（tmpfs・devpts。`dev_mounts.rs` が載せる）。
    Dev(ImplicitDevMount),
}

impl ImplicitTarget {
    /// 正規化した宛先と type の組から分類する（一致しなければ `None`）。`/dev` 系の宛先と type は供給側の定義をそのまま使う。
    pub(crate) fn of_parts(destination: &str, fs_type: &str) -> Option<Self> {
        if destination == "/proc" {
            return (fs_type == "proc").then_some(Self::Proc);
        }
        ImplicitDevMount::ALL
            .iter()
            .find(|m| m.destination() == destination && m.fs_type() == fs_type)
            .map(|m| Self::Dev(*m))
    }

    /// 1 件の `mounts[]` から分類する（type が無ければ `None`）。
    pub(crate) fn of(m: &OciMount) -> Option<Self> {
        Self::of_parts(m.mount_destination().as_str(), m.fs_type()?)
    }

    /// 供給側の制限の属性。
    fn attrs(self) -> ImplicitMountAttrs {
        match self {
            // `exec::mount_proc`（`sys::mount_proc_at`）は MS_NOSUID | MS_NODEV | MS_NOEXEC で載せる。
            Self::Proc => ImplicitMountAttrs {
                read_only: false,
                nosuid: true,
                nodev: true,
                noexec: true,
            },
            Self::Dev(m) => m.attrs(),
        }
    }
}

/// 照合に使う、その起動での供給の値（launcher が [`ImplicitSupply::for_launch`] で導き、start へ渡す。#4717）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImplicitSupply {
    /// devpts に渡す `gid=`（5 か省略の 2 択。devpts の作成と同じ型。任意の gid を表せない）。
    pub(crate) devpts_gid: DevptsGid,
    /// `/dev/shm` の供給（既定の tmpfs か、コマンドラインのオプションで変えたものか）。
    pub(crate) dev_shm: DevShmSupply,
}

impl ImplicitSupply {
    /// 起動オプションと devpts の gid の決定から導く。`tty_gid_mapped` はコンテナ内 gid 5 が写像されているか
    /// （devpts に `gid=5` を渡すか）で、launcher は devpts の作成（`exec::devices`）と同じ規則で求める。
    pub fn for_launch(options: &LaunchOptions, tty_gid_mapped: bool) -> Self {
        Self {
            devpts_gid: if tty_gid_mapped {
                DevptsGid::Tty
            } else {
                DevptsGid::Omitted
            },
            dev_shm: DevShmSupply::for_launch(options),
        }
    }
}

/// その起動の `/dev/shm` の供給（#4714・SEC-1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DevShmSupply {
    /// 既定の tmpfs（`nosuid,nodev,noexec`・mode 1777）。大きさは `--shm-size` か既定の 64 MiB（バイト）。
    Default {
        /// 大きさ（バイト）。
        size_bytes: u64,
    },
    /// `--tmpfs /dev/shm` などで属性（`exec`・`ro`・mode・大きさ）を変えた供給。既定の属性で照合できないため、
    /// config の `/dev/shm` の tmpfs の項目は options に関わらず拒否する（黙って満たさない起動をしない）。
    Customized,
    /// `--ipc=host` で `/dev/shm` の tmpfs を載せない。config の `/dev/shm` の tmpfs の項目は options に関わらず拒否する
    /// （載らないものを受けたことにしない。#4716）。
    NotSupplied,
}

impl DevShmSupply {
    /// 起動オプションの IPC モードと tmpfs 集合から導く（#4716）。`--ipc=host` は [`Self::NotSupplied`]、pod の共有
    /// `/dev/shm` は [`Self::Customized`]。それ以外は
    /// 集合の `/dev/shm` が既定の属性（[`TmpfsMountSpec::default_dev_shm`]）と大きさ以外で同値なら [`Self::Default`]、
    /// 違う・無い・大きさが無いなら [`Self::Customized`]（照合できないものは拒否側へ倒す。SEC-1）。
    pub(crate) fn for_launch(options: &LaunchOptions) -> Self {
        if options.ipc() == LaunchIpcMode::Host {
            return Self::NotSupplied;
        }
        // pod の共有 `/dev/shm`（#4822）は保持役の tmpfs を載せ、既定の tmpfs の属性で照合できないため拒否側へ倒す。
        if options.pod_shm().is_some() {
            return Self::Customized;
        }
        let Some(spec) = options
            .tmpfs()
            .mounts()
            .iter()
            .find(|m| m.destination.as_str() == DEV_SHM_PATH)
        else {
            return Self::Customized;
        };
        match (TmpfsMountSpec::default_dev_shm(), spec.size) {
            (Ok(mut default), Some(size)) => {
                default.size = Some(size);
                if *spec == default {
                    Self::Default {
                        size_bytes: size.bytes(),
                    }
                } else {
                    Self::Customized
                }
            }
            _ => Self::Customized,
        }
    }
}

/// 拒否の種類（固定の英文に写す。config の値を含めない。ERR-1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub(crate) enum ImplicitMountErrorKind {
    /// 許可表に無い option。
    UnsupportedOption,
    /// 供給側が付けていない制限（`ro`・付けていない `nosuid` / `nodev` / `noexec`）を求める。
    StrongerRestriction,
    /// 供給側の制限を緩める（`suid`・`dev`・`exec`）。
    LooseningRestriction,
    /// 値つき option の値が供給側の値と違う。
    ValueMismatch,
    /// 値の形式が不正（空・数値でない・桁あふれ）。
    MalformedValue,
    /// 同じ option が 2 回以上ある。
    DuplicateOption,
    /// その宛先の供給がコマンドラインのオプションで変えられている（既定の属性で照合できない）。
    CustomizedSupply,
    /// `/dev/shm` の `size=` が供給する大きさ（`--shm-size` か既定の 64 MiB）と違う。大きさは `--shm-size` で決める
    /// （#4715。config の値で載せ直さない）。
    ShmSizeMismatch,
    /// `--ipc=host` で `/dev/shm` の tmpfs を載せない起動に、config の `/dev/shm` の tmpfs の項目がある（#4716）。
    DevShmNotSupplied,
    /// config に `/dev/shm` の tmpfs の項目と bind の項目が両方ある（bind が既定の tmpfs を置き換えるため、tmpfs の
    /// 項目を受けたことにしない。#4717）。
    DevShmBindConflict,
}

/// 暗黙の供給済み項目の options の拒否（位置と種類だけを持つ）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ImplicitMountError {
    index: usize,
    kind: ImplicitMountErrorKind,
}

impl ImplicitMountError {
    /// `mounts[]` の位置。
    pub(crate) fn index(&self) -> usize {
        self.index
    }

    /// 拒否の種類（試験の照合用）。
    #[cfg(test)]
    pub(crate) fn kind(&self) -> ImplicitMountErrorKind {
        self.kind
    }

    /// 構造化エラーへ写す（いずれも `InvalidArgument`）。
    pub(crate) fn to_trait_error(self) -> TraitError {
        TraitError::new(ErrorCode::InvalidArgument, self.to_string())
    }
}

impl fmt::Display for ImplicitMountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self.kind {
            ImplicitMountErrorKind::UnsupportedOption => {
                "option is not supported for an implicitly supplied mount"
            }
            ImplicitMountErrorKind::StrongerRestriction => {
                "option requests a restriction the implicitly supplied mount does not have"
            }
            ImplicitMountErrorKind::LooseningRestriction => {
                "option would lift a restriction of the implicitly supplied mount"
            }
            ImplicitMountErrorKind::ValueMismatch => {
                "option value differs from the implicitly supplied mount"
            }
            ImplicitMountErrorKind::MalformedValue => "option value is malformed",
            ImplicitMountErrorKind::DuplicateOption => "option is specified more than once",
            ImplicitMountErrorKind::CustomizedSupply => {
                "the implicitly supplied mount is customized by a command-line option"
            }
            ImplicitMountErrorKind::ShmSizeMismatch => {
                "/dev/shm size is controlled by --shm-size and differs from the config"
            }
            ImplicitMountErrorKind::DevShmNotSupplied => "/dev/shm is not mounted with --ipc=host",
            ImplicitMountErrorKind::DevShmBindConflict => {
                "/dev/shm is specified both as a tmpfs and as a bind mount"
            }
        };
        write!(f, "mounts[{}]: {what}", self.index)
    }
}

/// `mounts[index]` の options が `target` の許可表に収まるかを照合する（受けるなら `Ok`）。最初の違反を返す。
pub(crate) fn check_implicit_options(
    index: usize,
    target: ImplicitTarget,
    options: &[String],
    supply: ImplicitSupply,
) -> Result<(), ImplicitMountError> {
    let err = |kind| ImplicitMountError { index, kind };
    if target == ImplicitTarget::Dev(ImplicitDevMount::DevShm) {
        match supply.dev_shm {
            DevShmSupply::Default { .. } => {}
            DevShmSupply::Customized => return Err(err(ImplicitMountErrorKind::CustomizedSupply)),
            DevShmSupply::NotSupplied => {
                return Err(err(ImplicitMountErrorKind::DevShmNotSupplied));
            }
        }
    }
    let attrs = target.attrs();
    let mut seen: Vec<&str> = Vec::with_capacity(options.len());
    for opt in options {
        let key = opt.split_once('=').map_or(opt.as_str(), |(k, _)| k);
        if seen.contains(&key) {
            return Err(err(ImplicitMountErrorKind::DuplicateOption));
        }
        seen.push(key);
        let value = opt.split_once('=').map(|(_, v)| v);
        match (key, value) {
            ("rw", None) => {}
            ("ro", None) => return Err(err(ImplicitMountErrorKind::StrongerRestriction)),
            ("nosuid" | "nodev" | "noexec" | "suid" | "dev" | "exec", None) => {
                let (supplied, restrict) = match key {
                    "nosuid" => (attrs.nosuid, true),
                    "nodev" => (attrs.nodev, true),
                    "noexec" => (attrs.noexec, true),
                    "suid" => (attrs.nosuid, false),
                    "dev" => (attrs.nodev, false),
                    _ => (attrs.noexec, false),
                };
                match (restrict, supplied) {
                    (true, false) => return Err(err(ImplicitMountErrorKind::StrongerRestriction)),
                    (false, true) => return Err(err(ImplicitMountErrorKind::LooseningRestriction)),
                    _ => {}
                }
            }
            (_, Some(v)) => check_value(target, key, v, supply).map_err(err)?,
            (_, None) => check_flag(target, key).map_err(err)?,
        }
    }
    Ok(())
}

/// 値の無い、制限以外の flag（`strictatime`・`newinstance`）。
fn check_flag(target: ImplicitTarget, key: &str) -> Result<(), ImplicitMountErrorKind> {
    // 宛先は網羅の `match` にする（宛先が増えたら許可表の更新漏れをコンパイルで止める。REPAIR-2）。
    let allowed = match target {
        ImplicitTarget::Proc => false,
        ImplicitTarget::Dev(ImplicitDevMount::Dev) => key == "strictatime",
        ImplicitTarget::Dev(ImplicitDevMount::DevPts) => key == "newinstance",
        ImplicitTarget::Dev(ImplicitDevMount::DevShm) => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(ImplicitMountErrorKind::UnsupportedOption)
    }
}

/// 値つき option（`mode=`・`size=`・`ptmxmode=`・`gid=`）。
fn check_value(
    target: ImplicitTarget,
    key: &str,
    value: &str,
    supply: ImplicitSupply,
) -> Result<(), ImplicitMountErrorKind> {
    let expect = |ok: bool| {
        if ok {
            Ok(())
        } else {
            Err(ImplicitMountErrorKind::ValueMismatch)
        }
    };
    let unsupported = Err(ImplicitMountErrorKind::UnsupportedOption);
    // 宛先は網羅の `match` にする（宛先が増えたら許可表の更新漏れをコンパイルで止める。REPAIR-2）。
    match target {
        ImplicitTarget::Proc => unsupported,
        ImplicitTarget::Dev(ImplicitDevMount::Dev) => match key {
            "mode" => expect(parse_octal(value)? == DEV_TMPFS_MODE),
            "size" => expect(parse_size(value)? == DEV_TMPFS_SIZE_BYTES),
            _ => unsupported,
        },
        ImplicitTarget::Dev(ImplicitDevMount::DevPts) => match key {
            "mode" => expect(parse_octal(value)? == DEVPTS_MODE),
            "ptmxmode" => expect(parse_octal(value)? == DEVPTS_PTMXMODE),
            "gid" => expect(Some(parse_decimal(value)?) == supply.devpts_gid.value()),
            _ => unsupported,
        },
        ImplicitTarget::Dev(ImplicitDevMount::DevShm) => match key {
            "mode" => expect(parse_octal(value)? == TmpfsMode::DEFAULT.bits()),
            "size" => match supply.dev_shm {
                DevShmSupply::Default { size_bytes } => {
                    if parse_size(value)? == size_bytes {
                        Ok(())
                    } else {
                        Err(ImplicitMountErrorKind::ShmSizeMismatch)
                    }
                }
                // `check_implicit_options` が options を見る前に拒否済み（網羅のための腕）。
                DevShmSupply::Customized => Err(ImplicitMountErrorKind::CustomizedSupply),
                DevShmSupply::NotSupplied => Err(ImplicitMountErrorKind::DevShmNotSupplied),
            },
            _ => unsupported,
        },
    }
}

/// 8 進のモード（1〜4 桁）。
fn parse_octal(value: &str) -> Result<u32, ImplicitMountErrorKind> {
    if value.is_empty() || value.len() > 4 || !value.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(ImplicitMountErrorKind::MalformedValue);
    }
    u32::from_str_radix(value, 8).map_err(|_| ImplicitMountErrorKind::MalformedValue)
}

/// 10 進の整数（u32）。2 桁以上で先頭が `0` のものは拒否する（カーネルは基数 0 で読み、8 進になるため）。
fn parse_decimal(value: &str) -> Result<u32, ImplicitMountErrorKind> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return Err(ImplicitMountErrorKind::MalformedValue);
    }
    value
        .parse()
        .map_err(|_| ImplicitMountErrorKind::MalformedValue)
}

/// tmpfs の `size=`（単位なしはバイト、`k`・`m`・`g` は 1024 の冪。`%` 指定は受けない）。2 桁以上で先頭が `0` の
/// ものは拒否する（tmpfs の `memparse` は基数 0 で読み、`064m` は 8 進の 52 MiB になる。10 進と読み違えない）。
fn parse_size(value: &str) -> Result<u64, ImplicitMountErrorKind> {
    let (digits, mul) = match value.as_bytes().last() {
        Some(b'k' | b'K') => (value.get(..value.len() - 1), 1024u64),
        Some(b'm' | b'M') => (value.get(..value.len() - 1), 1024 * 1024),
        Some(b'g' | b'G') => (value.get(..value.len() - 1), 1024 * 1024 * 1024),
        _ => (Some(value), 1),
    };
    let digits = digits.ok_or(ImplicitMountErrorKind::MalformedValue)?;
    if digits.is_empty()
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
    {
        return Err(ImplicitMountErrorKind::MalformedValue);
    }
    digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mul))
        .ok_or(ImplicitMountErrorKind::MalformedValue)
}

/// start が許可表で受けた暗黙の供給済み項目の `mounts[]` の位置（bind の検証が読み飛ばす。#4717）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct AcceptedImplicitMounts {
    indices: Vec<usize>,
}

impl AcceptedImplicitMounts {
    /// `index` の項目を受けたか。
    pub(crate) fn contains(&self, index: usize) -> bool {
        self.indices.contains(&index)
    }
}

/// `mounts[]` の暗黙の供給済み項目を、その起動の供給 `supply` の許可表で照合する（OCI-4・SEC-1・#4717）。
///
/// `supply` が `None`（供給を示さない launcher）なら何も受けない。`/dev/shm` の tmpfs の項目と bind の項目が併存すれば
/// tmpfs の項目の位置で拒否する（[`ImplicitMountErrorKind::DevShmBindConflict`]）。最初の違反を返す。件数は config の
/// 解析が上限を検証済み。
pub(crate) fn check_implicit_mounts(
    mounts: &[OciMount],
    supply: Option<ImplicitSupply>,
) -> Result<AcceptedImplicitMounts, ImplicitMountError> {
    let mut accepted = AcceptedImplicitMounts::default();
    let Some(supply) = supply else {
        return Ok(accepted);
    };
    let shm_bind = mounts.iter().any(|m| {
        OciMountKind::of(m) == OciMountKind::Bind && m.mount_destination().as_str() == DEV_SHM_PATH
    });
    for (index, m) in mounts.iter().enumerate() {
        if OciMountKind::of(m) != OciMountKind::ImplicitSupplied {
            continue;
        }
        let Some(target) = ImplicitTarget::of(m) else {
            continue;
        };
        if shm_bind && target == ImplicitTarget::Dev(ImplicitDevMount::DevShm) {
            return Err(ImplicitMountError {
                index,
                kind: ImplicitMountErrorKind::DevShmBindConflict,
            });
        }
        check_implicit_options(index, target, m.options(), supply)?;
        accepted.indices.push(index);
    }
    Ok(accepted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ImplicitMountErrorKind as K;

    const PROC: ImplicitTarget = ImplicitTarget::Proc;
    const DEV: ImplicitTarget = ImplicitTarget::Dev(ImplicitDevMount::Dev);
    const PTS: ImplicitTarget = ImplicitTarget::Dev(ImplicitDevMount::DevPts);
    const SHM: ImplicitTarget = ImplicitTarget::Dev(ImplicitDevMount::DevShm);
    const ROOTFUL: ImplicitSupply = ImplicitSupply {
        devpts_gid: DevptsGid::Tty,
        dev_shm: DevShmSupply::Default {
            size_bytes: 64 * 1024 * 1024,
        },
    };

    fn check(target: ImplicitTarget, opts: &[&str], supply: ImplicitSupply) -> Result<(), K> {
        let opts: Vec<String> = opts.iter().map(|s| (*s).to_owned()).collect();
        check_implicit_options(3, target, &opts, supply).map_err(|e| {
            assert_eq!(e.index(), 3);
            e.kind()
        })
    }

    /// OCI-4・#4714: 許可表は宛先を列挙する型で、宛先と type の組から一意に決まる。列挙に無い組は `None`。
    #[test]
    fn oci4_4714_target_of_parts() {
        assert_eq!(ImplicitTarget::of_parts("/proc", "proc"), Some(PROC));
        assert_eq!(ImplicitTarget::of_parts("/dev", "tmpfs"), Some(DEV));
        assert_eq!(ImplicitTarget::of_parts("/dev/pts", "devpts"), Some(PTS));
        assert_eq!(ImplicitTarget::of_parts("/dev/shm", "tmpfs"), Some(SHM));
        for (d, t) in [
            ("/proc", "tmpfs"),
            ("/dev/mqueue", "mqueue"),
            ("/sys/fs/cgroup", "cgroup"),
            ("/tmp", "tmpfs"),
            ("/dev/shm", "devpts"),
        ] {
            assert_eq!(ImplicitTarget::of_parts(d, t), None, "{d} {t}");
        }
    }

    /// OCI-4・SEC-1・#4714: runc の `Example()`・`ToRootless()` と moby の `DefaultLinuxSpec()` の各項目の options
    /// （#4712 の表）は受理される。rootless（`gid=` を外した devpts・gid を渡さない供給）も受理される。
    #[test]
    fn oci4_4714_standard_configs_are_accepted() {
        assert_eq!(check(PROC, &[], ROOTFUL), Ok(()));
        assert_eq!(check(PROC, &["nosuid", "noexec", "nodev"], ROOTFUL), Ok(()));
        let dev = ["nosuid", "strictatime", "mode=755", "size=65536k"];
        assert_eq!(check(DEV, &dev, ROOTFUL), Ok(()));
        let pts = [
            "nosuid",
            "noexec",
            "newinstance",
            "ptmxmode=0666",
            "mode=0620",
            "gid=5",
        ];
        assert_eq!(check(PTS, &pts, ROOTFUL), Ok(()));
        let rootless = ImplicitSupply {
            devpts_gid: DevptsGid::Omitted,
            ..ROOTFUL
        };
        assert_eq!(check(PTS, &pts[..5], rootless), Ok(()));
        let shm = ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"];
        assert_eq!(check(SHM, &shm, ROOTFUL), Ok(()));
        assert_eq!(check(SHM, &shm[..4], ROOTFUL), Ok(()), "moby has no size=");
        // 値の書き方の違い（先頭の 0・単位）は数値として同じなら受ける。
        assert_eq!(
            check(DEV, &["mode=0755", "size=64m", "rw"], ROOTFUL),
            Ok(())
        );
        assert_eq!(check(SHM, &["size=67108864"], ROOTFUL), Ok(()));
    }

    /// SEC-1・#4714: 供給側に無い制限（`ro`・付けていない `nodev` / `noexec`）を求める指定と、供給側の制限を緩める
    /// 指定（`suid`・`dev`・`exec`）は拒否する。供給側が制限を付けていない反対の flag は受ける。
    #[test]
    fn sec1_4714_restriction_flags() {
        assert_eq!(check(PROC, &["ro"], ROOTFUL), Err(K::StrongerRestriction));
        assert_eq!(
            check(DEV, &["noexec"], ROOTFUL),
            Err(K::StrongerRestriction)
        );
        assert_eq!(check(DEV, &["nodev"], ROOTFUL), Err(K::StrongerRestriction));
        assert_eq!(check(PTS, &["nodev"], ROOTFUL), Err(K::StrongerRestriction));
        assert_eq!(
            check(PROC, &["exec"], ROOTFUL),
            Err(K::LooseningRestriction)
        );
        assert_eq!(check(SHM, &["suid"], ROOTFUL), Err(K::LooseningRestriction));
        assert_eq!(check(SHM, &["dev"], ROOTFUL), Err(K::LooseningRestriction));
        assert_eq!(check(DEV, &["exec", "dev"], ROOTFUL), Ok(()));
    }

    /// OCI-4・SEC-1・#4714: 値が供給側と違う・表に無い option・形式不正・重複は拒否する。devpts の `gid=5` は、
    /// 供給側が gid を渡さない（rootless で写像に 5 が無い）ときは満たせないため拒否する。
    #[test]
    fn oci4_4714_values_unknown_malformed_duplicate() {
        assert_eq!(check(DEV, &["mode=700"], ROOTFUL), Err(K::ValueMismatch));
        assert_eq!(check(DEV, &["size=1g"], ROOTFUL), Err(K::ValueMismatch));
        assert_eq!(check(PTS, &["mode=0600"], ROOTFUL), Err(K::ValueMismatch));
        assert_eq!(
            check(PTS, &["ptmxmode=0000"], ROOTFUL),
            Err(K::ValueMismatch)
        );
        assert_eq!(check(PTS, &["gid=6"], ROOTFUL), Err(K::ValueMismatch));
        let rootless = ImplicitSupply {
            devpts_gid: DevptsGid::Omitted,
            ..ROOTFUL
        };
        assert_eq!(check(PTS, &["gid=5"], rootless), Err(K::ValueMismatch));
        assert_eq!(check(SHM, &["mode=0777"], ROOTFUL), Err(K::ValueMismatch));
        assert_eq!(
            check(SHM, &["size=131072k"], ROOTFUL),
            Err(K::ShmSizeMismatch)
        );
        let large = ImplicitSupply {
            dev_shm: DevShmSupply::Default {
                size_bytes: 128 * 1024 * 1024,
            },
            ..ROOTFUL
        };
        assert_eq!(check(SHM, &["size=131072k"], large), Ok(()));
        for opt in [
            "relatime",
            "uid=0",
            "nr_inodes=10",
            "ptmxmode=0666",
            "newinstance",
        ] {
            assert_eq!(
                check(SHM, &[opt], ROOTFUL),
                Err(K::UnsupportedOption),
                "{opt}"
            );
        }
        assert_eq!(
            check(PROC, &["mode=755"], ROOTFUL),
            Err(K::UnsupportedOption)
        );
        assert_eq!(
            check(PROC, &["hidepid=2"], ROOTFUL),
            Err(K::UnsupportedOption)
        );
        for opt in [
            "mode=",
            "mode=8",
            "mode=07555",
            "size=",
            "size=k",
            "size=50%",
            "size=1t",
        ] {
            assert_eq!(check(DEV, &[opt], ROOTFUL), Err(K::MalformedValue), "{opt}");
        }
        assert_eq!(
            check(DEV, &["size=99999999999999999999"], ROOTFUL),
            Err(K::MalformedValue)
        );
        assert_eq!(check(PTS, &["gid=-1"], ROOTFUL), Err(K::MalformedValue));
        assert_eq!(
            check(PTS, &["gid=4294967296"], ROOTFUL),
            Err(K::MalformedValue)
        );
        assert_eq!(check(DEV, &["size=65536K"], ROOTFUL), Ok(()));
        // 先頭ゼロはカーネルが 8 進で読むため受けない（`064m` は 52 MiB）。
        assert_eq!(check(SHM, &["size=064m"], ROOTFUL), Err(K::MalformedValue));
        assert_eq!(
            check(DEV, &["size=065536k"], ROOTFUL),
            Err(K::MalformedValue)
        );
        assert_eq!(check(PTS, &["gid=05"], ROOTFUL), Err(K::MalformedValue));
        assert_eq!(check(SHM, &["size=0"], ROOTFUL), Err(K::ShmSizeMismatch));
        assert_eq!(check(DEV, &["size=64M"], ROOTFUL), Ok(()));
        assert_eq!(
            check(DEV, &["exec", "noexec"], ROOTFUL),
            Err(K::StrongerRestriction)
        );
        assert_eq!(
            check(SHM, &["noexec", "exec"], ROOTFUL),
            Err(K::LooseningRestriction)
        );
        assert_eq!(
            check(DEV, &["nosuid", "nosuid"], ROOTFUL),
            Err(K::DuplicateOption)
        );
        assert_eq!(
            check(DEV, &["mode=755", "mode=755"], ROOTFUL),
            Err(K::DuplicateOption)
        );
    }

    /// SEC-1・#4714: `--tmpfs /dev/shm` などで `/dev/shm` の供給の属性を変えた起動では、既定の属性で照合できないため、
    /// config の `/dev/shm` の tmpfs の項目を options に関わらず拒否する（空の options・既定と同じ値でも）。ほかの宛先は
    /// 影響を受けない。
    #[test]
    fn sec1_4714_customized_dev_shm_is_rejected() {
        let custom = ImplicitSupply {
            dev_shm: DevShmSupply::Customized,
            ..ROOTFUL
        };
        assert_eq!(check(SHM, &[], custom), Err(K::CustomizedSupply));
        let std = ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"];
        assert_eq!(check(SHM, &std, custom), Err(K::CustomizedSupply));
        assert_eq!(check(DEV, &["nosuid", "mode=755"], custom), Ok(()));
    }

    /// OCI-4・SEC-1・#4716: `--ipc=host` では `/dev/shm` の tmpfs を載せないため、config の `/dev/shm` の tmpfs の項目は
    /// options に関わらず固定文言で拒否する（空の options・既定と同じ値でも）。ほかの宛先は影響を受けない。
    #[test]
    fn oci4_sec1_4716_ipc_host_rejects_dev_shm() {
        let host = ImplicitSupply {
            dev_shm: DevShmSupply::NotSupplied,
            ..ROOTFUL
        };
        assert_eq!(check(SHM, &[], host), Err(K::DevShmNotSupplied));
        let std = ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"];
        assert_eq!(check(SHM, &std, host), Err(K::DevShmNotSupplied));
        assert_eq!(check(DEV, &["nosuid", "mode=755"], host), Ok(()));
        assert_eq!(check(PROC, &["nosuid"], host), Ok(()));
        assert_eq!(check(PTS, &["gid=5"], host), Ok(()));
        let e = check_implicit_options(1, SHM, &[], host)
            .expect_err("ipc=host")
            .to_trait_error();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            e.message(),
            "mounts[1]: /dev/shm is not mounted with --ipc=host"
        );
    }

    /// OCI-4・SEC-1・#4716: 供給は起動オプションから導く。`--ipc=host` は載せない、既定と `--shm-size` は大きさつきの
    /// 既定、属性を変えた `/dev/shm` は照合できない側。
    #[test]
    fn oci4_sec1_4716_supply_for_launch() {
        use crate::injected_files::InjectedFileSet;
        use crate::tmpfs::{TmpfsMountSet, TmpfsSize};
        let opts =
            |tmpfs, ipc| LaunchOptions::new(tmpfs, InjectedFileSet::new(), ipc).expect("options");
        let host = opts(TmpfsMountSet::new(), LaunchIpcMode::Host);
        assert_eq!(DevShmSupply::for_launch(&host), DevShmSupply::NotSupplied);

        let mut t = TmpfsMountSet::new();
        t.ensure_default_dev_shm().expect("default");
        assert_eq!(
            DevShmSupply::for_launch(&opts(t, LaunchIpcMode::Private)),
            DevShmSupply::Default {
                size_bytes: crate::tmpfs::DEFAULT_DEV_SHM_SIZE_BYTES
            }
        );

        let size = TmpfsSize::from_bytes(256 * 1024 * 1024).expect("size");
        let mut t = TmpfsMountSet::new();
        t.push(TmpfsMountSpec::dev_shm(size).expect("spec"))
            .expect("push");
        assert_eq!(
            DevShmSupply::for_launch(&opts(t, LaunchIpcMode::Private)),
            DevShmSupply::Default {
                size_bytes: 256 * 1024 * 1024
            }
        );

        let mut custom = TmpfsMountSpec::default_dev_shm().expect("spec");
        custom.exec = true;
        let mut t = TmpfsMountSet::new();
        t.push(custom).expect("push");
        assert_eq!(
            DevShmSupply::for_launch(&opts(t, LaunchIpcMode::Private)),
            DevShmSupply::Customized
        );
    }

    /// OCI-4・SEC-1・#4715: `/dev/shm` の `size=` は供給する大きさ（`--shm-size` 未指定なら既定の 64 MiB）と同じ値だけ
    /// 受け、違えば `--shm-size` の経路を案内する固定文言で拒否する（config の値で載せ直さない）。`--shm-size` を指定した
    /// 起動では、その値と一致すれば受け、違えば拒否する。`size=` が無ければ受ける（大きさは供給側のまま）。
    #[test]
    fn oci4_4715_dev_shm_size_follows_shm_size() {
        let default = ImplicitSupply {
            dev_shm: DevShmSupply::Default {
                size_bytes: crate::tmpfs::DEFAULT_DEV_SHM_SIZE_BYTES,
            },
            ..ROOTFUL
        };
        assert_eq!(check(SHM, &["size=65536k"], default), Ok(()));
        assert_eq!(
            check(SHM, &["size=131072k"], default),
            Err(K::ShmSizeMismatch)
        );
        assert_eq!(check(SHM, &["nosuid", "mode=1777"], default), Ok(()));
        let shm_size_256m = ImplicitSupply {
            dev_shm: DevShmSupply::Default {
                size_bytes: 256 * 1024 * 1024,
            },
            ..ROOTFUL
        };
        assert_eq!(check(SHM, &["size=256m"], shm_size_256m), Ok(()));
        assert_eq!(check(SHM, &["size=262144k"], shm_size_256m), Ok(()));
        assert_eq!(
            check(SHM, &["size=65536k"], shm_size_256m),
            Err(K::ShmSizeMismatch)
        );
        let e = check_implicit_options(4, SHM, &["size=131072k".to_owned()], default)
            .expect_err("size differs")
            .to_trait_error();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            e.message(),
            "mounts[4]: /dev/shm size is controlled by --shm-size and differs from the config"
        );
    }

    /// ERR-1・#4714: 拒否の code と message は位置と固定の英文だけで、config の値を含めない。
    #[test]
    fn err1_4714_messages_are_fixed() {
        let cases = [
            (
                K::UnsupportedOption,
                "mounts[2]: option is not supported for an implicitly supplied mount",
            ),
            (
                K::StrongerRestriction,
                "mounts[2]: option requests a restriction the implicitly supplied mount does not have",
            ),
            (
                K::LooseningRestriction,
                "mounts[2]: option would lift a restriction of the implicitly supplied mount",
            ),
            (
                K::ValueMismatch,
                "mounts[2]: option value differs from the implicitly supplied mount",
            ),
            (K::MalformedValue, "mounts[2]: option value is malformed"),
            (
                K::DuplicateOption,
                "mounts[2]: option is specified more than once",
            ),
            (
                K::CustomizedSupply,
                "mounts[2]: the implicitly supplied mount is customized by a command-line option",
            ),
            (
                K::ShmSizeMismatch,
                "mounts[2]: /dev/shm size is controlled by --shm-size and differs from the config",
            ),
            (
                K::DevShmNotSupplied,
                "mounts[2]: /dev/shm is not mounted with --ipc=host",
            ),
            (
                K::DevShmBindConflict,
                "mounts[2]: /dev/shm is specified both as a tmpfs and as a bind mount",
            ),
        ];
        for (kind, msg) in cases {
            let e = ImplicitMountError { index: 2, kind }.to_trait_error();
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert_eq!(e.message(), msg);
        }
    }

    fn mounts(v: serde_json::Value) -> Vec<OciMount> {
        let v = serde_json::json!({"ociVersion": "1.2.0", "root": {"path": "rootfs"}, "mounts": v});
        crate::oci_runtime::parse_config_bytes(v.to_string().as_bytes())
            .expect("valid config")
            .mounts()
            .to_vec()
    }

    /// OCI-4・SEC-1・#4717: 許可表に収まる暗黙の項目の位置だけを受け、sysfs・bind・その他は受けない。供給を示さない
    /// （`None`）なら何も受けない。最初の違反を位置つきで返す。
    #[test]
    fn oci4_sec1_4717_check_implicit_mounts() {
        let m = mounts(serde_json::json!([
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["nosuid", "strictatime", "mode=755", "size=65536k"]},
            {"destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"]},
            {"destination": "/dev/mqueue", "type": "mqueue", "source": "mqueue"},
            {"destination": "/dev/shm", "type": "tmpfs", "source": "shm", "options": ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"]},
        ]));
        let got = check_implicit_mounts(&m, Some(ROOTFUL)).expect("accepted");
        assert_eq!(got.indices, vec![0, 1, 4]);
        assert_eq!(
            check_implicit_mounts(&m, None),
            Ok(AcceptedImplicitMounts::default())
        );
        let bad = mounts(serde_json::json!([
            {"destination": "/proc", "type": "proc", "source": "proc"},
            {"destination": "/dev", "type": "tmpfs", "source": "tmpfs", "options": ["mode=700"]},
            {"destination": "/dev/pts", "type": "devpts", "source": "devpts", "options": ["ro"]},
        ]));
        let e = check_implicit_mounts(&bad, Some(ROOTFUL)).expect_err("mismatch");
        assert_eq!((e.index(), e.kind()), (1, K::ValueMismatch));
    }

    /// OCI-4・SEC-1・#4717: `/dev/shm` の tmpfs の項目と bind の項目が併存すれば、並びに関わらず tmpfs の項目の位置で
    /// 拒否する（bind が既定の tmpfs を置き換えるため）。bind だけなら暗黙の項目は無く、何も受けない。
    #[test]
    fn oci4_sec1_4717_dev_shm_tmpfs_and_bind_conflict() {
        let tmpfs =
            serde_json::json!({"destination": "/dev/shm", "type": "tmpfs", "source": "shm"});
        let bind =
            serde_json::json!({"destination": "/dev/shm", "type": "bind", "source": "/data/shm"});
        for (list, at) in [
            (serde_json::json!([tmpfs.clone(), bind.clone()]), 0),
            (serde_json::json!([bind.clone(), tmpfs.clone()]), 1),
        ] {
            let e = check_implicit_mounts(&mounts(list), Some(ROOTFUL)).expect_err("conflict");
            assert_eq!((e.index(), e.kind()), (at, K::DevShmBindConflict));
        }
        let got = check_implicit_mounts(&mounts(serde_json::json!([bind])), Some(ROOTFUL));
        assert_eq!(got, Ok(AcceptedImplicitMounts::default()));
    }
}

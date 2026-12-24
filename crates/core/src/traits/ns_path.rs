//! namespace のパスの字句検査と、それを通した指定の型（NET-1・CRI-2・SEC-1）。
//!
//! 拡張点トレイトの型と実行層（`oci_runtime`）の両方が使うため、参照が一方向になるよう `traits` の側に置く。
//! ファイルは開かない（開いて固定・再検証するのは実行層）。

use std::path::{Path, PathBuf};

use super::types::{ErrorCode, TraitError};

/// パス長の上限（`CONFIG_MAX_PATH_BYTES` と同値）。
pub(crate) const PATH_MAX_BYTES: usize = 4096;

pub(crate) const MALFORMED_NETNS_PATH_MESSAGE: &str =
    "a netns join path must be absolute without .. components and within the length limit";

pub(crate) fn malformed_netns_path() -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, MALFORMED_NETNS_PATH_MESSAGE)
}

/// 絶対パスで、`.`・`..` を含まず、上限以内で NUL を含まないこと。
///
/// 対象は Linux のパス（`/` 区切り）で、ホスト OS に依存せず文字列で検査する（`Path::is_absolute` は Windows で
/// `/run/n` を絶対と見なさず、`Component::Prefix` の拒否も OS 依存のため使わない。3 OS 対応）。空要素（`//`・末尾の
/// `/`）はカーネルの解決と同じく畳んで許す。
pub(crate) fn check_netns_path(path: &Path) -> Result<(), TraitError> {
    let text = path.to_string_lossy();
    let bad = path.as_os_str().len() > PATH_MAX_BYTES
        || text.contains('\0')
        || !text.starts_with('/')
        || text.split('/').any(|seg| seg == "." || seg == "..");
    if bad {
        Err(malformed_netns_path())
    } else {
        Ok(())
    }
}

const MALFORMED_MESSAGE: &str =
    "a pod shm path must be /proc/<pid>/ns/mnt with a canonical positive pid";

fn malformed() -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, MALFORMED_MESSAGE)
}

/// `/proc/<pid>/ns/<kind>` の `<pid>` の部分（字句。`self` 等も返す）。形が違えば `None`。
pub(crate) fn proc_pid_token<'a>(path: &'a Path, kind: &str) -> Option<&'a str> {
    let text = path.to_str()?;
    let mut parts = text.strip_prefix("/proc/")?.split('/');
    let (pid, ns, leaf) = (parts.next()?, parts.next()?, parts.next()?);
    (parts.next().is_none() && ns == "ns" && leaf == kind && !pid.is_empty()).then_some(pid)
}

/// pod の `/dev/shm` の元の指定（保持役の mount namespace のパスと、その `/dev/shm` の tmpfs の素性。OS 非依存の純データ）。
///
/// 構築時に字句を検査する（パスは `/proc/<正の整数>/ns/mnt`・pid は 10 進の正準形、`dev`・`ino` は非 0）。
/// 本番の launcher の起動オプション（`LaunchOptions::with_pod_shm`）だけが受け取る。
/// fd は持たない（開いて固定するのは `start`。`PinnedPodShm`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PodShmSource {
    path: PathBuf,
    pid: u32,
    dev: u64,
    ino: u64,
}

impl PodShmSource {
    /// 字句を検査して作る。不合格は `InvalidArgument`（固定文言でパスを含めない）。
    pub fn new(path: PathBuf, dev: u64, ino: u64) -> Result<Self, TraitError> {
        let token = proc_pid_token(&path, "mnt").ok_or_else(malformed)?;
        let pid: u32 = token.parse().map_err(|_| malformed())?;
        // 正準形（先頭 0・`+` を許さない）で、1 以上。
        if pid == 0 || pid.to_string() != token {
            return Err(malformed());
        }
        if dev == 0 || ino == 0 {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "a pod shm identity must be non-zero",
            ));
        }
        Ok(Self {
            path,
            pid,
            dev,
            ino,
        })
    }

    /// 保持役の mount namespace のパス（`/proc/<pid>/ns/mnt`）。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 保持役の pid（パスの字句から取った値）。
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// 保持役の mount namespace の `/dev/shm`（tmpfs のルート）の `(st_dev, st_ino)`。
    pub fn identity(&self) -> (u64, u64) {
        (self.dev, self.ino)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(path: &str) -> Result<PodShmSource, TraitError> {
        PodShmSource::new(PathBuf::from(path), 48, 2)
    }

    /// CRI-2・CORE-3・SEC-1: 字句は `/proc/<正準な正の整数>/ns/mnt` だけを受け、pid と素性を具体値で返す。
    #[test]
    fn cri2_4822_source_accepts_only_proc_pid_ns_mnt() {
        let ok = source("/proc/1234/ns/mnt").expect("valid");
        assert_eq!(ok.path(), Path::new("/proc/1234/ns/mnt"));
        assert_eq!(ok.pid(), 1234);
        assert_eq!(ok.identity(), (48, 2));
        for bad in [
            "/proc/self/ns/mnt",
            "/proc/0/ns/mnt",
            "/proc/01234/ns/mnt",
            "/proc/+5/ns/mnt",
            "/proc/-5/ns/mnt",
            "/proc/4294967296/ns/mnt",
            "/proc//ns/mnt",
            "/proc/12/ns/user",
            "/proc/12/ns/mnt/",
            "/proc/12/ns/mnt/x",
            "/proc/12/../12/ns/mnt",
            "proc/12/ns/mnt",
            "/run/12/ns/mnt",
            "",
        ] {
            let e = source(bad).expect_err(bad);
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad}");
            assert_eq!(e.message(), MALFORMED_MESSAGE, "{bad}");
        }
        for (dev, ino) in [(0, 2), (48, 0)] {
            let e = PodShmSource::new(PathBuf::from("/proc/1/ns/mnt"), dev, ino).expect_err("zero");
            assert_eq!(e.message(), "a pod shm identity must be non-zero");
        }
    }

    /// 字句の取り出しは種別を区別する（user の join の path との pid 照合に使う）。
    #[test]
    fn cri2_4822_proc_pid_token_matches_the_kind() {
        assert_eq!(
            proc_pid_token(Path::new("/proc/77/ns/user"), "user"),
            Some("77")
        );
        assert_eq!(proc_pid_token(Path::new("/proc/77/ns/user"), "mnt"), None);
        assert_eq!(
            proc_pid_token(Path::new("/proc/self/ns/user"), "user"),
            Some("self")
        );
        assert_eq!(proc_pid_token(Path::new("/run/x"), "user"), None);
    }
}

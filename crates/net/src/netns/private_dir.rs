//! pin の置き場だけを private なマウントにする（NET-1・SEC-1・#5832）。
//!
//! systemd のホストの `/run` のように、状態ルートが shared なマウントの上にあると、pin が peer の mount namespace へ写る。
//! 置き場を自分自身へ bind し、その bind だけを `MS_PRIVATE`（`MS_REC` なし）にする。親のマウントの伝播は変えない。
//!
//! - bind は最後の切り離しの後も残る（ホストの再起動まで）。状態ルートを消す前に umount が要る
//! - bind そのものは親の peer・slave へ 1 件ずつ写る。umount すると写った分も消える。private にした後の pin は写らない
//! - 前提: 同じ置き場を使うプロセスは同じ mount namespace で動く。違うと、写った bind が相手の側の pin を隠しうる
//! - 置き場の (`st_dev`, `st_ino`) は bind の前後で同じ（記録・請求書の照合が頼る）

use std::ffi::CString;
use std::fs::{self, File};
use std::os::fd::AsRawFd as _;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use super::{
    PinDir, check_dir_propagation, check_propagation, file_mount_id, io_error, mount_entry_by_id,
    open_pin_dir, read_mountinfo, sys_error,
};
use crate::error::{NetError, NetErrorCode};
use crate::sys;

/// 置き場に対して次にすること。
#[derive(Debug, PartialEq, Eq)]
enum Plan {
    /// shared でない。何もしない。
    Ready,
    /// shared な親のマウントの中のただのディレクトリ。自分自身へ bind する。
    Bind,
    /// 自分自身への bind が shared のまま残っている（途中で止まった続き）。private にする。
    MakePrivate,
}

/// 置き場 `dir` が shared なマウントの上にあれば、置き場だけを private なマウントにする。
///
/// - 前提: 呼び出し側が、同じ置き場への並行の呼び出しと pin の作成を排他する（重なると bind が積み重なりうる）
/// - 戻り値: 置き場は shared でない。もう shared でなければ何も変えない（slave を含む）
/// - エラー: 置き場の検査に通らない・`/` である・下にマウントが残る（bind すると隠れる）・自分の bind でないものが
///   載っているなら、何も変えずに `FailedPrecondition`。`mount(2)` の失敗は errno のコードで返し、済んだ bind は残す（次の呼び出しが続きから行う）
pub fn make_dir_private(dir: &Path) -> Result<(), NetError> {
    let mut opened = open_pin_dir(dir)?;
    let mut next = plan_for(&opened)?;
    if next == Plan::Bind {
        let target = fd_path(&opened)?;
        sys::bind_mount(&target, &target).map_err(|e| sys_error("bind netns directory", e))?;
        // 開いてあった fd は bind の下を指すので、開き直す。
        let bound = open_pin_dir(dir)?;
        if bound.id != opened.id {
            return Err(refuse("netns directory changed while being bound"));
        }
        next = plan_for(&bound)?;
        opened = bound;
    }
    match next {
        Plan::Ready => Ok(()),
        Plan::Bind => Err(refuse("netns directory changed while being bound")),
        Plan::MakePrivate => {
            sys::make_mount_private(&fd_path(&opened)?)
                .map_err(|e| sys_error("make netns directory private", e))?;
            check_dir_propagation(&opened)
        }
    }
}

fn refuse(message: &str) -> NetError {
    NetError::new(NetErrorCode::FailedPrecondition, message)
}

/// 開いた置き場そのものを指すパス。`mount(2)` に渡す間のパスの差し替えを塞ぐ。
fn fd_path(dir: &PinDir) -> Result<CString, NetError> {
    CString::new(format!("/proc/self/fd/{}", dir.file.as_raw_fd()))
        .map_err(|_| NetError::new(NetErrorCode::Internal, "invalid netns directory path"))
}

fn plan_for(dir: &PinDir) -> Result<Plan, NetError> {
    let mount_id =
        |f: &File| file_mount_id(f).map_err(|e| io_error("read fdinfo of netns directory", &e));
    // マウントの根の `..` は、載っている先のディレクトリの親になる。
    let parent = File::open(dir.entry("..".as_ref()))
        .map_err(|e| io_error("open parent of netns directory", &e))?;
    let path = fs::read_link(format!("/proc/self/fd/{}", dir.file.as_raw_fd()))
        .map_err(|e| io_error("resolve netns directory", &e))?;
    plan(
        &read_mountinfo()?,
        mount_id(&dir.file)?,
        mount_id(&parent)?,
        &escape(path.as_os_str().as_bytes()),
    )
}

/// 次にすることを mountinfo から決める純粋関数。
///
/// - `mount`・`parent`: 置き場と、その親ディレクトリの mount ID。違えば置き場はマウントポイント
/// - `path`: 置き場の絶対パス（[`escape`] 済み）。`/` は全部のマウントを覆うので、伝播によらず断る
fn plan(mountinfo: &[u8], mount: u64, parent: u64, path: &[u8]) -> Result<Plan, NetError> {
    if path == b"/" {
        return Err(refuse("the root directory cannot hold netns pins"));
    }
    match check_propagation(mountinfo, mount) {
        Ok(()) => return Ok(Plan::Ready),
        Err(e) if e.code() != NetErrorCode::FailedPrecondition => return Err(e),
        Err(_) => {}
    }
    let below = mountinfo.split(|b| *b == b'\n').any(|line| {
        line.split(|b| *b == b' ')
            .nth(4)
            .and_then(|point| point.strip_prefix(path))
            .is_some_and(|rest| rest.starts_with(b"/"))
    });
    if below {
        return Err(refuse("mounts remain below the shared netns directory"));
    }
    if mount == parent {
        return Ok(Plan::Bind);
    }
    match is_self_bind(mountinfo, mount, parent, path) {
        Some(true) => Ok(Plan::MakePrivate),
        _ => Err(refuse("another mount covers the netns directory")),
    }
}

/// `mount` が、親のマウントの中の同じディレクトリを 1 回だけ bind したものか。行を読めなければ `None`。
///
/// 親のマウントの直接の子で、デバイスが同じで、見せている根が親のマウントから見た `path` と同じことで判定する。
fn is_self_bind(mountinfo: &[u8], mount: u64, parent: u64, path: &[u8]) -> Option<bool> {
    let own = mount_entry_by_id(mountinfo, mount).ok()?;
    let up = mount_entry_by_id(mountinfo, parent).ok()?;
    let trim = |f: &[u8]| f.strip_suffix(b"/").unwrap_or(f).to_vec();
    let below_parent = path.strip_prefix(trim(up.get(4)?).as_slice())?;
    if !below_parent.starts_with(b"/") {
        return Some(false);
    }
    let root = [trim(up.get(3)?).as_slice(), below_parent].concat();
    Some(own.get(1) == up.first() && own.get(2) == up.get(2) && *own.get(3)? == root.as_slice())
}

/// mountinfo のパスの欄と同じ形に、空白・タブ・改行・`\` を 8 進で書く。
fn escape(path: &[u8]) -> Vec<u8> {
    path.iter()
        .flat_map(|b| match b {
            b' ' | b'\t' | b'\n' | b'\\' => format!("\\{b:03o}").into_bytes(),
            _ => vec![*b],
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &[u8] = b"/run/fc/@netns";
    const RUN: &str = "30 22 0:25 / /run rw shared:2 - tmpfs tmpfs rw\n";

    /// `RUN` に `rows` を足した mountinfo での判定（`mount` は置き場の mount ID）。
    fn decide(rows: &str, mount: u64) -> Result<Plan, (NetErrorCode, String)> {
        plan(format!("{RUN}{rows}").as_bytes(), mount, 30, DIR)
            .map_err(|e| (e.code(), e.message().to_owned()))
    }

    fn refused(message: &str) -> Result<Plan, (NetErrorCode, String)> {
        Err((NetErrorCode::FailedPrecondition, message.to_owned()))
    }

    /// NET-1・#5832: ただのディレクトリは bind、途中で止まった自分の bind は続き、shared でなければ何もしない。
    #[test]
    fn net1_5832_plan_follows_the_mount_state() {
        assert_eq!(decide("", 30), Ok(Plan::Bind));
        let bind = |optional: &str| {
            format!("40 30 0:25 /fc/@netns /run/fc/@netns rw {optional}- tmpfs tmpfs rw\n")
        };
        assert_eq!(decide(&bind("shared:2 "), 40), Ok(Plan::MakePrivate));
        assert_eq!(decide(&bind(""), 40), Ok(Plan::Ready));
        assert_eq!(decide(&bind("master:2 "), 40), Ok(Plan::Ready));
        // 名前の頭が同じだけの隣のディレクトリのマウントは、下のマウントと数えない。
        let sibling = "41 30 0:4 net:[1] /run/fc/@netns2/c1 rw - nsfs nsfs rw\n";
        assert_eq!(decide(sibling, 30), Ok(Plan::Bind));
    }

    /// NET-1・SEC-1・#5832: 下に pin が残る・自分の bind でないものが載っている・読めないなら、何もせずに断る。
    #[test]
    fn net1_5832_plan_refuses_what_it_did_not_make() {
        let pin = "50 30 0:4 net:[1] /run/fc/@netns/c1 rw shared:9 - nsfs nsfs rw\n";
        let below = refused("mounts remain below the shared netns directory");
        assert_eq!(decide(pin, 30), below);
        let own = "40 30 0:25 /fc/@netns /run/fc/@netns rw shared:2 - tmpfs tmpfs rw\n";
        assert_eq!(decide(&format!("{own}{pin}"), 40), below);

        let covered = refused("another mount covers the netns directory");
        for row in [
            // 別のファイルシステム・同じファイルシステムの別のディレクトリ・重ねて bind したもの。
            "40 30 0:77 / /run/fc/@netns rw shared:8 - tmpfs tmpfs rw\n",
            "40 30 0:77 /fc/@netns /run/fc/@netns rw shared:8 - tmpfs tmpfs rw\n",
            "40 30 0:25 /other /run/fc/@netns rw shared:2 - tmpfs tmpfs rw\n",
            "40 39 0:25 /fc/@netns /run/fc/@netns rw shared:2 - tmpfs tmpfs rw\n",
        ] {
            assert_eq!(decide(row, 40), covered, "{row}");
        }
        let (code, _) = decide("", 99).expect_err("unknown mount");
        assert_eq!(code, NetErrorCode::Internal);
    }

    /// NET-1・SEC-1・#5832: `/` は、shared でも private でも、配下のマウントの有無によらず断る。
    #[test]
    fn net1_5832_plan_refuses_the_root_directory() {
        for info in [
            format!("22 1 8:1 / / rw shared:1 - ext4 d rw\n{RUN}"),
            "22 1 8:1 / / rw shared:1 - ext4 d rw\n".to_owned(),
            "22 1 8:1 / / rw - ext4 d rw\n".to_owned(),
        ] {
            let e = plan(info.as_bytes(), 22, 22, b"/").expect_err("root directory");
            assert_eq!(
                (e.code(), e.message()),
                (
                    NetErrorCode::FailedPrecondition,
                    "the root directory cannot hold netns pins"
                ),
                "{info}"
            );
        }
    }

    /// NET-1・#5832: 親のマウントが `/` のとき・それ自体が bind のとき・空白を含むパスでも、自分の bind と分かる。
    #[test]
    fn net1_5832_self_bind_is_recognized_from_the_parent_mount() {
        for (up_root, up_point, root) in [
            ("/", "/", "/run/a\\040b/@netns"),
            ("/", "/run/a\\040b", "/@netns"),
            ("/@sub", "/run", "/@sub/a\\040b/@netns"),
        ] {
            let info = format!(
                "30 1 0:25 {up_root} {up_point} rw shared:2 - btrfs d rw\n\
                 40 30 0:25 {root} /run/a\\040b/@netns rw shared:2 - btrfs d rw\n"
            );
            let path = escape(b"/run/a b/@netns");
            assert_eq!(
                plan(info.as_bytes(), 40, 30, &path).ok(),
                Some(Plan::MakePrivate),
                "{root}"
            );
        }
        assert_eq!(escape(b"a\tb\nc\\d"), b"a\\011b\\012c\\134d");
    }
}

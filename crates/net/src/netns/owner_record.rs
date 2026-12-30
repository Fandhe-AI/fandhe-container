//! netns の pin の永続的な所有記録（NET-1・REPAIR-3・REPAIR-5。#2824）。
//!
//! `super::create_pinned` が作った pin について「このモジュールが作った実体」を置き場ディレクトリ配下の
//! `.owned/<endpoint>` に 1 ファイルずつ記録する。プロセス内の所有記録（`super::PINS`）は再起動で消えるため、
//! 再起動後に attach の取り残しの請求書（`network::attach_claim`）の `pin=<dev>:<ino>:<serial>` と
//! 照合して pin を外すには、同じ情報を永続させる必要がある。照合そのもの（請求書 ↔ 本記録 ↔ カーネルの
//! 実状態の三者照合）は `super::unpin_in_dir` が行い、本モジュールは記録の符号化・復号と、固定した
//! 置き場 fd 経由の読み書きだけを担う（`unsafe` なし。`sys` の既存ラッパーと std のみ）。
//!
//! 記録が欠けている・壊れている・属性が想定と違う場合はすべて「照合不能」として扱い、呼び出し側は
//! マウントを外さない（fail-closed。例外は未マウントの pin ファイルだけ。`super::find_record`）。記録は fsync しない。欠落は拒否側に倒れるだけで安全性に影響せず、
//! 必要なのは原子的な置き換え（一時ファイル → rename）だけであるため。設計は
//! `docs/design/network-reclaim-persistence.md` 「netns の pin の所有記録」を参照。

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use super::{FileId, PinDir, check_base_dir_attrs, io_error, sys_error};
use crate::error::{NetError, NetErrorCode};
use crate::network_store::token_is_sane;
use crate::sys::{self, SysError};

/// 置き場ディレクトリ直下の所有記録ディレクトリ名。`EndpointId` は `.` で始まらないため pin 名と衝突しない。
const OWNED_DIR_NAME: &std::ffi::CStr = c".owned";

/// 記録ファイル 1 件の最大バイト数（無制限確保の防止）。各項目が上限の長さでも 481 バイトに収まる。
const MAX_RECORD_BYTES: u64 = 512;

/// 接続の所有トークンを持たない記録（none モード・事前作成の netns・旧いバイナリ）の版の行。
const HEADER_V1: &str = "fandhe-net-pin-owner v1";
/// 末尾に `token=` を持つ記録の版の行。
const HEADER_V2: &str = "fandhe-net-pin-owner v2";

/// 一時ファイル名の連番。
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// 永続化する所有記録の中身。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct OwnerRecord {
    /// pin の名前（`EndpointId`）。ファイル名と一致しなければ照合不能。
    pub endpoint: String,
    /// pin ファイル自身の (dev, ino)。
    pub file: FileId,
    /// bind マウント後に見える netns の (dev, ino)。作成の途中は `None`（`ns=-`）。
    pub ns: Option<FileId>,
    /// 作成の連番（請求書の `pin=` の第 3 要素）。
    pub serial: u64,
    /// pin を作った接続の所有トークン（host veth の別名・意図記録と同じ値。世代つき）。
    /// `None` はどの接続のものか証明できない pin（v1）。
    pub token: Option<String>,
}

fn fmt_id(id: FileId) -> String {
    format!("{}:{}", id.0, id.1)
}

fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_id(s: &str) -> Option<FileId> {
    let (d, i) = s.split_once(':')?;
    Some((parse_u64(d)?, parse_u64(i)?))
}

impl OwnerRecord {
    /// 固定テキスト形式へ符号化する（LF・ASCII）。`token` が無ければ v1、あれば v2。
    pub(super) fn to_text(&self) -> String {
        let ns = self.ns.map_or_else(|| "-".to_owned(), fmt_id);
        let (header, token) = match &self.token {
            None => (HEADER_V1, String::new()),
            Some(t) => (HEADER_V2, format!("token={t}\n")),
        };
        format!(
            "{header}\nendpoint={}\nfile={}\nns={ns}\nserial={}\n{token}",
            self.endpoint,
            fmt_id(self.file),
            self.serial
        )
    }

    /// 復号する。版・キーの順序・重複・余分な行・CRLF・桁数・長さ・`endpoint` の不一致のどれかに
    /// 違反すれば `None`（照合不能）。入力値はエラーに載せない。
    pub(super) fn parse(bytes: &[u8], expect_endpoint: &str) -> Option<Self> {
        if u64::try_from(bytes.len()).ok()? > MAX_RECORD_BYTES {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        let body = text.strip_suffix('\n')?;
        let mut lines = body.split('\n');
        let has_token = match lines.next()? {
            HEADER_V1 => false,
            HEADER_V2 => true,
            _ => return None,
        };
        let endpoint = lines.next()?.strip_prefix("endpoint=")?;
        let file = parse_id(lines.next()?.strip_prefix("file=")?)?;
        let ns_text = lines.next()?.strip_prefix("ns=")?;
        let ns = if ns_text == "-" {
            None
        } else {
            Some(parse_id(ns_text)?)
        };
        let serial = parse_u64(lines.next()?.strip_prefix("serial=")?)?;
        let token = if has_token {
            let t = lines.next()?.strip_prefix("token=")?;
            if !token_is_sane(t) {
                return None;
            }
            Some(t.to_owned())
        } else {
            None
        };
        if lines.next().is_some() || endpoint != expect_endpoint {
            return None;
        }
        Some(Self {
            endpoint: endpoint.to_owned(),
            file,
            ns,
            serial,
            token,
        })
    }
}

fn no_record() -> NetError {
    NetError::new(
        NetErrorCode::FailedPrecondition,
        "netns pin has no valid ownership record",
    )
}

/// 固定した置き場ディレクトリ配下の `.owned` ディレクトリ（開いた fd で固定）。
pub(super) struct OwnedDir {
    file: File,
}

impl OwnedDir {
    /// `.owned` を開く。無ければ（`create` のとき）0700 で作る。symlink・非ディレクトリ・実効 UID 以外の所有・
    /// group / other 書き込み可は拒否する（fail-closed）。
    pub(super) fn open(dir: &PinDir, create: bool) -> Result<Self, NetError> {
        let fd = match sys::open_dir_nofollow_at(dir.file.as_fd(), OWNED_DIR_NAME) {
            Ok(fd) => fd,
            Err(SysError::Os(e)) if e == sys::ENOENT && create => {
                Self::create_dir(dir)?;
                sys::open_dir_nofollow_at(dir.file.as_fd(), OWNED_DIR_NAME)
                    .map_err(|e| sys_error("open netns owner directory", e))?
            }
            Err(SysError::Os(e)) if e == sys::ENOENT => return Err(no_record()),
            Err(e) => return Err(sys_error("open netns owner directory", e)),
        };
        let file = File::from(fd);
        let meta = file
            .metadata()
            .map_err(|e| io_error("stat netns owner directory", &e))?;
        check_base_dir_attrs(
            meta.file_type().is_dir(),
            meta.mode(),
            meta.uid(),
            sys::effective_uid(),
        )?;
        Ok(Self { file })
    }

    /// `.owned` を作り、権限に依存しない `O_PATH` の fd で固定して 0700 へ揃える。
    /// `DirBuilder::mode` は umask の影響を受け（umask 0777 なら 0000 になる）、そのまま読み取りで開くと
    /// 所有者でも EACCES になり再作成もできないため、`open` の前に権限を直す。失敗時は自分が作った実体を片付ける。
    fn create_dir(dir: &PinDir) -> Result<(), NetError> {
        let path = dir.entry(std::ffi::OsStr::new(".owned"));
        match fs::DirBuilder::new().mode(0o700).create(&path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Ok(()),
            Err(e) => return Err(io_error("create netns owner directory", &e)),
        }
        let fixed = (|| -> Result<(), NetError> {
            let pfd = sys::open_path_nofollow_at(dir.file.as_fd(), OWNED_DIR_NAME)
                .map_err(|e| sys_error("pin netns owner directory", e))?;
            // O_PATH の fd は /proc/self/fd 経由の chmod で権限を変えられる（読み取り権限は不要）。
            let via = PathBuf::from(format!("/proc/self/fd/{}", pfd.as_raw_fd()));
            fs::set_permissions(&via, fs::Permissions::from_mode(0o700))
                .map_err(|e| io_error("chmod netns owner directory", &e))
        })();
        if let Err(e) = fixed {
            let _ = fs::remove_dir(&path);
            return Err(e);
        }
        Ok(())
    }

    fn entry(&self, name: &str) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", self.file.as_raw_fd())).join(name)
    }

    /// `name` の記録を一時ファイル経由で原子的に置き換える（前の世代の記録は上書きされる）。
    pub(super) fn replace(&self, name: &str, rec: &OwnerRecord) -> Result<(), NetError> {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = self.entry(&format!(".{name}.tmp.{}.{seq}", std::process::id()));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| io_error("create netns pin ownership record", &e))?;
        // umask で削られうるため、保持した fd で 0600 を明示する。
        let written = f
            .write_all(rec.to_text().as_bytes())
            .and_then(|()| f.set_permissions(fs::Permissions::from_mode(0o600)));
        drop(f);
        if let Err(e) = written {
            let _ = fs::remove_file(&tmp);
            return Err(io_error("write netns pin ownership record", &e));
        }
        if let Err(e) = fs::rename(&tmp, self.entry(name)) {
            let _ = fs::remove_file(&tmp);
            return Err(io_error("install netns pin ownership record", &e));
        }
        Ok(())
    }

    /// `name` の記録を読む。無い・symlink・実効 UID 以外の所有・mode 0600 以外・上限超過・復号失敗は
    /// すべて同じ `FailedPrecondition`（照合不能）。
    pub(super) fn read(&self, name: &str) -> Result<OwnerRecord, NetError> {
        let c_name = CString::new(name).map_err(|_| no_record())?;
        let path_fd =
            sys::open_path_nofollow_at(self.file.as_fd(), &c_name).map_err(|_| no_record())?;
        let pf = File::from(path_fd);
        let m = pf.metadata().map_err(|_| no_record())?;
        if !(m.file_type().is_file()
            && m.mode() & 0o7777 == 0o600
            && m.uid() == sys::effective_uid()
            && m.len() <= MAX_RECORD_BYTES)
        {
            return Err(no_record());
        }
        let mut buf = Vec::new();
        File::open(format!("/proc/self/fd/{}", pf.as_raw_fd()))
            .and_then(|f| f.take(MAX_RECORD_BYTES + 1).read_to_end(&mut buf))
            .map_err(|_| no_record())?;
        OwnerRecord::parse(&buf, name).ok_or_else(no_record)
    }

    /// 記録の中身が (`file`, `serial`) と一致するときだけ消す。不一致（新しい世代の記録）・読めない場合は
    /// 消さない。消せなくても失敗にしない（pin の無い古い記録は無害。次の作成が上書きする）。
    pub(super) fn remove_if_matches(&self, name: &str, file: FileId, serial: u64) {
        if let Ok(r) = self.read(name)
            && r.file == file
            && r.serial == serial
        {
            let _ = fs::remove_file(self.entry(name));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Duration;

    fn sample() -> OwnerRecord {
        OwnerRecord {
            endpoint: "web-1".to_owned(),
            file: (64768, 12345),
            ns: Some((4, 4026531992)),
            serial: 1_700_000_000_123_456_789,
            token: None,
        }
    }

    /// NET-1・SEC-1・#5833: 接続のトークンつきは v2 で往復する。トークンの欠落・空・空白入り・長すぎる値・
    /// 重複と、版との食い違いは復号を拒否する。各項目が上限の長さでも読める。
    #[test]
    fn net1_5833_owner_record_token_roundtrip_and_rejects() {
        let r = OwnerRecord {
            token: Some("fandhe-net:web:1/ep/web-1/g/0a".to_owned()),
            ..sample()
        };
        let good = r.to_text();
        assert_eq!(
            good,
            "fandhe-net-pin-owner v2\nendpoint=web-1\nfile=64768:12345\nns=4:4026531992\nserial=1700000000123456789\ntoken=fandhe-net:web:1/ep/web-1/g/0a\n"
        );
        assert_eq!(OwnerRecord::parse(good.as_bytes(), "web-1"), Some(r));
        let line = "token=fandhe-net:web:1/ep/web-1/g/0a\n";
        for (what, text) in [
            ("v1 with token", good.replace("v2", "v1")),
            ("missing", good.replace(line, "")),
            ("empty", good.replace(line, "token=\n")),
            ("space", good.replace(line, "token=a b\n")),
            (
                "too long",
                good.replace(line, &format!("token={}\n", "a".repeat(257))),
            ),
            ("twice", format!("{good}{line}")),
        ] {
            assert_eq!(OwnerRecord::parse(text.as_bytes(), "web-1"), None, "{what}");
        }
        let max = OwnerRecord {
            endpoint: "a".repeat(64),
            file: (u64::MAX, u64::MAX),
            ns: Some((u64::MAX, u64::MAX)),
            serial: u64::MAX,
            token: Some("t".repeat(256)),
        };
        assert_eq!(max.to_text().len(), 481);
        assert_eq!(
            OwnerRecord::parse(max.to_text().as_bytes(), &max.endpoint),
            Some(max.clone())
        );
    }

    /// NET-1・REPAIR-3: 符号化結果は固定テキストで、復号で元に戻る。
    #[test]
    fn net1_owner_record_roundtrip() {
        let r = sample();
        assert_eq!(
            r.to_text(),
            "fandhe-net-pin-owner v1\nendpoint=web-1\nfile=64768:12345\nns=4:4026531992\nserial=1700000000123456789\n"
        );
        assert_eq!(OwnerRecord::parse(r.to_text().as_bytes(), "web-1"), Some(r));
        let none_ns = OwnerRecord {
            ns: None,
            ..sample()
        };
        assert!(none_ns.to_text().contains("\nns=-\n"));
        assert_eq!(
            OwnerRecord::parse(none_ns.to_text().as_bytes(), "web-1"),
            Some(none_ns)
        );
    }

    /// NET-1・REPAIR-3: 版・順序・余分な行・CRLF・桁数・非数字・endpoint 不一致・長さ上限は復号を拒否する。
    #[test]
    fn net1_owner_record_rejects_malformed() {
        let good = sample().to_text();
        let cases: Vec<(&str, String)> = vec![
            ("version", good.replace("v1", "v2")),
            (
                "order",
                "fandhe-net-pin-owner v1\nfile=1:2\nendpoint=web-1\nns=-\nserial=1\n".to_owned(),
            ),
            ("extra line", format!("{good}extra=1\n")),
            ("crlf", good.replace('\n', "\r\n")),
            ("no trailing lf", good.trim_end().to_owned()),
            ("21 digits", good.replace("12345", "123456789012345678901")),
            ("non digit", good.replace("12345", "12x45")),
            ("sign", good.replace("serial=17", "serial=+7")),
            (
                "empty number",
                good.replace("file=64768:12345", "file=64768:"),
            ),
            ("unknown key", good.replace("serial=", "serail=")),
            ("too long", format!("{good}{}", "a".repeat(300))),
        ];
        for (what, text) in cases {
            assert_eq!(OwnerRecord::parse(text.as_bytes(), "web-1"), None, "{what}");
        }
        assert_eq!(OwnerRecord::parse(good.as_bytes(), "web-2"), None);
        assert_eq!(OwnerRecord::parse(&[0xff, 0xfe], "web-1"), None);
    }

    /// 子役: 環境変数で指定された置き場に `.owned` を作り、モードを標準出力へ出す。親役が `sh -c 'umask ..'`
    /// 経由で起動したときだけ働く（umask はプロセス全体に効くため別プロセスで試す）。
    #[test]
    fn net1_owned_dir_umask_child() {
        use std::os::unix::fs::PermissionsExt as _;
        let Ok(base) = std::env::var("FANDHE_OWNED_UMASK_BASE") else {
            return;
        };
        let dir = super::super::open_pin_dir(Path::new(&base)).unwrap();
        OwnedDir::open(&dir, true).unwrap();
        // 再試行（既存の `.owned` の再オープン）も成功する。
        OwnedDir::open(&dir, true).unwrap();
        let mode = fs::metadata(Path::new(&base).join(".owned"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        println!("OWNED_MODE {mode:o}");
    }

    /// NET-1・REPAIR-3・#2824: umask 0777 / 0100 でも `.owned` は 0700 で作られ、EACCES で作れなくならない。
    #[test]
    fn net1_owned_dir_created_under_restrictive_umask() {
        use std::os::unix::fs::PermissionsExt as _;
        if std::env::var("FANDHE_OWNED_UMASK_BASE").is_ok() {
            return;
        }
        for umask in ["0777", "0100"] {
            let base = std::env::temp_dir()
                .join(format!("fandhe-owned-umask-{umask}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&base);
            fs::create_dir(&base).unwrap();
            fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
            let mut cmd = std::process::Command::new("sh");
            cmd
                .arg("-c")
                .arg(format!(
                    "umask {umask}; exec \"$0\" --exact --no-capture --test-threads=1 netns::owner_record::tests::net1_owned_dir_umask_child"
                ))
                .arg(std::env::current_exe().unwrap())
                .env("FANDHE_OWNED_UMASK_BASE", &base);
            let out = super::super::tests::output_bounded(&mut cmd, Duration::from_secs(60));
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(out.status.success(), "umask {umask}: {out:?}");
            assert!(stdout.contains("OWNED_MODE 700"), "umask {umask}: {stdout}");
            let _ = fs::remove_dir_all(&base);
        }
    }
}

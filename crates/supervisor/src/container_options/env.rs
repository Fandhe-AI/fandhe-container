//! 環境変数（`-e KEY=VALUE`・`--env-file`）の指定モデル（SUP-12・TASK-169.4・MS-9）。
//!
//! [`super::ContainerOptions`] が保持する env の入口。`-e` と env ファイルを検証済みの型へ解釈し、
//! [`EnvSet`] で 1 つの順序付き集合へ統合する。結果は [`EnvSet::to_env_strings`] の `KEY=VALUE` 列で、
//! core の `exec::Entrypoint::new` の `env` 引数（`execve` の envp）へそのまま渡せる形式。
//! シェルを経由せず、値の展開・連結もしない。OS 非依存で 3 OS でビルド・テストする。
//!
//! 優先順位はベース（イメージ / config の env）< env ファイル（指定順）< `-e`（指定順）。
//! 同一 KEY は後勝ちで、出力位置は最初に現れた位置を保つ。
//!
//! # 対応しないもの（REPAIR-3）
//!
//! - 値なしの `-e KEY` / env ファイルの `KEY` 行（Docker ではホスト環境から継承）は、ホスト環境の
//!   意図しない漏洩経路になるため fail-closed で拒否する。将来の対応可否は SUP-12 の判断事項。
//! - env ファイル内のクォート除去・変数展開は行わない（VALUE は行の `=` 以降をそのまま使う）。
//!
//! CLI の `create`（TASK-79）が検証して起動オプション文書へ書き、本番 launcher が適用する。
//! 外部入力として、件数・1 要素長・合計長・ファイルサイズを確保前に検証する。エラーメッセージは固定の英語文言で、
//! env の値・ファイル内容・入力文字列は含めない（env は秘密情報を含み得るため）。

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::Path;

use fandhe_container_core::oci_runtime::{CONFIG_MAX_ENV, CONFIG_MAX_STRING_BYTES};
use fandhe_container_core::traits::types::{ErrorCode, TraitError};

/// env 件数の上限（core の `exec::ENTRYPOINT_MAX_ENV` と同値。`exec` は Linux 限定のため
/// OS 非依存の config 側定数を参照する）。
pub const ENV_MAX_ENTRIES: usize = CONFIG_MAX_ENV;
/// 1 要素（`KEY=VALUE`。NUL 終端を含まない）の最大バイト長。
pub const ENV_MAX_ENTRY_BYTES: usize = CONFIG_MAX_STRING_BYTES;
/// 全要素の合計上限（NUL 終端を含む。core の `exec::ENTRYPOINT_MAX_TOTAL_BYTES` と同値）。
pub const ENV_MAX_TOTAL_BYTES: usize = 1 << 20;
/// env ファイル 1 つの最大バイト数。
pub const ENV_FILE_MAX_BYTES: usize = ENV_MAX_TOTAL_BYTES;

/// `open(2)` に渡す `O_NONBLOCK`（unix のみ。`unsafe`・外部クレートなしで std の `custom_flags` へ渡す）。
///
/// FIFO を読み取りで開くと書き手が現れるまで `open` がブロックするため、非ブロッキングで開いて
/// fd の種別検査で弾く（REPAIR-5）。値は OS・アーキテクチャで異なるため `cfg` で分けて定義する（core の `oci_runtime::config` の
/// `open_checked_candidate` と同じ対象を揃える）。
/// 定義できない環境は 0（フラグなし）になり、open 前の `metadata` 検査のみが防御になる。
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "riscv32",
        target_arch = "riscv64",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
pub(crate) const O_NONBLOCK: i32 = 0o4000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
pub(crate) const O_NONBLOCK: i32 = 0x4;
#[cfg(not(any(
    all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "arm",
            target_arch = "aarch64",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ),
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
)))]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const O_NONBLOCK: i32 = 0;

/// `open(2)` に渡す `O_NOCTTY`（unix のみ。SUP-14）。
///
/// 特権ランチャーは fork せずに `setsid` するため supervisor は生涯セッションリーダーで、`O_NOCTTY` なしで
/// 端末を開くとそれが制御端末になる（`crate::launcher` の module doc「supervisor 側の不変条件」）。open 前の
/// 種別確認と open の間にパスが端末へ差し替えられても制御端末を取らないよう、外部指定パスの open に必ず付ける。
/// 値は arch ごとに違うため、core の `sys.rs` と同じく照合済みの x86_64・aarch64（asm-generic の 0o400）に限り、
/// それ以外は 0 にする（その場合この保護は無い）。macOS など BSD 系は `open` で暗黙に制御端末を取得せず
/// `TIOCSCTTY` が要るため不要。
#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(crate) const O_NOCTTY: i32 = 0o400;
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) const O_NOCTTY: i32 = 0;

/// env ファイルを開くときの `custom_flags`（非ブロッキングと `O_NOCTTY`）。
#[cfg(unix)]
pub(crate) const ENV_OPEN_FLAGS: i32 = O_NONBLOCK | O_NOCTTY;

/// 読み取り専用・非ブロッキング・`O_NOCTTY`（unix）で env ファイルを開く。
pub(crate) fn open_nonblocking(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(ENV_OPEN_FLAGS);
    }
    opts.open(path)
}

/// `KEY=VALUE` 1 件（検証済み）。
#[derive(Clone, PartialEq, Eq)]
pub struct EnvVar {
    key: String,
    value: String,
}

// 値は秘密情報を含み得るため、Debug に値を出さない。
impl std::fmt::Debug for EnvVar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnvVar")
            .field("key", &self.key)
            .field("value", &"<redacted>")
            .finish()
    }
}

impl EnvVar {
    /// `-e KEY=VALUE` を解釈する。
    ///
    /// KEY は空でなく `=`・NUL を含まない。VALUE は空可で NUL を含まない。値なしの `KEY` は拒否する。
    pub fn parse(input: &str) -> Result<Self, TraitError> {
        if input.len() > ENV_MAX_ENTRY_BYTES {
            return Err(invalid("env entry is too long"));
        }
        let (key, value) = input
            .split_once('=')
            .ok_or_else(|| invalid("env entry must be KEY=VALUE"))?;
        if key.is_empty() {
            return Err(invalid("env key must not be empty"));
        }
        if input.contains('\0') {
            return Err(invalid("env entry must not contain NUL"));
        }
        Ok(Self {
            key: key.to_owned(),
            value: value.to_owned(),
        })
    }

    /// 変数名。
    pub fn key(&self) -> &str {
        &self.key
    }

    /// 値。
    pub fn value(&self) -> &str {
        &self.value
    }
}

/// env ファイルの所有者と権限の判定（純関数。他 uid の所有を値の注入で試験できるよう分けてある。SEC-1・#4639）。
///
/// 他人が中身を差し込めるファイルを拒否する: group / other が書き込めるもの、所有者が `euid` でも root でもないもの。
/// `euid` が `None`（[`env_file_expected_uid`]）なら所有者は見ない。他人が読めること（0644 等）は拒否しない。
/// 秘密を置くファイルを 0600 にするのは利用者の責任とする（`docs/design/container-options-delivery.md`）。
pub fn check_env_file_meta(owner_uid: u32, mode: u32, euid: Option<u32>) -> Result<(), TraitError> {
    if euid.is_some_and(|e| owner_uid != e && owner_uid != 0) {
        return Err(invalid(
            "env file must be owned by the current user or root",
        ));
    }
    if mode & 0o022 != 0 {
        return Err(invalid("env file must not be writable by group or others"));
    }
    Ok(())
}

/// [`check_env_file_meta`] へ渡す実効 uid。取得できなければ失敗する（fail-closed）。
///
/// Linux 以外は `None`（`unsafe` なしで uid を得る手段が無い）。macOS の `create` は形式の検査のために読むだけで、
/// その後に起動オプションを `UNIMPLEMENTED` で拒否するため、読んだ値はコンテナへ届かない。
pub fn env_file_expected_uid() -> Result<Option<u32>, TraitError> {
    #[cfg(target_os = "linux")]
    return crate::control::listener::effective_uid().map(Some);
    #[cfg(not(target_os = "linux"))]
    Ok(None)
}

/// env ファイルの解釈結果（検証済み）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnvFile {
    vars: Vec<EnvVar>,
}

impl EnvFile {
    /// ファイル内容を解釈する（純関数）。
    ///
    /// 先頭の UTF-8 BOM（U+FEFF。Windows のエディタが付ける）は除去する（付いたままだと先頭 KEY が
    /// 静かに壊れるため。IO-5）。行単位で、空行と `#` 始まりの行（前置空白を除いた先頭）は無視する。行末の `\r` は除去し、
    /// KEY 側の前置空白は除去する。VALUE は加工しない。不正行は行番号つきのエラーにする
    /// （行の内容は含めない）。
    pub fn parse(content: &str) -> Result<Self, TraitError> {
        // 行ごとの確保の前に全体長を検証する（無制限確保の防止。`read` と同じ上限）。
        if content.len() > ENV_FILE_MAX_BYTES {
            return Err(invalid("env file is too large"));
        }
        let content = content.strip_prefix('\u{feff}').unwrap_or(content);
        let mut vars = Vec::new();
        for (idx, raw) in content.split('\n').enumerate() {
            let line = raw.strip_suffix('\r').unwrap_or(raw);
            let trimmed = line.trim_start();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let var = EnvVar::parse(trimmed).map_err(|e| {
                TraitError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid env file line {}: {}", idx + 1, e.message()),
                )
            })?;
            vars.push(var);
            if vars.len() > ENV_MAX_ENTRIES {
                return Err(invalid("env file has too many entries"));
            }
        }
        Ok(Self { vars })
    }

    /// ファイルを読み込んで解釈する（`create` と `exec` の `--env-file` が共に使う唯一の読み取り口。SEC-1・#4639）。
    ///
    /// FIFO は書き手がいないと `open(2)` 自体がブロックするため、open 前に `symlink_metadata` で通常ファイル
    /// であることを確認し（REPAIR-5）、さらに非ブロッキングで open して fd の `metadata` で再確認する。
    /// 検査後に FIFO へ差し替えられても `O_NONBLOCK` により open は即座に返り、fd 種別検査で拒否される
    /// （TOCTOU 対策）。通常ファイルの読み取りは `O_NONBLOCK` の影響を受けない。
    /// 末尾要素の symlink は辿らない（unix は `O_NOFOLLOW` で、確認後の差し替えも拒否する）。途中の要素は辿る。
    /// unix は開いた fd の所有者と権限を [`check_env_file_meta`] で確かめる。
    /// [`ENV_FILE_MAX_BYTES`] 超過・非 UTF-8 は拒否する。
    pub fn read(path: &Path) -> Result<Self, TraitError> {
        let pre = std::fs::symlink_metadata(path).map_err(|_| invalid("cannot open env file"))?;
        if pre.file_type().is_symlink() {
            return Err(invalid("env file must not be a symlink"));
        }
        if !pre.is_file() {
            return Err(invalid("env file must be a regular file"));
        }
        #[cfg(unix)]
        let opened = crate::logs::rotating::open_read_nofollow_nonblocking(path);
        #[cfg(not(unix))]
        let opened = open_nonblocking(path);
        let file = opened.map_err(|_| invalid("cannot open env file"))?;
        let meta = file
            .metadata()
            .map_err(|_| invalid("cannot stat env file"))?;
        if !meta.is_file() {
            return Err(invalid("env file must be a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            check_env_file_meta(meta.uid(), meta.mode(), env_file_expected_uid()?)?;
        }
        let mut buf = Vec::new();
        file.take(ENV_FILE_MAX_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| invalid("cannot read env file"))?;
        if buf.len() > ENV_FILE_MAX_BYTES {
            return Err(invalid("env file is too large"));
        }
        let content = String::from_utf8(buf).map_err(|_| invalid("env file must be UTF-8"))?;
        Self::parse(&content)
    }

    /// 解釈済みの変数（記載順）。
    pub fn vars(&self) -> &[EnvVar] {
        &self.vars
    }
}

/// 統合済みの env 集合（KEY で重複排除・順序保持）。
#[derive(Clone, Default, PartialEq, Eq)]
pub struct EnvSet {
    entries: Vec<EnvVar>,
}

impl std::fmt::Debug for EnvSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list().entries(&self.entries).finish()
    }
}

impl EnvSet {
    /// 空の集合。
    pub fn new() -> Self {
        Self::default()
    }

    /// ベース env・env ファイル・`-e` を優先順位どおりに統合する。
    ///
    /// ベース < env ファイル（指定順）< `-e`（指定順）。件数・合計長の上限を超えると `InvalidArgument`。
    /// 検証するのは env 単体の上限のみで、パス・argv を含めた起動可能性は保証しない
    /// （[`EnvSet::check_entrypoint_budget`] で別途検証する）。
    /// 重複排除は KEY の索引で行い入力件数に対し線形。値の複製は上限検証の後に 1 回だけ行う。入力の各要素は検証済み（[`EnvVar::parse`]・
    /// [`EnvFile::parse`] 経由）であることが前提で、件数は新規 KEY の追加ごとに、合計長は後勝ちで確定した最終値に対して検証する。
    pub fn resolve(
        base: &[EnvVar],
        files: &[EnvFile],
        vars: &[EnvVar],
    ) -> Result<Self, TraitError> {
        // 値を複製する前に、上書き・追加後の件数と合計長を借用のまま算出して上限検証する
        // （入力が上限超過でも確保しない）。位置は最初に現れた KEY、値は最後に現れたものを採る。
        let mut index: HashMap<&str, usize> = HashMap::new();
        let mut picked: Vec<&EnvVar> = Vec::new();
        let all = base
            .iter()
            .chain(files.iter().flat_map(|f| f.vars.iter()))
            .chain(vars.iter());
        for v in all {
            match index.get(v.key.as_str()) {
                Some(&i) => {
                    let Some(slot) = picked.get_mut(i) else {
                        return Err(invalid("env index is inconsistent"));
                    };
                    *slot = v;
                }
                None => {
                    if picked.len() >= ENV_MAX_ENTRIES {
                        return Err(invalid("too many env entries"));
                    }
                    index.insert(v.key.as_str(), picked.len());
                    picked.push(v);
                }
            }
        }
        // 合計長は後勝ちで確定した最終採用値のみで検証する（途中経過では判定しない。
        // 後続の短い値による上書きで上限内に収まる入力を拒否しないため）。複製の前に行う。
        let total = picked.iter().fold(0usize, |acc, v| {
            acc.saturating_add(v.key.len() + 1 + v.value.len() + 1)
        });
        if total > ENV_MAX_TOTAL_BYTES {
            return Err(invalid("env is too large"));
        }
        let set = Self {
            entries: picked.into_iter().cloned().collect(),
        };
        set.check_limits()?;
        Ok(set)
    }

    /// 起動時のパス・argv を含めた合計が core の `exec::Entrypoint::new` の上限
    /// （[`ENV_MAX_TOTAL_BYTES`]。パス・argv・env の NUL 終端込み合計）に収まるか検証する。
    ///
    /// [`EnvSet::resolve`] は env のみで上限を検証するため、上限近くの env は argv 次第で
    /// `Entrypoint::new` に拒否される。launcher は `Entrypoint::new` の前（または代わりに）これを呼び、
    /// 受け渡し先で初めて失敗することを避ける（SUP-12・TASK-169.4。本番 launcher の結線は TASK-79）。
    pub fn check_entrypoint_budget<S: AsRef<str>>(
        &self,
        path: &str,
        args: &[S],
    ) -> Result<(), TraitError> {
        let mut total = path.len().saturating_add(1);
        for a in args {
            total = total.saturating_add(a.as_ref().len().saturating_add(1));
        }
        for e in &self.entries {
            total = total.saturating_add(e.key.len() + 1 + e.value.len() + 1);
        }
        if total > ENV_MAX_TOTAL_BYTES {
            return Err(invalid("entrypoint with env is too large"));
        }
        Ok(())
    }

    fn check_limits(&self) -> Result<(), TraitError> {
        if self.entries.len() > ENV_MAX_ENTRIES {
            return Err(invalid("too many env entries"));
        }
        let mut total = 0usize;
        for e in &self.entries {
            // KEY + '=' + VALUE。
            let len = e.key.len() + 1 + e.value.len();
            if len > ENV_MAX_ENTRY_BYTES {
                return Err(invalid("env entry is too long"));
            }
            // NUL 終端を含めて合計する。
            total = total.saturating_add(len + 1);
        }
        if total > ENV_MAX_TOTAL_BYTES {
            return Err(invalid("env is too large"));
        }
        Ok(())
    }

    /// 統合済みの変数（出力順）。
    pub fn iter(&self) -> impl Iterator<Item = &EnvVar> {
        self.entries.iter()
    }

    /// 件数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 空かどうか。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// `exec::Entrypoint::new` の `env` へ渡す `KEY=VALUE` 列。
    pub fn to_env_strings(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| format!("{}={}", e.key, e.value))
            .collect()
    }
}

fn invalid(msg: &'static str) -> TraitError {
    TraitError::new(ErrorCode::InvalidArgument, msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// 試験用の一時ディレクトリ。pid だけの名前は PID 再利用や異常終了の残骸と衝突するため、既存の名前は
    /// 消さず・辿らず別名で排他作成し（unix は 0700）、drop で自分が作ったパスだけを消す
    /// （共有部品 `test_root`。REPAIR-12）。
    /// 3 OS で動く試験で使うため、Linux 限定の `ScratchDir` ではなくこの形にしている。
    struct TestDir(PathBuf, #[allow(dead_code)] crate::test_root::TestRoot);

    impl TestDir {
        /// `p` を第 1 候補に排他作成する。既にあれば別名になるため、`path()` は `p` と異なることがある。
        fn at(p: PathBuf) -> Self {
            let root = crate::test_root::test_root_at(p);
            Self(root.to_path_buf(), root)
        }

        fn new(tag: &str) -> Self {
            Self::at(std::env::temp_dir().join(format!("fc-{tag}-{}", std::process::id())))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    /// SUP-14: `O_NOCTTY` の値（x86_64・aarch64 の Linux は asm-generic の 0o400）と、
    /// env ファイルの open フラグに含まれることを固定する。
    #[test]
    #[cfg(unix)]
    fn sup14_env_open_flags_include_o_noctty() {
        #[cfg(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        ))]
        assert_eq!(O_NOCTTY, 0o400);
        assert_eq!(ENV_OPEN_FLAGS & O_NOCTTY, O_NOCTTY);
        assert_eq!(ENV_OPEN_FLAGS & O_NONBLOCK, O_NONBLOCK);
    }

    fn var(s: &str) -> EnvVar {
        EnvVar::parse(s).unwrap()
    }

    /// SUP-12・TASK-169.4: KEY=VALUE の解釈（空 VALUE・VALUE 内の `=`）。
    #[test]
    fn sup12_env_parse_valid() {
        let v = var("A=b");
        assert_eq!((v.key(), v.value()), ("A", "b"));
        let v = var("A=");
        assert_eq!((v.key(), v.value()), ("A", ""));
        let v = var("A=b=c d");
        assert_eq!((v.key(), v.value()), ("A", "b=c d"));
    }

    /// SUP-12・TASK-169.4: 不正な指定は InvalidArgument。入力値はメッセージに出ない。
    #[test]
    fn sup12_env_parse_rejects_invalid() {
        let long = format!("K={}", "x".repeat(ENV_MAX_ENTRY_BYTES));
        for bad in ["", "=V", "KEY", "A=b\0c", "A\0=b", long.as_str()] {
            let e = EnvVar::parse(bad).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad:?}");
        }
        let e = EnvVar::parse("dummy-secret").unwrap_err();
        assert!(!e.message().contains("dummy-secret"));
        // 上限ちょうどは受理。
        let ok = format!("K={}", "x".repeat(ENV_MAX_ENTRY_BYTES - 2));
        assert!(EnvVar::parse(&ok).is_ok());
    }

    /// SUP-12・TASK-169.4: Debug は値を出さない。
    #[test]
    fn sup12_env_debug_redacts_value() {
        let s = format!("{:?}", var("K=dummy-secret"));
        assert!(s.contains('K') && !s.contains("dummy-secret"));
    }

    /// SUP-12・TASK-169.4: env ファイルのコメント・空行・CRLF・前置空白・クォート非加工。
    #[test]
    fn sup12_env_file_parse() {
        let f = EnvFile::parse("# c\n\n  A=1\r\nB=\"q\"\n  # c2\nC=x=y\n").unwrap();
        let got: Vec<_> = f.vars().iter().map(|v| (v.key(), v.value())).collect();
        assert_eq!(got, [("A", "1"), ("B", "\"q\""), ("C", "x=y")]);
    }

    /// SUP-12・TASK-169.4: 値なし行は行番号つきで拒否し、内容を含めない。
    #[test]
    fn sup12_env_file_rejects_bad_line_with_number() {
        let e = EnvFile::parse("A=1\n\nBAD-dummy-secret\n").unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert!(e.message().contains("line 3"), "{}", e.message());
        assert!(!e.message().contains("dummy-secret"));
    }

    /// SUP-12・TASK-169.4: 統合順序はベース < env ファイル < -e、後勝ちで位置は最初のまま。
    #[test]
    fn sup12_env_resolve_precedence() {
        let base = [var("A=base"), var("B=base"), var("C=base")];
        let f1 = EnvFile::parse("B=f1\nD=f1\n").unwrap();
        let f2 = EnvFile::parse("D=f2\nE=f2\n").unwrap();
        let cli = [var("C=cli"), var("F=cli"), var("E=cli")];
        let set = EnvSet::resolve(&base, &[f1, f2], &cli).unwrap();
        assert_eq!(
            set.to_env_strings(),
            ["A=base", "B=f1", "C=cli", "D=f2", "E=cli", "F=cli"]
        );
        assert_eq!(set.len(), 6);
        assert!(EnvSet::new().is_empty());
    }

    /// SUP-12・TASK-169.4: 件数・合計長の上限超過は拒否する。
    #[test]
    fn sup12_env_resolve_limits() {
        let many: Vec<_> = (0..=ENV_MAX_ENTRIES)
            .map(|i| var(&format!("K{i}=v")))
            .collect();
        assert_eq!(
            EnvSet::resolve(&many, &[], &[]).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        // 1 要素 100000 バイト × 11 = 合計 1 MiB 超。
        let big: Vec<_> = (0..11)
            .map(|i| var(&format!("K{i}={}", "x".repeat(100_000))))
            .collect();
        assert_eq!(
            EnvSet::resolve(&big, &[], &[]).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }

    /// SUP-12・TASK-169.4: 上限超過の内容は行ごとの確保の前に拒否する。
    #[test]
    fn sup12_env_file_parse_rejects_oversized_content() {
        let content = "\n".repeat(ENV_FILE_MAX_BYTES + 1);
        let e = EnvFile::parse(&content).unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert_eq!(e.message(), "env file is too large");
    }

    /// SUP-12・TASK-169.4: 同一 KEY の上書きで合計が上限内に収まる場合は受理し、複製前に超過を拒否する。
    #[test]
    fn sup12_env_resolve_override_total_checked_before_copy() {
        let big = |k: &str| var(&format!("{k}={}", "x".repeat(100_000)));
        // 同一 KEY の繰り返しは合計に累積しない。
        let same: Vec<_> = (0..50).map(|_| big("K")).collect();
        assert_eq!(EnvSet::resolve(&same, &[], &[]).unwrap().len(), 1);
        // 小さい値を大きい値で上書きして上限を超える場合も拒否する。
        let base: Vec<_> = (0..10).map(|i| var(&format!("K{i}=v"))).collect();
        let over: Vec<_> = (0..11).map(|i| big(&format!("K{i}"))).collect();
        assert_eq!(
            EnvSet::resolve(&base, &[], &over).unwrap_err().message(),
            "env is too large"
        );
    }

    /// SUP-12・TASK-169.4: 途中で上限を超える値でも、後続の上書きで最終的に収まれば受理する。
    #[test]
    fn sup12_env_resolve_transient_overflow_overridden() {
        let big: Vec<_> = (0..11)
            .map(|i| var(&format!("K{i}={}", "x".repeat(100_000))))
            .collect();
        let shrink: Vec<_> = (0..11).map(|i| var(&format!("K{i}=v"))).collect();
        let set = EnvSet::resolve(&big, &[], &shrink).unwrap();
        assert_eq!(set.len(), 11);
        assert_eq!(
            set.to_env_strings().first().map(String::as_str),
            Some("K0=v")
        );
        // 最終値が上限を超えるなら従来どおり拒否する。
        assert_eq!(
            EnvSet::resolve(&big, &[], &[]).unwrap_err().message(),
            "env is too large"
        );
    }

    /// SUP-12・TASK-169.4: env 単体で上限ちょうどでも、パス・argv を含めると予算超過で拒否する。
    #[test]
    fn sup12_env_entrypoint_budget() {
        // 1 要素 100000 バイト × 10 = 1_000_000 + NUL 等。env 単体では上限内。
        let big: Vec<_> = (0..10)
            .map(|i| var(&format!("K{i}={}", "x".repeat(100_000))))
            .collect();
        let set = EnvSet::resolve(&big, &[], &[]).unwrap();
        assert!(set.check_entrypoint_budget("/bin/sh", &["sh"]).is_ok());
        let long_arg = "a".repeat(60_000);
        let e = set
            .check_entrypoint_budget("/bin/sh", &["sh", long_arg.as_str()])
            .unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
    }

    /// 0600 にする（umask 002 の環境で作った 0664 が権限の検査に当たらないように）。
    fn owner_only(p: &Path) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = p;
    }

    /// SEC-1・#4639: Linux は自分の実効 uid を返す（`None` だと所有者の検査が黙って外れる）。
    #[cfg(target_os = "linux")]
    #[test]
    fn sec1_4639_env_file_expected_uid_is_own_uid_on_linux() {
        use std::os::unix::fs::MetadataExt as _;
        let guard = TestDir::new("envuid");
        let own = std::fs::metadata(guard.path()).unwrap().uid();
        assert_eq!(env_file_expected_uid().unwrap(), Some(own));
    }

    /// SUP-12・TASK-169.4: env ファイルの読み込み（上限ちょうど受理・超過拒否・ディレクトリ拒否・非 UTF-8 拒否）。
    #[test]
    fn sup12_env_file_read() {
        let guard = TestDir::new("envfile");
        let dir = guard.path().to_path_buf();
        let p = dir.join("a.env");

        std::fs::write(&p, "A=1\n").unwrap();
        owner_only(&p);
        assert_eq!(EnvFile::read(&p).unwrap().vars().len(), 1);

        // 上限ちょうど: 空行で埋める（解釈は成功）。
        std::fs::write(&p, "\n".repeat(ENV_FILE_MAX_BYTES)).unwrap();
        assert!(EnvFile::read(&p).unwrap().vars().is_empty());
        std::fs::write(&p, "\n".repeat(ENV_FILE_MAX_BYTES + 1)).unwrap();
        assert_eq!(
            EnvFile::read(&p).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );

        std::fs::write(&p, [b'A', b'=', 0xff, 0xfe]).unwrap();
        assert!(EnvFile::read(&p).is_err());

        // BOM 付きファイルでも先頭 KEY が壊れない。
        std::fs::write(&p, "\u{feff}A=1\nB=2\n").unwrap();
        assert_eq!(EnvFile::read(&p).unwrap().vars()[0].key(), "A");

        assert!(EnvFile::read(&dir).is_err());
        assert!(EnvFile::read(&dir.join("missing")).is_err());
    }

    /// SEC-1・#4639: 所有者は実効 uid か root だけ、group / other の書き込み可は拒否（読み取り可は許す）。
    #[test]
    fn sec1_4639_env_file_meta_table() {
        const OWNER: &str = "env file must be owned by the current user or root";
        const MODE: &str = "env file must not be writable by group or others";
        for (owner, mode, euid, want) in [
            (1000, 0o100_600, Some(1000), None),
            (1000, 0o100_644, Some(1000), None),
            (0, 0o100_644, Some(1000), None),
            (1001, 0o100_600, Some(1000), Some(OWNER)),
            (1000, 0o100_600, Some(0), Some(OWNER)),
            (1001, 0o100_600, None, None),
            (1000, 0o100_620, Some(1000), Some(MODE)),
            (0, 0o100_602, Some(1000), Some(MODE)),
            (1001, 0o100_660, None, Some(MODE)),
        ] {
            let got = check_env_file_meta(owner, mode, euid);
            let got = got.as_ref().err().map(|e| (e.code(), e.message()));
            assert_eq!(
                got,
                want.map(|m| (ErrorCode::InvalidArgument, m)),
                "{owner} {mode:o} {euid:?}"
            );
        }
    }

    /// SEC-1・#4639: 実ファイルでも、末尾要素の symlink と group / other の書き込み可を拒否する。途中の要素の symlink は辿る。
    #[cfg(unix)]
    #[test]
    fn sec1_4639_env_file_read_rejects_symlink_and_loose_mode() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let guard = TestDir::new("envmeta");
        let p = guard.path().join("a.env");
        std::fs::write(&p, "A=1\n").unwrap();
        let read = |mode: u32, path: &Path| {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            EnvFile::read(path).map_err(|e| e.message().to_owned())
        };
        for ok in [0o600, 0o644] {
            assert_eq!(read(ok, &p).unwrap().vars().len(), 1, "{ok:o}");
        }
        for bad in [0o620, 0o602, 0o666] {
            assert_eq!(
                read(bad, &p).unwrap_err(),
                "env file must not be writable by group or others",
                "{bad:o}"
            );
        }
        let link = guard.path().join("link.env");
        symlink(&p, &link).unwrap();
        assert_eq!(
            read(0o600, &link).unwrap_err(),
            "env file must not be a symlink"
        );
        let dir = guard.path().join("dir");
        symlink(guard.path(), &dir).unwrap();
        assert_eq!(read(0o600, &dir.join("a.env")).unwrap().vars().len(), 1);
    }

    /// SUP-12・TASK-169.4: 先頭 BOM は除去し、2 行目以降の U+FEFF は KEY に残る（加工しない）。
    #[test]
    fn sup12_env_file_parse_strips_leading_bom() {
        let f = EnvFile::parse("\u{feff}A=1\nB=2\n").unwrap();
        let got: Vec<_> = f.vars().iter().map(|v| (v.key(), v.value())).collect();
        assert_eq!(got, [("A", "1"), ("B", "2")]);
    }

    /// SUP-12・TASK-169.4・REPAIR-5: FIFO は open 前に拒否され、書き手がいなくてもブロックしない。
    #[cfg(unix)]
    #[test]
    fn sup12_env_file_read_rejects_fifo_without_blocking() {
        let guard = TestDir::new("envfifo");
        let p = guard.path().join("f.env");
        let ok = std::process::Command::new("mkfifo")
            .arg(&p)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "mkfifo must be available on unix test hosts");
        let e = EnvFile::read(&p).unwrap_err();
        assert_eq!(e.code(), ErrorCode::InvalidArgument);
        assert!(e.message().contains("regular file"), "{}", e.message());
    }

    /// SUP-12・TASK-169.4・REPAIR-5: metadata 検査後に FIFO へ差し替えられた場合を模し、
    /// 非ブロッキング open が書き手なしの FIFO でも即座に返り、fd 種別が通常ファイルでないことを確認する。
    #[cfg(unix)]
    #[test]
    fn sup12_env_file_open_nonblocking_does_not_hang_on_fifo() {
        let guard = TestDir::new("envfifo2");
        let p = guard.path().join("f.env");
        let ok = std::process::Command::new("mkfifo")
            .arg(&p)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "mkfifo must be available on unix test hosts");
        let f = open_nonblocking(&p).unwrap();
        assert!(!f.metadata().unwrap().is_file());
    }

    /// SUP-12・REPAIR-12: 前回の残骸（FIFO・通常ファイル・サブディレクトリ）があっても消さず、
    /// 別名の空のディレクトリを作る。残骸の FIFO は無傷で残り、新しいディレクトリで同名の `mkfifo` が成功し、
    /// drop で新しい方だけが消える。
    #[cfg(unix)]
    #[test]
    fn sup12_repair12_3506_test_dir_leaves_stale_residue_untouched() {
        let parent = TestDir::new("envfifo-residue-parent");
        let p = parent.path().join("stale");
        std::fs::create_dir_all(p.join("d")).unwrap();
        std::fs::write(p.join("stale"), "stale").unwrap();
        std::fs::write(p.join("d").join("x"), "x").unwrap();
        let ok = std::process::Command::new("mkfifo")
            .arg(p.join("f.env"))
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "mkfifo must be available on unix test hosts");

        let guard = TestDir::at(p.clone());
        assert_ne!(guard.path(), p.as_path());
        assert_eq!(guard.path().parent(), Some(parent.path()));
        assert_eq!(std::fs::read_dir(guard.path()).unwrap().count(), 0);
        let again = std::process::Command::new("mkfifo")
            .arg(guard.path().join("f.env"))
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(again, "mkfifo must succeed in a fresh directory");
        assert_eq!(
            EnvFile::read(&guard.path().join("f.env"))
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
        let new_path = guard.path().to_path_buf();
        drop(guard);
        assert_eq!(
            std::fs::symlink_metadata(&new_path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        // 残骸は無傷。
        assert!(p.join("d").join("x").is_file());
        assert_eq!(std::fs::read_to_string(p.join("stale")).unwrap(), "stale");
        assert!(!std::fs::metadata(p.join("f.env")).unwrap().is_file());
    }

    /// SUP-12・REPAIR-12: 3 OS 共通。通常ファイルとサブディレクトリの残骸を消さず、別名の空のディレクトリで
    /// 書き込みと読み込みが通り、drop で新しい方だけが消える。
    #[test]
    fn sup12_repair12_3506_test_dir_leaves_stale_file_and_dir_untouched() {
        let parent = TestDir::new("envfile-residue-parent");
        let p = parent.path().join("stale");
        std::fs::create_dir_all(p.join("d")).unwrap();
        std::fs::write(p.join("stale"), "stale").unwrap();
        std::fs::write(p.join("d").join("x"), "x").unwrap();

        let guard = TestDir::at(p.clone());
        assert_ne!(guard.path(), p.as_path());
        assert_eq!(std::fs::read_dir(guard.path()).unwrap().count(), 0);
        let f = guard.path().join("a.env");
        std::fs::write(&f, "A=1\n").unwrap();
        owner_only(&f);
        assert_eq!(EnvFile::read(&f).unwrap().vars().len(), 1);
        let new_path = guard.path().to_path_buf();
        drop(guard);
        assert_eq!(
            std::fs::symlink_metadata(&new_path).unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
        assert!(p.join("d").join("x").is_file());
        assert_eq!(std::fs::read_to_string(p.join("stale")).unwrap(), "stale");
    }

    /// SUP-12・REPAIR-12: 残骸の symlink（実在ディレクトリ・宛先なし）を辿らない。
    #[cfg(unix)]
    #[test]
    fn sup12_repair12_3506_test_dir_does_not_follow_symlink_residue() {
        use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
        let parent = TestDir::new("envsym-parent");
        let victim = parent.path().join("victim");
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&victim)
            .unwrap();
        std::fs::write(victim.join("keep"), b"keep").unwrap();
        let link = parent.path().join("link");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let target = parent.path().join("nowhere");
        let dangling = parent.path().join("dangling");
        std::os::unix::fs::symlink(&target, &dangling).unwrap();

        let g1 = TestDir::at(link.clone());
        let g2 = TestDir::at(dangling.clone());
        assert_ne!(g1.path(), link.as_path());
        assert_ne!(g2.path(), dangling.as_path());
        assert_eq!(std::fs::read_dir(g1.path()).unwrap().count(), 0);
        assert_eq!(std::fs::read_dir(&victim).unwrap().count(), 1);
        assert_eq!(std::fs::read(victim.join("keep")).unwrap(), b"keep");
        assert_eq!(
            std::fs::metadata(&victim).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!target.exists());
    }
}

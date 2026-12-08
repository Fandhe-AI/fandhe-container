//! 共有の所有者ロック（`wsl2::lock_owner`）のプロセス間の排他の結合試験（WIN-1・REPAIR-4・REPAIR-5・REPAIR-12）。
//!
//! 公開 API だけを使い、試験バイナリ自身を子プロセスとして起動して別プロセスからロックを保持させる
//! （子の入口は [`owner_lock_child_entry`]。環境変数 `FC_OWNER_LOCK_TEST_ROLE` が無いときは何もしない）。
//! 置き場は子へ渡す `LOCALAPPDATA` で試験用ディレクトリへ向ける。3 OS の既定集合（Windows は `LockFileEx`、
//! 他 OS は `flock`。起動役が使うのは Windows ホストだけ）。

#[path = "../../oci/tests/support/test_root.rs"]
mod test_root;

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use fandhe_container_platform_windows::instrument::{WinOpRecorder, WinOpSample, WinWarning};
use fandhe_container_platform_windows::wsl2::{
    MSG_OWNER_LOCK_BUSY, OwnerId, lock_owner, lock_owner_with_recorder,
};

const ROLE: &str = "FC_OWNER_LOCK_TEST_ROLE";
const OWNER: &str = "FC_OWNER_LOCK_TEST_OWNER";
const WAIT_MS: &str = "FC_OWNER_LOCK_TEST_WAIT_MS";
const MARK: &str = "OWNER_LOCK ";
const PROBE_WAIT: Duration = Duration::from_millis(200);
/// 保持役の終了後に OS が外すのを待つ上限（Windows は終了時の解放の時機を保証しない）。
const AFTER_EXIT_WAIT: Duration = Duration::from_secs(10);

#[derive(Default)]
struct Collect(Mutex<Vec<WinOpSample>>);

impl WinOpRecorder for Collect {
    fn record_win_op(&self, s: &WinOpSample) {
        if let Ok(mut v) = self.0.lock() {
            v.push(*s);
        }
    }

    fn record_win_warning(&self, _w: &WinWarning) {}
}

fn emit(line: &str) {
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "{MARK}{line}");
    let _ = out.flush();
}

/// 子の入口。`hold` は取って印を出し stdin の EOF まで持つ。`probe` は 1 回取りにいき結果と記録を 1 行出す。
#[test]
fn owner_lock_child_entry() {
    let Some(role) = std::env::var_os(ROLE) else {
        return;
    };
    let owner = OwnerId::parse(&std::env::var(OWNER).expect("owner")).expect("owner id");
    let wait = Duration::from_millis(std::env::var(WAIT_MS).expect("wait").parse().expect("ms"));
    match role.to_str() {
        Some("hold") => {
            let lock = lock_owner(&owner, wait).expect("hold");
            emit("held");
            let _ = std::io::stdin().read_to_end(&mut Vec::new());
            drop(lock);
        }
        Some("probe") => {
            let c = Collect::default();
            let result = match lock_owner_with_recorder(&owner, wait, &c) {
                Ok(lock) => {
                    drop(lock);
                    "ok".to_owned()
                }
                Err(e) => format!("{} {}", e.code().as_str(), e.message()),
            };
            let samples = c.0.lock().expect("samples").clone();
            let [s] = samples.as_slice() else {
                panic!("want one sample, got {}", samples.len());
            };
            emit(&format!(
                "result={result} op={} outcome={:?} latency_ms={}",
                s.kind().as_str(),
                s.outcome(),
                s.latency().as_millis()
            ));
        }
        other => panic!("unknown role {other:?}"),
    }
}

fn child(role: &str, base: Option<&Path>, owner: &str, wait: Duration) -> Command {
    let mut cmd = Command::new(std::env::current_exe().expect("current exe"));
    cmd.args([
        "--exact",
        "owner_lock_child_entry",
        "--nocapture",
        "--test-threads=1",
    ])
    .env(ROLE, role)
    .env(OWNER, owner)
    .env(WAIT_MS, wait.as_millis().to_string());
    match base {
        Some(b) => cmd.env("LOCALAPPDATA", b),
        None => cmd.env_remove("LOCALAPPDATA"),
    };
    cmd
}

/// 印の後ろを返す。libtest は `test <名前> ... ` の直後に子の出力を続けるため、行頭に限らない。
fn marked(line: &str) -> Option<String> {
    line.split_once(MARK)
        .map(|(_, rest)| rest.trim_end().to_owned())
}

/// probe の子を 1 回走らせ、(結果と記録の行から所要時間を除いたもの, 所要時間 ms) を返す。
fn probe(base: Option<&Path>, owner: &str, wait: Duration) -> (String, u128) {
    let out = child("probe", base, owner, wait)
        .stdin(Stdio::null())
        .output()
        .expect("probe");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "probe failed: {stdout}");
    let line = stdout.lines().find_map(marked).expect("probe line");
    let (head, ms) = line.rsplit_once(" latency_ms=").expect("latency");
    (head.to_owned(), ms.parse().expect("ms"))
}

/// 保持役の子。drop で強制終了して回収する（失敗時に子を残さない）。
struct Holder {
    child: Child,
    _out: BufReader<ChildStdout>,
}

impl Holder {
    fn start(base: &Path, owner: &str) -> Self {
        let mut child = child("hold", Some(base), owner, AFTER_EXIT_WAIT)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn holder");
        let mut out = BufReader::new(child.stdout.take().expect("stdout"));
        let mut line = String::new();
        loop {
            line.clear();
            // 子は期限つきで取りにいき、取れなければ panic して EOF になるので、この読みは有界。
            assert_ne!(out.read_line(&mut line).expect("read"), 0, "holder exited");
            if marked(&line).as_deref() == Some("held") {
                break;
            }
        }
        Self { child, _out: out }
    }

    /// 強制終了（Windows は TerminateProcess、unix は SIGKILL）。drop も明示 unlock も走らない。
    fn kill(mut self) {
        self.child.kill().expect("kill");
        self.child.wait().expect("wait");
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// WIN-1・REPAIR-5: 別プロセスが持つ間、同じ所有者は期限切れの `TIMEOUT`（固定文言）、別の所有者は取れる。
/// 保持役のプロセスが終わった後は同じ所有者を取り直せる。どの経路も `wsl2.owner_lock` を 1 件記録する（REPAIR-4）。
#[test]
fn win1_owner_lock_excludes_across_processes_until_holder_exits() {
    let root = test_root::test_root("fc-owner-lock-it", "xproc");
    let holder = Holder::start(&root, "c1");

    let (busy, busy_ms) = probe(Some(&root), "c1", PROBE_WAIT);
    assert_eq!(
        busy,
        format!("result=TIMEOUT {MSG_OWNER_LOCK_BUSY} op=wsl2.owner_lock outcome=Failure")
    );
    assert!(busy_ms >= PROBE_WAIT.as_millis(), "{busy_ms}");

    let (other, _) = probe(Some(&root), "c2", PROBE_WAIT);
    assert_eq!(other, "result=ok op=wsl2.owner_lock outcome=Success");

    holder.kill();
    let (again, _) = probe(Some(&root), "c1", AFTER_EXIT_WAIT);
    assert_eq!(again, "result=ok op=wsl2.owner_lock outcome=Success");
}

/// WIN-1・REPAIR-4: `LOCALAPPDATA` が無いと置き場の準備の失敗（`FAILED_PRECONDITION`・固定文言）で、
/// 失敗として 1 件記録する。
#[test]
fn win1_owner_lock_without_local_app_data_is_failed_precondition() {
    let (r, _) = probe(None, "c1", Duration::ZERO);
    assert_eq!(
        r,
        "result=FAILED_PRECONDITION failed to prepare the container share lock \
         op=wsl2.owner_lock outcome=Failure"
    );
}

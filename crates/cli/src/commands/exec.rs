//! `exec` コマンド本体（稼働中コンテナの中でコマンドを実行する。SUP-6・SEC-4・CLI-1・#2626）。
//!
//! `commands::run` が argv を解析した後に [`run_exec`] を呼ぶ。実処理は supervisor crate の
//! `exec::run_command_with_pidfd`（pidfd 固定・namespace / cgroup 参加・制限の再適用・1 拒否 1 件の監査記録）へ委ね、
//! 本 module はその呼び出しに必要な 3 つを揃える配線だけを持つ。
//!
//! # 配線（なぜこの順か）
//!
//! 1. 要求の構築（`ExecRequest`: 絶対パス・argv・`--env` の上限検証。状態ルートを触る前に不正入力を断る）
//! 2. 状態ストアを開き、記録が `Running` で pid を持つことを確かめる。続けて launch 時の env 上書き（create の起動
//!    オプション文書。supervisor の `container_options::store::launch_env_for`）を状態記録の世代と照合して読む
//!    （SUP-12・#2713）。launch の Entrypoint と exec の env を揃えるため（healthcheck と同じ）。文書が欠けている・
//!    世代が合わない場合は **exec しない**（`FailedPrecondition`。オプションを黙って落とさない）
//! 3. 監査の記録先を作る（[`default_audit_sink`]。`<状態ルート>/@audit.log`）。**作れなければ exec しない**（fail-closed。
//!    監査なしで実行する経路は無い。SEC-4）。supervisor へ接続する前に作るのは、監査できない exec のために pidfd を
//!    複製させないため
//! 4. supervisor の制御チャネルから起動時 pidfd の複製を受け取る（`ExecPidfdSource`。`state.json` の pid から
//!    `pidfd_open` する縮退はしない。SEC-1）
//! 5. `run_command_with_pidfd_output_notify` を呼ぶ（監査 sink を必須引数として渡す。env は `config.json` の `process.env` の上に
//!    2 で読んだ launch 時 env、その上に `--env` を重ねる）。exec 子 cgroup の排他作成の直後（worker の fork 前）に、4 の
//!    接続で supervisor へ cgroup の名前を通知し ack を待つ。通知に失敗したら cgroup を消して exec しない（fail-closed）
//!
//! 委譲スコープ（#2626 の review 対応）: core の cgroup 参加は移動元と移動先の共通祖先への書き込み権を要するため、
//! ログインセッションの cgroup からでは `PermissionDenied` になる。`run_exec` は 1 の検査と「稼働中か」の確認の後、
//! 自分自身を `systemd-run --user --scope -p Delegate=yes --` で再実行し（目印の環境変数で再帰を止める）、
//! スコープ内の実行が 2〜5 を行う。親は子の終了コードを引き継ぐ。計測（`OpRecorder`、操作名 `exec`）は
//! 実行した側が 1 回だけ行う（REPAIR-4）。
//!
//! # 子孫の回収（SUP-6・REPAIR-5・#2626 の codex P1）
//!
//! `PR_SET_PDEATHSIG` は「この内側の CLI → worker → 直接のコマンド」の 1 段にしか効かず、コマンドが作った子孫へは継承
//! されない。子孫は既にコンテナ側の cgroup（`exec-*`）へ移っており、cgroup を掃除する CLI 自身も SIGKILL され得るため、
//! CLI の側だけでは `--timeout` を超えて残る子孫を止められない。そこで 4 で pidfd を受け取った **接続を閉じずに** 5 の
//! 終わり（後始末の後）まで保持し、作成した cgroup の名前を通知する。生存する supervisor のガード（`control::exec_guard`）が、
//! 接続の切断（外側・内側の CLI が SIGKILL されても、この接続は閉じる）か保持期限（`--timeout` + 猶予）で、その cgroup を
//! `cgroup.kill` と削除で回収する。通知の ack より前に消えた窓（作成から通知までの一瞬）は、次回の exec 開始時の掃除・
//! delete 前の掃除が回収する。supervisor 自身が消えたときは、コンテナ cgroup ごと delete 前の掃除が回収する。
//!
//! 5 の呼び出しプロセスは **単一スレッド** でなければならない（`setns` は多スレッドを拒否する。core の
//! `fork_single_threaded` が実行時にも強制する）。本 module は 1〜4 でスレッドを起こさない（`plugin_backend` を通る
//! 非 Linux の経路は別）。pidfd（`OwnedFd`）は関数を抜けると閉じ、コマンドへは渡らない（core が `execveat` の前に
//! `close_range` で閉じる）。
//!
//! # 終了コード（ERR-2 との重なり）
//!
//! - コマンドが起動した（`ExecExit::Command`）: `Exited(n)` は `n` をそのまま、`Signaled(s)` は `128 + s`。
//! - コマンドが起動していない（`ExecExit::SetupFailed`。`execve` 前の失敗）: 子の終了状態をそのまま返す
//!   （通常 125 / 126 / 127）。分離違反の拒否は supervisor 側で層 `entrypoint` の監査に 1 件記録済み。
//! - 拒否・期限超過・到達不能（`run_command_with_pidfd` の `Err`、pidfd の受け渡しの失敗等）: エラーコードを ERR-2 の
//!   `OCI_EXIT_*`（1〜10）に写し、stderr に `{"code","message"}` の 1 行を出す。
//!
//! コマンド自身の終了コード 1〜10 は `OCI_EXIT_*` と重なる。見分けは **stderr の構造化エラー行の有無**
//! （行があれば基盤側の失敗、無ければコマンドの終了コード。docker exec と同じ考え方）。`AuditDelivery::SinkFailed` のときの
//! 固定スキーマ 1 行の通知は sink が 1 回だけ出す契約なので、本 module は出し直さない。ただし sink が通知を出せなかった
//! 失敗（プロセス数の上限で通知の子もスレッドも作れない・期限切れ・書き込みの失敗等）は、sink の受け手
//! （`with_unnotified_hook`）が溜め、5 の後に委譲スコープの子が結果の目印ファイル（tmpfs の通常ファイル。fork も
//! スレッドも要らない）へ `exec_audit_record_failed` の行として書く。親は子の終了後に目印から読み戻した行を検証して
//! 自分の stderr へ期限つきで出す（副原因 `isolation_fork_again` は `"primary"`。二重には出さない。出力先が期限を
//! 超えて詰まっていれば行は欠ける。SEC-4・REPAIR-4・REPAIR-5・#4702）。
//!
//! # 未実装・簡易実装（REPAIR-3）
//!
//! - コマンドの標準入出力は `/dev/null` に固定（`exec.rs` のモジュール doc「未実装」）。cwd・ユーザーの指定も無い。
//! - supervisor 不在（孤児化・supervisor の再起動後）の exec は拒否される（起動時 pidfd を失うため。担当は #2688）。
//! - rootful の起動（`start` が `UNIMPLEMENTED`）は対象外。healthcheck の配線は #2441。
//! - 非 Linux は plugin 経由（#1869 の設計・TASK-125）。現状は他のコマンドと同じく fail-closed で失敗する。
//! - 2 の起動オプション文書の読み取りは期限つきの作業スレッドで包まない（5 の単一スレッドの前提を保つため。healthcheck の exec 専用
//!   helper と同じ残余。REPAIR-5）。全体の期限は委譲スコープの親が `--timeout` と猶予（`PARENT_GRACE`）で縛る（前提と残余は呼び出し箇所のコメント）。
//! - `--env KEY=VALUE` の値は CLI 自身の argv と委譲スコープの再実行（`systemd-run`）の argv に載り、同じホストの他プロセスから
//!   `/proc/<pid>/cmdline` で読める。秘密は `--env` で渡さない（値を argv に載せない `--env-file` は未実装。SEC-1・#3805）。

#[cfg(target_os = "linux")]
pub(super) use linux::run_exec;

#[cfg(not(target_os = "linux"))]
pub(super) fn run_exec(
    global: &super::args::GlobalArgs,
    _args: &super::args::ExecArgs,
) -> super::CliExit {
    use fandhe_container_core::traits::ErrorCode;

    use super::CliExit;

    // 他のコマンドと同じ plugin 発見機構の拒否に到達させる（OS 別のバックエンド振り分け。CLI-2 の対象外）。
    match super::create_start::open_store(global) {
        Err(e) => super::list_logs::store_open_failure(&e),
        Ok(_) => CliExit::failed(ErrorCode::Unimplemented),
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::{OsStr, OsString};
    use std::os::fd::BorrowedFd;
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::Path;
    use std::process::Command;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{
        AuditSink, AuditedRejection, NoticeGap, UnnotifiedHook,
    };
    use fandhe_container_core::exec::{ChildExit, ExecCgroupName, ExecExit};
    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::oci_runtime::OCI_EXIT_INTERNAL;
    use fandhe_container_core::traits::{
        ContainerId, ContainerState, ErrorCode, ErrorDetail, GetStateRequest, StateRecord,
        StateStore, TraitError,
    };
    use fandhe_container_supervisor::container_options::store::launch_env_for;
    use fandhe_container_supervisor::control::listener::effective_uid;
    use fandhe_container_supervisor::control::{ExecPidfdSource, production_exec_pidfd_source};
    use fandhe_container_supervisor::exec::{
        AuditedOutcome, ExecLaunchIo, ExecRequest, ExecStdio, default_audit_sink,
        run_command_with_pidfd_output_notify,
    };
    use fandhe_container_supervisor::start_contract::USER_SCOPE_WRAPPER_ARGS;
    use fandhe_container_supervisor::user_scope::user_manager_env;

    use super::super::CliExit;
    use super::super::args::{ExecArgs, GlobalArgs};
    use super::super::create_start::open_store;
    use super::super::list_logs::{record_op, store_open_failure};
    use super::super::supervisor_start::locate as locate_systemd_run;
    use crate::error::CliError;

    /// pidfd の受け渡しに割り当てる上限（全体の期限の内側で打ち切る。REPAIR-5）。
    const HANDOVER_BUDGET: Duration = Duration::from_secs(5);

    /// 監査の記録先を作る注入点（本番は [`production_sink`]）。引数は検査済みの状態ルート。
    type SinkFactory<'a> = dyn Fn(&Path) -> Result<Box<dyn AuditSink>, TraitError> + 'a;

    /// exec 子 cgroup の排他作成の直後に呼ぶ通知（pidfd を渡した supervisor へ名前を伝え、ack を待つ。失敗は exec の中止）。
    type OnCreated<'a> = dyn Fn(&ExecCgroupName) -> Result<(), TraitError> + 'a;

    /// 実行役へ渡す、exec の入出力以外の文脈（引数の数を抑えるための束）。
    pub(super) struct RunContext<'a> {
        /// launch 時の env 上書き（`KEY=VALUE`。状態記録の世代と照合済みの文書から読んだもの）。
        pub(super) launch_env: &'a [String],
        /// exec 子 cgroup の作成通知（実行役は作成の直後、worker の fork 前に 1 回呼ぶ。SUP-6・REPAIR-5・#2626）。
        pub(super) on_created: &'a OnCreated<'a>,
    }

    /// `run_command_with_pidfd_output_notify` の注入点（本番は [`production_runner`]。試験は偽の実行役を渡す）。
    /// 4 番目の引数は launch 時の env 上書きと作成通知（[`RunContext`]）。
    /// 成功側は終了状態（`ExecExit`）だけを返す。`AuditedOutcome` の他の欄（適用件数・監査配送の結果）は CLI の
    /// 終了コードに影響せず、`ExecOutcome` は外から構築できないため、注入点は `ExecExit` に絞る。
    type Runner<'a> = dyn Fn(
            &StateRecord,
            BorrowedFd<'_>,
            &ExecRequest,
            &RunContext<'_>,
            Duration,
            &dyn AuditSink,
        ) -> Result<ExecExit, AuditedRejection<TraitError>>
        + 'a;

    /// 本番の記録先: `<状態ルート>/@audit.log` を主経路にする `FileAuditSink`（#1594）。通知 1 行を出せなかった失敗は
    /// `unnotified` へ溜める（5 の後に [`run_exec`] が目印経由で親に出させる。#4702）。
    fn production_sink(
        root: &Path,
        unnotified: &Unnotified,
    ) -> Result<Box<dyn AuditSink>, TraitError> {
        default_audit_sink(Some(root.to_path_buf())).map(|s| {
            Box::new(s.with_unnotified_hook(collect_into(unnotified))) as Box<dyn AuditSink>
        })
    }

    /// sink が通知 1 行を出せなかった失敗 1 件（固定語彙の値だけ。`message` は持たない。SEC-4・REPAIR-4・#4702）。
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Unnoticed {
        code: ErrorCode,
        detail: Option<ErrorDetail>,
        /// sink の短命スレッドが行の途中まで書いていた（出すときは先に改行を 1 つ書く）。
        after_fragment: bool,
    }

    /// sink が通知 1 行を出せなかった失敗の置き場（SEC-4・REPAIR-4・#4702）。
    type Unnotified = Arc<Mutex<Vec<Unnoticed>>>;

    /// [`Unnotified`] に溜める件数の上限（1 回の exec の記録は拒否・終了シグナルの数件。超えた分は捨てる）。
    const UNNOTIFIED_CAP: usize = 8;

    /// 結果の目印ファイルから読み戻す行の上限（バイト。超えたら読み戻さない。DoS 対策）。
    const UNNOTIFIED_MARKER_MAX: u64 = 4096;

    /// 溜めた行を出すスレッドを待つ上限（stderr が満杯の pipe で読み手が止まっていても戻る。REPAIR-5）。
    const UNNOTIFIED_DEADLINE: Duration = Duration::from_millis(500);

    /// 行の固定の先頭（[`unnotified_lines`] と [`parse_unnotified_lines`] が共有する）。
    const UNNOTIFIED_PREFIX: &str = "{\"event\":\"exec_audit_record_failed\",\"code\":\"";

    /// `unnotified` へ溜める受け手。記録の呼び出しスレッド（単一スレッドの区間）から呼ばれるため、ロックは待たず
    /// （`try_lock`）、書き込みもスレッドの起動もしない。
    fn collect_into(unnotified: &Unnotified) -> UnnotifiedHook {
        let unnotified = Arc::clone(unnotified);
        Arc::new(move |e: &TraitError, gap: NoticeGap| {
            if let Ok(mut g) = unnotified.try_lock()
                && g.len() < UNNOTIFIED_CAP
            {
                g.push(Unnoticed {
                    code: e.code(),
                    detail: e.detail(),
                    after_fragment: gap == NoticeGap::AfterFragment,
                });
            }
        })
    }

    /// 溜めた失敗の行（1 件 1 行・LF 終端）。値は固定トークンだけで、`message` を含めない（ERR-1・ログ注入の回避）。
    /// 断片の後の行は先に改行を 1 つ書く（断片と連結しない。REPAIR-4）。
    fn unnotified_lines(items: &[Unnoticed]) -> Vec<u8> {
        let mut out = String::new();
        for u in items {
            if u.after_fragment {
                out.push('\n');
            }
            out.push_str(UNNOTIFIED_PREFIX);
            out.push_str(u.code.as_str());
            out.push('"');
            if let Some(d) = u.detail {
                out.push_str(&format!(",\"primary\":\"{}\"", d.as_str()));
            }
            out.push_str("}\n");
        }
        out.into_bytes()
    }

    /// [`unnotified_lines`] の逆。完全に一致する行だけを値へ戻し、他の行は捨てる（目印ファイルは子が書くが、内容を
    /// そのまま親の stderr へ流さない。fail-closed）。空行は次の行が断片の後であることを表す。
    fn parse_unnotified_lines(bytes: &[u8]) -> Vec<Unnoticed> {
        let Ok(text) = std::str::from_utf8(bytes) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut after_fragment = false;
        // 改行で終わる行だけを扱う（最後の改行の後ろの要素は、途中で切れた行か空なので捨てる）。
        let complete = text.rsplit_once('\n').map_or("", |(head, _)| head);
        for line in complete.split('\n') {
            if line.is_empty() {
                after_fragment = true;
                continue;
            }
            let parsed = line
                .strip_prefix(UNNOTIFIED_PREFIX)
                .and_then(|rest| rest.split_once('"'))
                .and_then(|(code, rest)| {
                    let code = ErrorCode::from_name(code)?;
                    let detail = match rest {
                        "}" => None,
                        _ => Some(ErrorDetail::from_name(
                            rest.strip_prefix(",\"primary\":\"")?.strip_suffix("\"}")?,
                        )?),
                    };
                    Some((code, detail))
                });
            if let Some((code, detail)) = parsed
                && out.len() < UNNOTIFIED_CAP
            {
                out.push(Unnoticed {
                    code,
                    detail,
                    after_fragment,
                });
            }
            after_fragment = false;
        }
        out
    }

    /// 溜めた失敗を取り出す（以後は空。二重に出さない）。
    fn take_unnotified(unnotified: &Unnotified) -> Vec<Unnoticed> {
        unnotified
            .lock()
            .map(|mut g| std::mem::take(&mut *g))
            .unwrap_or_default()
    }

    /// 失敗の行を stderr へ期限つきで出す（SEC-4・REPAIR-4・REPAIR-5・#4702）。
    ///
    /// 別スレッドで書いて [`UNNOTIFIED_DEADLINE`] まで待ち、超えたら待たずに戻る（詰まったスレッドは取り残すが、CLI は
    /// この後すぐ終わる）。スレッドを起動できなければ、待たずに書ける出力先（AF_UNIX socket）にだけ 1 回書く。
    /// 委譲スコープの子はこれを使わず、行を結果の目印ファイルへ書いて親に出させる（[`write_result_marker`]。子の
    /// stderr は親が読む pipe で、スレッドを作れないとき待たずに書けないため）。
    fn emit_unnotified(items: &[Unnoticed]) {
        if items.is_empty() {
            return;
        }
        let bytes = unnotified_lines(items);
        let len = bytes.len();
        // 書けたバイト数を返す（最初の失敗で止める。`write_all` は書けた量を返さない）。
        let (tx, rx) = std::sync::mpsc::channel::<usize>();
        let job = bytes.clone();
        let spawned = std::thread::Builder::new()
            .name("exec-audit-notice".into())
            .spawn(move || {
                use std::io::Write as _;
                let mut err = std::io::stderr().lock();
                let mut written = 0usize;
                while let Some(rest) = job.get(written..).filter(|r| !r.is_empty()) {
                    match err.write(rest) {
                        Ok(0) => break,
                        Ok(n) => written = written.saturating_add(n),
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(_) => break,
                    }
                }
                let _ = err.flush();
                let _ = tx.send(written);
            });
        let written = if spawned.is_ok() {
            // 期限内に終わらなければ書き続けうるので、断片が残るものとして扱う。
            rx.recv_timeout(UNNOTIFIED_DEADLINE).ok()
        } else {
            #[cfg(feature = "plugin")]
            let sent = fandhe_container_plugin::write_stderr_nonblocking(&bytes).unwrap_or(0);
            #[cfg(not(feature = "plugin"))]
            let sent = 0;
            Some(sent)
        };
        if leaves_fragment(written, len) {
            super::super::mark_stderr_fragment();
        }
    }

    /// stderr へ `len` バイトの行を書いた結果 `written`（期限切れは `None`）が、改行で終わらない断片を残し得るか。
    /// 残し得るなら `main` が結果の JSON の前に改行で分離する（ERR-1・REPAIR-4・#4702）。
    fn leaves_fragment(written: Option<usize>, len: usize) -> bool {
        match written {
            None => true,
            Some(n) => n > 0 && n < len,
        }
    }

    /// 子が結果の目印ファイルの先頭に書く印（「CLI として最後まで走った」。続けて失敗の行が並ぶ）。
    const RESULT_DONE: &[u8] = b"done\n";

    /// 結果の目印ファイルの中身（[`read_held_marker`] の戻り値）。
    #[derive(Debug, Default, PartialEq, Eq)]
    struct MarkerReport {
        /// 子が最後まで走った（先頭が [`RESULT_DONE`]）。
        ran: bool,
        /// 子の sink が通知を出せなかった失敗（上限 [`UNNOTIFIED_MARKER_MAX`] を超えたら空）。
        unnotified: Vec<Unnoticed>,
    }

    /// 親が排他作成して保持している目印ファイル `file` を先頭から読む（パスで開き直さない。FIFO・symlink に
    /// 差し替えられても待たない。読み取りは上限 [`UNNOTIFIED_MARKER_MAX`] + 1 バイト。REPAIR-5・#4702）。
    fn read_held_marker(file: &mut std::fs::File) -> MarkerReport {
        use std::io::{Read as _, Seek as _};
        let mut buf = Vec::new();
        let read = file.rewind().and_then(|()| {
            (&mut *file)
                .take(UNNOTIFIED_MARKER_MAX + 1)
                .read_to_end(&mut buf)
        });
        let Ok(n) = read else {
            return MarkerReport::default();
        };
        let Some(rest) = buf.strip_prefix(RESULT_DONE) else {
            return MarkerReport::default();
        };
        let unnotified = if (n as u64) <= UNNOTIFIED_MARKER_MAX {
            parse_unnotified_lines(rest)
        } else {
            Vec::new()
        };
        MarkerReport {
            ran: true,
            unnotified,
        }
    }

    /// 本番の実行役: supervisor の通しの入口（launch 時 env を重ねる版。healthcheck と同じ env の規則。#2713）。
    /// 作成通知つきの入口を使い、標準入出力は従来どおり `/dev/null`（`ExecStdio::NONE`）のまま。
    fn production_runner(
        record: &StateRecord,
        pidfd: BorrowedFd<'_>,
        request: &ExecRequest,
        ctx: &RunContext<'_>,
        timeout: Duration,
        audit: &dyn AuditSink,
    ) -> Result<ExecExit, AuditedRejection<TraitError>> {
        run_command_with_pidfd_output_notify(
            record,
            pidfd,
            request,
            timeout,
            audit,
            ExecLaunchIo {
                launch_env: ctx.launch_env,
                stdio: ExecStdio::NONE,
                on_created: Some(ctx.on_created),
                cancel: None,
                signal: None,
                pty: None,
            },
        )
        .map(|AuditedOutcome { outcome, .. }| outcome.exit)
    }

    /// 要求を構築する（`ExecRequest::new` が絶対パス・argv・件数・長さ・NUL を検証する。`--env` は上限を検証して足す）。
    fn build_request(args: &ExecArgs) -> Result<ExecRequest, TraitError> {
        let argv = std::iter::once(args.path.clone()).chain(args.args.iter().cloned());
        ExecRequest::new(args.path.as_str(), argv)?.with_env(&args.env)
    }

    /// 子の終了状態をプロセスの終了コードへ写す（`Exited(n)` は `n`、`Signaled(s)` は `128 + s`）。
    /// 範囲外の値は `OCI_EXIT_INTERNAL`（1）に倒す（値を捏造しない）。
    fn child_exit_code(exit: ChildExit) -> u8 {
        let code = match exit {
            ChildExit::Exited(n) => u8::try_from(n).ok(),
            ChildExit::Signaled(s) => s.checked_add(128).and_then(|c| u8::try_from(c).ok()),
            _ => None,
        };
        code.unwrap_or(OCI_EXIT_INTERNAL.get())
    }

    /// 配線の本体。成功は「コマンドの終了コード」（コマンドが起動していない場合の子の終了状態を含む）、
    /// 失敗は基盤側の構造化エラー。順序と契約はモジュール doc。
    pub(super) fn exec_in_container(
        store: &dyn StateStore,
        source: &dyn ExecPidfdSource,
        make_sink: &SinkFactory<'_>,
        run: &Runner<'_>,
        id: &ContainerId,
        request: &ExecRequest,
        timeout: Duration,
    ) -> Result<u8, TraitError> {
        let started = Instant::now();
        let total_deadline = started.checked_add(timeout).unwrap_or(started);

        let record = store.get(&GetStateRequest::new(id.clone()))?;
        let status = record.status();
        let pid = match status.pid() {
            Some(pid) if status.state() == ContainerState::Running => pid,
            _ => {
                return Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "container is not running",
                ));
            }
        };

        // 監査の記録先を先に作る（作れなければ supervisor へ接続も exec もしない。fail-closed）。
        let root = store.host_state_root().ok_or_else(|| {
            TraitError::new(
                ErrorCode::Unimplemented,
                "the state store does not expose a host state root",
            )
        })?;
        // launch 時の env 上書きを状態記録の世代と照合して読む（欠落・世代不一致は exec しない。SUP-12・#2713）。
        // 期限の前提(REPAIR-5・#3805): 作業スレッドでは包まない。後段の `run_command_with_pidfd_output_notify` が単一スレッドを
        // 要求しスレッドを残せないため。open は nofollow・nonblock、読み取りは上限つきで、止まるのは状態ルートがハングした
        // ネットワーク FS / FUSE 上の場合に限る。その最後の歯止めは委譲スコープの親の期限（`--timeout` + `PARENT_GRACE`。
        // 超えると `kill_and_reap` の SIGKILL で、子は PDEATHSIG で連動する）。残余: D 状態で SIGKILL が届かない場合と、
        // 目印の環境変数を手で与えて内側を直接走らせた場合は外側の期限が効かない（同じ uid の利用者自身のプロセスで権限は増えない）。
        let launch_env = launch_env_for(root, &record)?;
        let sink = make_sink(root)?;

        // pidfd の受け渡しは全体の期限の内側で、さらに上限を設ける。
        let handover_deadline = total_deadline.min(started + HANDOVER_BUDGET);
        // 接続（`handover`）は run が戻って後始末が終わるまで保持する。drop が切断で、supervisor はそのとき通知済みの
        // exec 子 cgroup を回収する（この CLI が SIGKILL されても同じ。通常終了では先に消していて何も起きない）。
        let handover = source.obtain(id, pid, handover_deadline)?;

        // 残りの時間が `run_command_with_pidfd_env` の全体の上限になる（準備から終了待ちまで）。
        let remaining = total_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TraitError::new(
                ErrorCode::Timeout,
                "exec timed out before the command started",
            ));
        }
        let on_created = |name: &ExecCgroupName| handover.notify_created(name, total_deadline);
        let ctx = RunContext {
            launch_env: &launch_env,
            on_created: &on_created,
        };
        match run(
            &record,
            handover.pidfd(),
            request,
            &ctx,
            remaining,
            sink.as_ref(),
        ) {
            Ok(exit) => Ok(child_exit_code(exit.child_exit())),
            // 拒否は記録の成否に関わらず覆らない。記録の失敗の通知は sink が 1 回だけ出す（ここでは出し直さない。
            // sink が出せなかった分は呼び出し元が 5 の後に出す。#4702）。
            Err(AuditedRejection { error, .. }) => Err(error),
        }
    }

    /// 委譲スコープの内側で動いていることを子へ伝える環境変数（再実行の無限再帰を止める目印）。
    /// 偽装されても exec 側の cgroup 参加が `PermissionDenied` で fail-closed になるだけで、権限は増えない。
    const IN_SCOPE_ENV: &str = "FANDHE_CONTAINER_EXEC_IN_USER_SCOPE";

    /// 委譲スコープで再実行するコマンドを組む（`systemd-run --user --scope ... -- <自分> <元の argv>`。シェルも文字列連結も使わない）。
    fn scoped_command(
        systemd_run: &Path,
        exe: &Path,
        argv: impl IntoIterator<Item = OsString>,
        xdg: &OsStr,
    ) -> Command {
        let mut cmd = Command::new(systemd_run);
        cmd.args(USER_SCOPE_WRAPPER_ARGS);
        cmd.arg(exe);
        cmd.args(argv);
        cmd.env("XDG_RUNTIME_DIR", xdg);
        cmd.env(IN_SCOPE_ENV, "1");
        cmd
    }

    /// 子プロセスの終了状態を exec の終了コードへ写す（シグナル終了は `128 + s`。範囲外は `OCI_EXIT_INTERNAL`）。
    fn status_to_code(status: std::process::ExitStatus) -> u8 {
        let code = match (status.code(), status.signal()) {
            (Some(c), _) => u8::try_from(c).ok(),
            (None, Some(s)) => s.checked_add(128).and_then(|c| u8::try_from(c).ok()),
            (None, None) => None,
        };
        code.unwrap_or(OCI_EXIT_INTERNAL.get())
    }

    /// 再実行した子が「CLI として最後まで走った」ことを親へ伝える目印ファイルの絶対パス（環境変数）。
    /// systemd-run 自身の失敗（スコープ登録の失敗・user マネージャの stale ソケット等）は、子の CLI が走らないため
    /// 目印が作られず、親が「コマンドの失敗」と取り違えない（終了コード 1〜10 は ERR-2 と重なるため。ERR-2・SUP-6）。
    const RESULT_FILE_ENV: &str = "FANDHE_CONTAINER_EXEC_RESULT_FILE";
    /// 親が排他作成した目印ファイルの素性（`<st_dev>:<st_ino>`。環境変数）。子は開いた fd がこれと一致する通常ファイル
    /// のときだけ書く（パスが差し替えられても、親が確保したファイル以外へ書かない。SEC-1・#4702）。
    const RESULT_FILE_ID_ENV: &str = "FANDHE_CONTAINER_EXEC_RESULT_FILE_ID";
    /// 再実行した子へ渡す絶対期限（`/proc/uptime` の経過時間による、ミリ秒の単調な絶対時刻。`CLOCK_BOOTTIME` で
    /// 同一ホストの別プロセスと比較できる）。子は実行開始時にここから残り時間を算出し、`--timeout` と小さい方を
    /// 全体の期限にする（延長はしない）。残り時間そのものを渡すと、子の起動（D-Bus 接続・scope 登録）に使った時間が
    /// 差し引かれず `--timeout` を超えて実行できる（REPAIR-5）ため、絶対時刻で渡す。
    const DEADLINE_MS_ENV: &str = "FANDHE_CONTAINER_EXEC_DEADLINE_MS";
    /// 再実行した子へ渡す親 CLI の pid。子は `PR_SET_PDEATHSIG` の設定後に実際の親と照合し、設定前に親が
    /// 終わっていた競合を検出する（#2626・SUP-6）。
    const PARENT_PID_ENV: &str = "FANDHE_CONTAINER_EXEC_PARENT_PID";
    /// 再実行した子が stderr の最初に書く開始行に含める使い捨ての値（環境変数）。
    /// 親はこの行が現れるまでの systemd-run 自身の stderr（D-Bus 接続失敗等の非 JSON の診断）を捨てる（ERR-1・ERR-2）。
    /// 区切りは同じ pipe の中の行なので、時刻やファイルの存在で推定する場合と違い、読み取りの前後関係に左右されない。
    const START_NONCE_ENV: &str = "FANDHE_CONTAINER_EXEC_START_NONCE";
    /// 開始行の接頭辞（行は `<接頭辞><nonce>\n`）。
    const START_LINE_PREFIX: &str = "\u{1e}fandhe-exec-start:";
    /// 開始行が現れるまでに保持する wrapper の診断の上限（超えた分は先頭から捨て、開始行の長さ分だけ末尾を残す）。
    const START_SCAN_CAP: usize = 64 * 1024;
    /// 親が子の自前の Timeout 報告を待つ猶予。内側の worker 回収（supervisor の `WORKER_GRACE` 7 秒）と
    /// 子 cgroup の後始末（同 `CHILD_CGROUP_CLEANUP_TIMEOUT` 5 秒）の合計以上にし、通常の期限切れでは
    /// 子が自前の構造化 Timeout を出して cgroup を回収し終えてから親が待ち終えるようにする（REPAIR-5・SUP-6）。
    const PARENT_GRACE: Duration = Duration::from_secs(14);

    /// 試験専用: 親の猶予を差し替える環境変数（10 進ミリ秒。feature `start-test-support` のときだけ読む）。
    /// 期限超過の試験（SUP-6・REPAIR-5）が 14 秒待たずに済むようにするためで、本番のビルドにはこの環境変数を読む
    /// コードが存在せず、最適化ビルドで feature を有効にするとコンパイルが止まる（`lib.rs`）。
    #[cfg(feature = "start-test-support")]
    const TEST_PARENT_GRACE_MS_ENV: &str = "FANDHE_CONTAINER_TEST_EXEC_PARENT_GRACE_MS";

    /// 親が子の自前の Timeout 報告を待つ猶予（本番は [`PARENT_GRACE`] 固定）。
    fn parent_grace() -> Duration {
        #[cfg(feature = "start-test-support")]
        if let Some(ms) = std::env::var(TEST_PARENT_GRACE_MS_ENV)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
        {
            return Duration::from_millis(ms);
        }
        PARENT_GRACE
    }
    /// 親が子を `SIGKILL` した後の回収待ちの上限（無期限に待たない。REPAIR-5）。
    const REAP_BOUND: Duration = Duration::from_secs(2);
    /// systemd-run の stderr を一度に読む量と、捕捉を終えるのを待つ上限。
    const STDERR_CHUNK: usize = 4096;
    const STDERR_DRAIN_WAIT: Duration = Duration::from_secs(1);
    /// 子の終了待ちの確認間隔。
    const WAIT_POLL: Duration = Duration::from_millis(20);

    /// `/proc/uptime` の本文（`"<稼働秒> <アイドル秒>"`）から稼働時間をミリ秒で取り出す。壊れていれば `None`。
    /// 小数部は最大 2 桁（10ms 刻み）として扱い、それ以上は切り捨てる。
    fn parse_uptime_ms(text: &str) -> Option<u64> {
        let first = text.split_whitespace().next()?;
        let (secs, frac) = first.split_once('.').unwrap_or((first, ""));
        let secs: u64 = secs.parse().ok()?;
        let mut ms_frac = 0u64;
        for (i, ch) in frac.chars().take(3).enumerate() {
            let digit = u64::from(ch.to_digit(10)?);
            let scale = [100u64, 10, 1].get(i).copied()?;
            ms_frac = ms_frac.checked_add(digit.checked_mul(scale)?)?;
        }
        secs.checked_mul(1000)?.checked_add(ms_frac)
    }

    /// 単調な現在時刻（ミリ秒。`/proc/uptime`＝`CLOCK_BOOTTIME`。壁時計の調整に影響されず、別プロセスと比較できる）。
    fn monotonic_now_ms() -> Option<u64> {
        parse_uptime_ms(&std::fs::read_to_string("/proc/uptime").ok()?)
    }

    /// 絶対期限 `deadline_ms` までの残り時間。過ぎていれば 1ms（0 にせず、内側の期限切れの経路で `Timeout` を返す）。
    fn remaining_until(deadline_ms: u64, now_ms: u64) -> Duration {
        Duration::from_millis(deadline_ms.saturating_sub(now_ms).max(1))
    }

    /// 委譲スコープ内の子が使う期限。絶対期限の環境変数が無い・壊れている・時計を読めないときは `--timeout` のまま、
    /// 読めたときは実行開始時の残り時間と `--timeout` の小さい方（延長はしない）。
    fn scoped_timeout(requested: Duration) -> Duration {
        let remaining = std::env::var(DEADLINE_MS_ENV)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .zip(monotonic_now_ms())
            .map(|(deadline, now)| remaining_until(deadline, now));
        remaining.map_or(requested, |r| requested.min(r))
    }

    /// 委譲スコープ内の子が、親 CLI の終了に追従して止まるようにする（親の SIGTERM・SIGHUP・SIGKILL を含む。#2626・SUP-6）。
    /// `PR_SET_PDEATHSIG` を設定した後で実際の親が親 CLI であることを照合する（設定前に親が終わっていた競合を閉じる）。
    /// 子の worker とコマンドは core が同じ設定を持つため、子が止まれば連鎖して止まる。ただし停止するのは直接の
    /// 1 段（この子 → worker → 直接のコマンド）だけで、コマンドが作った子孫には継承されない。子孫は supervisor が
    /// pidfd の接続の切断を検出して exec 子 cgroup ごと回収する（モジュール doc「子孫の回収」）。設定できない・親が居ないときは
    /// 実行せず失敗する（fail-closed。親へ中断が届かない実行を残さない）。
    fn bind_to_parent_lifetime() -> Result<(), TraitError> {
        let fail = || TraitError::new(ErrorCode::Unavailable, "the exec parent is gone");
        crate::sys::set_parent_death_sigkill().map_err(|_| {
            TraitError::new(
                ErrorCode::Unavailable,
                "failed to bind the exec to its parent process",
            )
        })?;
        let expected: u32 = std::env::var(PARENT_PID_ENV)
            .ok()
            .and_then(|v| v.parse().ok())
            .ok_or_else(fail)?;
        if std::os::unix::process::parent_id() == expected {
            Ok(())
        } else {
            Err(fail())
        }
    }

    /// 子が最後まで走ったことを、親が排他作成した目印ファイルへ書く（作らない。無ければ書かず、親は wrapper 失敗と判断する）。
    ///
    /// 先頭に [`RESULT_DONE`]、続けて sink が通知を出せなかった失敗の行 `lines`（[`unnotified_lines`]）を 1 回で書き、
    /// 親が子の終了後に自分の stderr へ出す（SEC-4・REPAIR-4・#4702）。目印は `XDG_RUNTIME_DIR`（tmpfs）の通常ファイルで、
    /// fork もスレッドも要らない。同じ uid の別プロセスがパスを FIFO に差し替えると open で止まり得るが、親の期限
    /// （`--timeout` + 猶予）で子ごと止まる。目印の環境変数が無い（委譲スコープの外）なら `false` を返し、呼び出し側が
    /// 自分で出す。
    fn write_result_marker(lines: &[u8]) -> bool {
        use std::io::Write as _;
        let Some(path) = std::env::var_os(RESULT_FILE_ENV) else {
            return false;
        };
        let expected = std::env::var(RESULT_FILE_ID_ENV).ok();
        if let Some(mut f) = expected.and_then(|id| open_parent_marker(Path::new(&path), &id)) {
            let mut buf = RESULT_DONE.to_vec();
            buf.extend_from_slice(lines);
            let _ = f.write_all(&buf);
        }
        true
    }

    /// 目印ファイルの素性の表現（`<st_dev>:<st_ino>`。[`RESULT_FILE_ID_ENV`]）。
    fn marker_identity(m: &std::fs::Metadata) -> String {
        use std::os::unix::fs::MetadataExt as _;
        format!("{}:{}", m.dev(), m.ino())
    }

    /// 親が確保した目印ファイルを追記用に開く（SEC-1・REPAIR-5・#4702）。symlink を辿らず（`O_NOFOLLOW`）、FIFO でも
    /// 待たない（`O_NONBLOCK`。書き込み専用の FIFO は読み手が無ければ `ENXIO`）。開いた fd が通常ファイル・リンク数 1・
    /// 自分の uid 所有で、素性が `expected` と一致するときだけ返す（それ以外は書かない。親は wrapper 失敗と判断する）。
    fn open_parent_marker(path: &Path, expected: &str) -> Option<std::fs::File> {
        use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
        let flags = fandhe_container_core::open_flags::NofollowOpenFlags::current()?;
        let f = std::fs::OpenOptions::new()
            .append(true)
            .custom_flags(flags.file_nofollow_nonblock())
            .open(path)
            .ok()?;
        let m = f.metadata().ok()?;
        let euid = effective_uid().ok()?;
        (m.is_file() && m.nlink() == 1 && m.uid() == euid && marker_identity(&m) == expected)
            .then_some(f)
    }

    /// 開始行を stderr へ書く（環境変数が無ければ何もしない）。どの出力よりも前に呼ぶ。
    fn write_start_line() {
        use std::io::Write;
        let Some(nonce) = std::env::var_os(START_NONCE_ENV) else {
            return;
        };
        let Some(nonce) = nonce.to_str() else {
            return;
        };
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{START_LINE_PREFIX}{nonce}");
        let _ = err.flush();
    }

    /// 呼び出しプロセスを user マネージャの委譲スコープへ移すため、自分自身を `systemd-run --user --scope` で再実行する。
    ///
    /// core の cgroup 参加（`exec/cgroup_join.rs`）は移動元と移動先の共通祖先の `cgroup.procs` への書き込み権を要する。
    /// ログインセッションの cgroup からでは祖先が root 所有で `PermissionDenied` になるため、user マネージャ配下
    /// （委譲済み）の scope で実行する。systemd-run は scope 登録後に同じプロセスでコマンドを exec する。
    /// 再実行した子が終了コードと stderr の構造化エラー行を決め、親は終了コードだけを引き継ぐ（stdout は継承。stderr は子の開始行までの wrapper の診断を捨て、以降を流す）。
    /// 親は全体の期限（`timeout` + 猶予）の間だけ待ち、超えたら子を止めて回収し `Timeout` を返す（REPAIR-5）。
    /// 子が目印を作らずに終わったとき（systemd-run 自身の失敗）は固定文言の構造化エラーにする。
    /// 前提（systemd-run・user マネージャ）が満たせないときは exec せず失敗する（fail-closed）。
    /// 子を `SIGKILL` して有限時間だけ回収を待つ。回収できたかを返す（待ち続けない。REPAIR-5）。
    fn kill_and_reap(child: &mut std::process::Child) -> bool {
        let _ = child.kill();
        let deadline = Instant::now() + REAP_BOUND;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return true,
                Ok(None) if Instant::now() < deadline => std::thread::sleep(WAIT_POLL),
                _ => return false,
            }
        }
    }

    /// 開始行 `needle` が現れるまでに読んだ出力 `scan` から、開始行の直後の位置を探す。
    fn find_after(scan: &[u8], needle: &[u8]) -> Option<usize> {
        scan.windows(needle.len())
            .position(|w| w == needle)
            .map(|p| p + needle.len())
    }

    /// systemd-run の stderr を、開始行までは捨て、以降を親の stderr へ流しながら読み切る（ERR-1・ERR-2）。
    /// 子は最初の出力として開始行（`<接頭辞><nonce>\n`）を同じ pipe へ書くため、pipe 内の順序で wrapper の診断と
    /// 子の出力が分かれる。1 回の read に両方が入っても開始行の位置で切る。開始行が現れないまま終わったときは
    /// 何も流さない（子が走っていない＝wrapper の失敗。親は固定文言の構造化エラーにする）。終了で `done` を立てる。
    fn forward_after_start(
        mut stderr: std::process::ChildStderr,
        nonce: String,
        done: std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        use std::io::{Read, Write};
        let needle = format!("{START_LINE_PREFIX}{nonce}\n").into_bytes();
        let mut scan: Vec<u8> = Vec::new();
        let mut started = false;
        let mut buf = [0u8; STDERR_CHUNK];
        while let Ok(n) = stderr.read(&mut buf) {
            let Some(chunk) = buf.get(..n).filter(|c| !c.is_empty()) else {
                break;
            };
            let rest: &[u8] = if started {
                chunk
            } else {
                scan.extend_from_slice(chunk);
                match find_after(&scan, &needle) {
                    Some(end) => {
                        started = true;
                        scan.get(end..).unwrap_or_default()
                    }
                    None => {
                        // 上限を超えたら先頭から捨てる（開始行をまたぐ分だけ末尾を残す）。
                        let keep = needle.len().saturating_sub(1);
                        if scan.len() > START_SCAN_CAP {
                            let cut = scan.len().saturating_sub(keep);
                            scan.drain(..cut);
                        }
                        continue;
                    }
                }
            };
            if !rest.is_empty() {
                let mut out = std::io::stderr().lock();
                let _ = out.write_all(rest);
                let _ = out.flush();
            }
            if started {
                scan.clear();
            }
        }
        done.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// 戻り値の後ろは「計測を子が行った」かどうか（起動前の失敗・wrapper の失敗・親の期限切れは親が計測する。REPAIR-4）。
    fn rerun_in_user_scope(timeout: Duration) -> (CliExit, bool) {
        let started = Instant::now();
        let start_ms = monotonic_now_ms();
        let fail = |code: ErrorCode, msg: &str| (CliExit::Error(CliError::new(code, msg)), false);
        let euid = match effective_uid() {
            Ok(u) => u,
            Err(e) => return (failure(&e), false),
        };
        let systemd_run = match locate_systemd_run(euid) {
            Ok(p) => p,
            Err(e) => return fail(e.code(), e.message()),
        };
        let xdg = match user_manager_env(std::env::var_os("XDG_RUNTIME_DIR").as_deref(), euid) {
            Ok(x) => x,
            Err(e) => return fail(ErrorCode::FailedPrecondition, e.message()),
        };
        let Ok(exe) = std::env::current_exe() else {
            return fail(
                ErrorCode::FailedPrecondition,
                "cannot resolve the cli executable path",
            );
        };
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let marker =
            Path::new(&xdg).join(format!("fandhe-exec-{}-{nanos}.done", std::process::id()));
        // 目印は親が排他作成して開いたまま保持し、子の終了後はこの fd から読む（パスで開き直さない。REPAIR-5）。
        let mut marker_file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            match std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&marker)
            {
                Ok(f) => f,
                Err(_) => {
                    return fail(
                        ErrorCode::Unavailable,
                        "failed to prepare the result marker for the user scope command",
                    );
                }
            }
        };
        let Ok(marker_meta) = marker_file.metadata() else {
            let _ = std::fs::remove_file(&marker);
            return fail(
                ErrorCode::Unavailable,
                "failed to prepare the result marker for the user scope command",
            );
        };
        let mut cmd = scoped_command(&systemd_run, &exe, std::env::args_os().skip(1), &xdg);
        cmd.env(RESULT_FILE_ENV, &marker);
        cmd.env(RESULT_FILE_ID_ENV, marker_identity(&marker_meta));
        let start_nonce = format!("{}-{nanos}", std::process::id());
        cmd.env(START_NONCE_ENV, &start_nonce);
        // 絶対期限（親の開始時刻 + `--timeout`）を渡す。子は実行開始時に残りを算出するため、systemd-run の起動に
        // かかった時間が自動的に差し引かれる。時計を読めなければ渡さず、子は `--timeout` のままになる。
        if let Some(deadline) = start_ms
            .and_then(|ms| ms.checked_add(u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX)))
        {
            cmd.env(DEADLINE_MS_ENV, deadline.to_string());
        }
        cmd.env(PARENT_PID_ENV, std::process::id().to_string());
        cmd.stderr(std::process::Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => {
                let _ = std::fs::remove_file(&marker);
                return fail(
                    ErrorCode::Unavailable,
                    "failed to run the command in a user scope",
                );
            }
        };
        let drained = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        match child.stderr.take() {
            Some(stderr) => {
                let (nonce, flag) = (start_nonce.clone(), std::sync::Arc::clone(&drained));
                // 生成失敗は panic させず、起動済みの子を止めて回収してから構造化エラーにする（P0）。
                let spawned = std::thread::Builder::new()
                    .name("exec-stderr".into())
                    .spawn(move || forward_after_start(stderr, nonce, flag));
                if spawned.is_err() {
                    let _ = kill_and_reap(&mut child);
                    let _ = std::fs::remove_file(&marker);
                    return fail(
                        ErrorCode::Unavailable,
                        "failed to start the stderr forwarder for the user scope command",
                    );
                }
            }
            None => drained.store(true, std::sync::atomic::Ordering::SeqCst),
        }
        let deadline = started
            .checked_add(timeout)
            .and_then(|d| d.checked_add(parent_grace()))
            .unwrap_or(started);
        let mut waited = loop {
            match child.try_wait() {
                Ok(Some(status)) => break Some(Ok(status)),
                Ok(None) if Instant::now() >= deadline => break None,
                Ok(None) => std::thread::sleep(WAIT_POLL),
                Err(e) => break Some(Err(e)),
            }
        };
        // 子が終わった直後の出力を取りこぼさないよう、捕捉の終了を有限時間だけ待つ。
        let drain_deadline = Instant::now() + STDERR_DRAIN_WAIT;
        while !drained.load(std::sync::atomic::Ordering::SeqCst) && Instant::now() < drain_deadline
        {
            std::thread::sleep(WAIT_POLL);
        }
        // 待機が期限切れと判定した後の drain 待機中に子が終了していることがある。終了していれば本当の終了状態を採用し、
        // 親の timeout として捨てない（子が目印を書いて終わっていれば `ran` もその結果を反映する）。
        if waited.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => waited = Some(Ok(status)),
                Ok(None) => {}
                Err(e) => waited = Some(Err(e)),
            }
        }
        // 子の終了を確かめられたときだけ目印を読む（確かめられなければ読まずに回収へ進む。REPAIR-5）。子の sink が
        // 通知を出せなかった失敗は、子が目印に書いた行を親がここで出す（#4702）。
        let report = match waited {
            Some(Ok(_)) => read_held_marker(&mut marker_file),
            _ => MarkerReport::default(),
        };
        drop(marker_file);
        let _ = std::fs::remove_file(&marker);
        emit_unnotified(&report.unnotified);
        let ran = report.ran;
        match waited {
            None => {
                let _ = kill_and_reap(&mut child);
                fail(
                    ErrorCode::Timeout,
                    "exec timed out waiting for the user scope command",
                )
            }
            Some(Err(_)) => {
                let _ = kill_and_reap(&mut child);
                fail(
                    ErrorCode::Unavailable,
                    "failed to wait for the user scope command",
                )
            }
            Some(Ok(status)) if ran => (CliExit::Executed(status_to_code(status)), true),
            Some(Ok(_)) => fail(
                ErrorCode::Unavailable,
                "the user scope wrapper failed before running the command",
            ),
        }
    }

    /// 本番入口の `exec`。コマンドの終了コードで終了し（stderr は空）、基盤側の失敗は構造化エラー 1 行で終了する。
    ///
    /// 不正入力・コンテナ不在・非稼働は委譲スコープへ移る前に断る。通ったら（まだ委譲スコープの外なら）自分自身を
    /// 委譲スコープで再実行し、スコープ内の実行が本体を行う。全体の成否とレイテンシは 1 回だけ計測する（REPAIR-4）。
    pub(in super::super) fn run_exec(global: &GlobalArgs, args: &ExecArgs) -> CliExit {
        let started = Instant::now();
        let recorder = OpRecorder::new();
        // 委譲スコープ内の子は、最初の出力として開始行を stderr へ書く（wrapper の診断と pipe 内の順序で見分ける）。
        write_start_line();
        let unnotified: Unnotified = Arc::default();
        let (exit, delegated) = run_exec_inner(global, args, started, &unnotified);
        // 委譲スコープ内の子は、最後まで走ったことを親へ伝える（systemd-run 自身の失敗と見分ける）。sink が通知を
        // 出せなかった失敗の行も目印に載せ、親に出させる。委譲スコープの外なら自分で出す（#4702）。
        let unnotified = take_unnotified(&unnotified);
        if std::env::var_os(RESULT_FILE_ENV).is_some() {
            // 断片は子の stderr（親が読む pipe）に残る。子の結果の JSON の前に `main` が改行で分離するよう印を立て、
            // 目印の行には改行を付けない（親が出す時点では断片は既に分離済み。REPAIR-4・#4702）。
            if unnotified.iter().any(|u| u.after_fragment) {
                super::super::mark_stderr_fragment();
            }
            let cleared: Vec<Unnoticed> = unnotified
                .iter()
                .map(|u| Unnoticed {
                    after_fragment: false,
                    ..*u
                })
                .collect();
            write_result_marker(&unnotified_lines(&cleared));
        } else {
            emit_unnotified(&unnotified);
        }
        // 委譲スコープでの再実行の親は、子が自分の分を記録するため記録しない（二重計上を避ける）。
        if !delegated {
            record_op(&recorder, "exec", is_ok(&exit), started);
        }
        exit
    }

    fn is_ok(exit: &CliExit) -> bool {
        matches!(exit, CliExit::Success | CliExit::Executed(0))
    }

    /// 入口からの経過 `elapsed` を差し引いた `--timeout` の残り。使い切っていれば `None`（事前確認で期限を過ぎた
    /// 実行を始めず、さらに全量の予算を与え直さない。丸めは行わず、延長もしない。REPAIR-5・CLI-1）。
    fn remaining_budget(timeout: Duration, elapsed: Duration) -> Option<Duration> {
        timeout.checked_sub(elapsed).filter(|r| !r.is_zero())
    }

    /// 期限切れの固定の構造化エラー（準備段で `--timeout` を使い切った場合）。
    fn budget_exhausted() -> CliExit {
        CliExit::Error(CliError::new(
            ErrorCode::Timeout,
            "exec timed out before the command started",
        ))
    }

    /// 戻り値の後ろは「計測を委譲スコープの子が行った」かどうか。`started` は exec の入口の時刻で、`--timeout` は
    /// ここを起点の全体期限として扱う（ストアのロック待ち等の準備も含める。REPAIR-5・CLI-1）。
    fn run_exec_inner(
        global: &GlobalArgs,
        args: &ExecArgs,
        started: Instant,
        unnotified: &Unnotified,
    ) -> (CliExit, bool) {
        let prepared = ContainerId::new(args.id.as_str())
            .and_then(|id| build_request(args).map(|request| (id, request)));
        let (id, request) = match prepared {
            Ok(v) => v,
            Err(e) => return (failure(&e), false),
        };
        let store = match open_store(global) {
            Ok(s) => s,
            Err(e) => return (store_open_failure(&e), false),
        };
        if std::env::var_os(IN_SCOPE_ENV).is_none() {
            // 早期の拒否（不在・非稼働）は再実行の前に返す。
            match store.get(&GetStateRequest::new(id.clone())) {
                Err(e) => return (failure(&e), false),
                Ok(r) if r.status().state() != ContainerState::Running => {
                    return (
                        failure(&TraitError::new(
                            ErrorCode::FailedPrecondition,
                            "container is not running",
                        )),
                        false,
                    );
                }
                Ok(_) => {}
            }
            // 事前確認に使った時間を差し引いた残りだけを渡す。使い切っていれば再実行しない。
            let Some(remaining) = remaining_budget(args.timeout, started.elapsed()) else {
                return (budget_exhausted(), false);
            };
            return rerun_in_user_scope(remaining);
        }
        // 親 CLI の終了に追従して止まる（親へ届いた中断を無視して最長 `--timeout` 走り続けない。#2626）。
        if let Err(e) = bind_to_parent_lifetime() {
            return (failure(&e), false);
        }
        // 親の絶対期限が読めない場合に備え、入口からの残りを上限にする（`scoped_timeout` はさらに小さい方を採る）。
        let Some(remaining) = remaining_budget(args.timeout, started.elapsed()) else {
            return (budget_exhausted(), false);
        };
        let source = production_exec_pidfd_source(&store);
        let make_sink = |root: &Path| production_sink(root, unnotified);
        let result = exec_in_container(
            &store,
            source.as_ref(),
            &make_sink,
            &production_runner,
            &id,
            &request,
            scoped_timeout(remaining),
        );
        match result {
            Ok(code) => (CliExit::Executed(code), false),
            Err(e) => (failure(&e), false),
        }
    }

    /// 基盤側の失敗: `code` / `message` の構造化エラー（終了コードは ERR-2 の表）。message は core / supervisor が組んだ
    /// 固定文言で、`CliError::new` がサニタイズと上限切り詰めを施す。
    fn failure(e: &TraitError) -> CliExit {
        CliExit::Error(CliError::new(e.code(), e.message()))
    }

    #[cfg(test)]
    mod tests;
}

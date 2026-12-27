//! `exec` コマンド本体（稼働中コンテナの中でコマンドを実行する。SUP-6・SEC-4・CLI-1）。
//!
//! `commands::run` が argv を解析した後に [`run_exec`] を呼ぶ。実処理は supervisor crate の `exec::run_command_with_pidfd`（pidfd
//! 固定・namespace / cgroup 参加・制限の再適用・1 拒否 1 件の監査記録）へ委ね、本 module は配線だけを持つ。
//!
//! - 配線の順（なぜこの順か）・子孫の回収・単一スレッドの前提は `exec_in_container` の doc、終了コードと ERR-2 との
//!   重なりは `child_exit_code` の doc。
//! - 委譲スコープ: core の cgroup 参加は移動元と移動先の共通祖先への書き込み権を要し、ログインセッションの
//!   cgroup からでは `PermissionDenied` になる。`run_exec` は要求の検査と稼働中の確認の後、自分自身を
//!   `systemd-run --user --scope -p Delegate=yes --` で再実行し（目印の環境変数で再帰を止める）、スコープ内の実行が残りの
//!   配線を行う。親は子の終了コードを引き継ぎ、計測（`OpRecorder`、操作名 `exec`）は実行した側が 1 回だけ
//!   行う（REPAIR-4）。
//!
//! 標準入出力（#2712）: スコープの外側の CLI が利用者の fd とコマンドの間を pipe で中継する。標準入力は `--interactive` のときだけ
//! （先読みするので、コマンドが読まなかった分は失われる）。利用者の fd（端末・ファイル）はコンテナへ渡さない（`ensure_pipe`）。
//! 端末（`--tty`。#5863）: コンテナの端末の出力と窓の大きさを中継する。`--interactive` も付ければ、利用者の端末を raw モードにして
//! 入力も中継する（`terminal` module）。`--timeout` を省略すると 1 時間で切れる（Docker と違い、時間切れなしにはならない）。
//!
//! 作業ディレクトリ: `--cwd <絶対パス>`。省略時は `config.json` の `process.cwd`（#2712）。
//!
//! ユーザー（#2712・#5864・SEC-5）: `--user <ユーザー>[:<グループ>]`。それぞれ数値か名前。省略時は `process.user`。
//! - 名前を含むときは、コンテナの rootfs の `/etc/passwd`・`/etc/group` から引く（`resolve_named_user`）。グループの省略は
//!   passwd の主グループ
//! - 数値だけならファイルを読まず、GID の省略は 0（Docker は passwd の主グループを使う）
//! - 補助グループは付けない（Docker は `/etc/group` で属するものを付ける）。`additionalGids` も引き継がない
//!
//! root 以外でも `/dev/stdout` や `/proc/self/fd/1` をパスで開き直せる（supervisor の `command_stdin_pipe`・
//! `command_output_pipe`）。逆向き（stdin への書き込み・stdout の読み取り）と `O_RDWR` では、`CAP_DAC_OVERRIDE` が無ければ開けない。
//!
//! 未実装・簡易実装（REPAIR-3）:
//! - supervisor 不在（孤児化・supervisor の再起動後）の exec は拒否される（起動時 pidfd を失うため。方式は
//!   `docs/design/exec-without-supervisor.md` でオーナー承認待ち）。
//! - sink が書き始めた後に詰まった失敗通知と、置き場の上限を超えた通知は出し直さない（`UndeliveredNotices`。SEC-4）。
//! - rootful の起動（`start` が `PERMISSION_DENIED`）は対象外。healthcheck は本 module を通らず supervisor が実行するが、
//!   `create` に定義を渡す口が無い。非 Linux は plugin 経由（TASK-125）で、
//!   現状は fail-closed で失敗する。
//! - 起動オプション文書の読み取りは期限つきの作業スレッドで包まない（単一スレッドの前提を保つため。REPAIR-5）。
//!   全体の期限は委譲スコープの親が `--timeout` と猶予（`PARENT_GRACE`）で縛る
//!   （前提と残余は呼び出し箇所のコメント）。
//!
//! 秘密の渡し方（SEC-1・#3805・#4639）: `--env KEY=VALUE` の値は CLI 自身と `systemd-run` の argv に載り、同じホストの他プロセスから
//! `/proc/<pid>/cmdline` で読める。秘密は `--env-file <path>` で渡す。argv に載るのはパスだけで、親と委譲スコープ内の子が
//! それぞれ同じパスを `EnvFile::read`（`create --env-file` と同じ検査）で読む。値を環境変数や一時ファイルで子へ渡さない。

#[cfg(target_os = "linux")]
pub(super) use linux::{parse_uid_gid, run_exec, take_undelivered_notices};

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
    use std::io::{IsTerminal as _, Read};
    use std::num::NonZeroU8;
    use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
    use std::os::unix::fs::FileTypeExt as _;
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::ExitStatusExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::sync::{Arc, LazyLock, OnceLock, Weak};
    use std::time::{Duration, Instant};

    use fandhe_container_core::audit_log::{AuditSink, AuditedRejection, UndeliveredNotices};
    use fandhe_container_core::exec::{ChildExit, ExecCgroupName, ExecExit, ProcessIds};
    use fandhe_container_core::logging::{GuardedWrite, LateWriteGuard};
    use fandhe_container_core::observability::OpRecorder;
    use fandhe_container_core::oci_runtime::OCI_EXIT_INTERNAL;
    use fandhe_container_core::traits::{
        ContainerId, ContainerState, ErrorCode, GetStateRequest, StateRecord, StateStore,
        TraitError,
    };
    use fandhe_container_oci::layer::extract::ExtractRoot;
    use fandhe_container_oci::layer::rootfs_user::{
        EtcReadError, UserLookup, UserLookupError, parse_user_lookup, resolve_user,
    };
    use fandhe_container_supervisor::container_options::env::EnvFile;
    use fandhe_container_supervisor::container_options::store::launch_env_for;
    use fandhe_container_supervisor::control::listener::effective_uid;
    use fandhe_container_supervisor::control::{ExecPidfdSource, production_exec_pidfd_source};
    use fandhe_container_supervisor::exec::{
        AuditedOutcome, ExecLaunchIo, ExecPtyEvent, ExecPtyHook, ExecRequest, ExecStdio,
        command_output_pipe, command_stdin_pipe, default_audit_sink, identify_pid1_with_pidfd,
        run_command_with_pidfd_output_notify,
    };
    use fandhe_container_supervisor::start_contract::USER_SCOPE_WRAPPER_ARGS;
    use fandhe_container_supervisor::user_scope::user_manager_env;

    use super::super::CliExit;
    use super::super::args::{ExecArgs, GlobalArgs};
    use super::super::create_options::{ENV_FILE_READ_TIMEOUT, read_env_files};
    use super::super::create_start::open_store;
    use super::super::list_logs::{record_op, store_open_failure};
    use super::super::supervisor_start::locate as locate_systemd_run;
    use crate::error::CliError;
    use crate::sys::RawStdin;

    mod terminal;
    use terminal::{TerminalChannel, Window};

    /// `--tty` の中継の材料: master を受ける口・期限・利用者の端末の入力（`--interactive` のとき）・受けた master を置く場所。
    type TerminalRelay = (
        UnixStream,
        Instant,
        Option<std::fs::File>,
        Arc<OnceLock<Weak<std::fs::File>>>,
    );

    /// pidfd の受け渡しに割り当てる上限（全体の期限の内側で打ち切る。REPAIR-5）。
    const HANDOVER_BUDGET: Duration = Duration::from_secs(5);

    /// 準備の失敗の終了コード（core の `EXIT_SETUP_FAILED` と同じ値。照合は単体試験）。
    const SETUP_FAILED: NonZeroU8 = NonZeroU8::new(125).unwrap();

    /// 監査の記録先を作る注入点（本番は [`production_sink`]）。引数は検査済みの状態ルート。
    type SinkFactory<'a> = dyn Fn(&Path) -> Result<Box<dyn AuditSink>, TraitError> + 'a;

    /// exec 子 cgroup の排他作成の直後に呼ぶ通知（pidfd を渡した supervisor へ名前を伝え、ack を待つ。失敗は exec の中止）。
    type OnCreated<'a> = dyn Fn(&ExecCgroupName) -> Result<(), TraitError> + 'a;

    /// 実行役へ渡す、exec の入出力以外の文脈（引数の数を抑えるための束）。
    pub(super) struct RunContext<'a> {
        /// launch 時の env 上書き（`KEY=VALUE`。状態記録の世代と照合済みの文書から読んだもの）。
        pub(super) launch_env: &'a [String],
        /// exec 子 cgroup の作成通知（実行役は作成の直後、worker の fork 前に 1 回呼ぶ。SUP-6・REPAIR-5）。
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

    /// sink が stderr へ出せなかった失敗通知。main が最終のエラー行の直前に出す（SEC-4・REPAIR-4・ERR-1）。
    static UNDELIVERED: LazyLock<UndeliveredNotices> = LazyLock::new(UndeliveredNotices::default);

    /// 出せなかった失敗通知（JSON Lines）を取り出して空にする。
    pub(in super::super) fn take_undelivered_notices() -> Vec<u8> {
        UNDELIVERED.take()
    }

    /// 本番の記録先: `<状態ルート>/@audit.log` を主経路にする `FileAuditSink`。出せなかった通知は [`UNDELIVERED`] に残る。
    fn production_sink(root: &Path) -> Result<Box<dyn AuditSink>, TraitError> {
        default_audit_sink(Some(root.to_path_buf()))
            .map(|s| Box::new(s.with_undelivered_notices(&UNDELIVERED)) as Box<dyn AuditSink>)
    }

    /// コマンドの標準入出力。supervisor は pipe と端末の併用を断るので、どちらか一方だけを表す。
    #[derive(Clone, Copy)]
    enum CommandIo<'a> {
        /// [`scoped_stdio`] が pipe と確かめた fd（指定の無い番号は `/dev/null`）。
        Pipes(ExecStdio<'a>),
        /// コンテナの端末（`--tty`）。master をフックへ渡す。
        Terminal(&'a ExecPtyHook<'a>),
    }

    /// 本番の実行役: supervisor の通しの入口（launch 時 env を重ねる版。healthcheck と同じ env の規則）。
    /// 作成通知つきの入口を使う。
    fn production_runner(
        record: &StateRecord,
        pidfd: BorrowedFd<'_>,
        request: &ExecRequest,
        ctx: &RunContext<'_>,
        timeout: Duration,
        audit: &dyn AuditSink,
        io: CommandIo<'_>,
    ) -> Result<ExecExit, AuditedRejection<TraitError>> {
        let (stdio, pty) = match io {
            CommandIo::Pipes(stdio) => (stdio, None),
            CommandIo::Terminal(hook) => (ExecStdio::default(), Some(hook)),
        };
        run_command_with_pidfd_output_notify(
            record,
            pidfd,
            request,
            timeout,
            audit,
            ExecLaunchIo {
                launch_env: ctx.launch_env,
                stdio,
                on_created: Some(ctx.on_created),
                cancel: None,
                signal: None,
                pty,
            },
        )
        .map(|AuditedOutcome { outcome, .. }| outcome.exit)
    }

    /// 数値の `UID` か `UID:GID` を解く（GID の省略は 0）。空・名前・符号・余分な `:`・`u32` を超える値は `None`。
    /// `up` のイメージの `User` と共用する（同じ書き方を同じ値に解く。OCI-1・SEC-5）。
    pub(in super::super) fn parse_uid_gid(user: &str) -> Option<(u32, u32)> {
        // `u32::from_str` は先頭の `+` を受けるため、数字だけであることを先に確かめる。
        let num = |s: &str| {
            s.bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| s.parse::<u32>().ok())?
        };
        let (uid, gid) = user.split_once(':').unwrap_or((user, "0"));
        Some((num(uid)?, num(gid)?))
    }

    /// 名前を含む `--user` の、解決するまでの仮の ID。どの ID 写像にも入らない値なので、解決しないまま実行役へ渡っても
    /// 拒否される（`process.user` で動かない。SEC-5）。
    const UNRESOLVED_USER: ProcessIds = ProcessIds {
        uid: u32::MAX,
        gid: u32::MAX,
    };

    const MSG_USER_ROOT_UNREADABLE: &str =
        "cannot open the container root filesystem to look up the exec user";

    /// 名前を含む `--user` の形を解く。数値だけの指定と、形に合わない値は `None`。
    fn parse_named_user(user: &str) -> Option<UserLookup> {
        match parse_uid_gid(user) {
            Some(_) => None,
            None => parse_user_lookup(user),
        }
    }

    /// 名前を含む `--user` を、コンテナの PID 1 の根（`/proc/<pid>/root`）の passwd・group で解決する（SEC-1・SEC-5・#5864）。
    ///
    /// - 前提: 根を開いた後に、`pidfd` のプロセスが記録の pid のまま生きていることを確かめる（pid の再利用で別の根を読まない）
    /// - 確かめられなければ仮の ID のまま返す。実行役が同じ検査で拒否し、違反なら監査に 1 件残す（SEC-4）
    /// - エラー: 名前が無い・ファイルを安全に読めない。どちらもコマンドは起動しない
    fn resolve_named_user(
        record: &StateRecord,
        pidfd: BorrowedFd<'_>,
        lookup: &UserLookup,
    ) -> Result<ProcessIds, TraitError> {
        let pid = record.status().pid().map_or(0, u32::from);
        let root = std::fs::File::open(format!("/proc/{pid}/root"));
        if identify_pid1_with_pidfd(record, pidfd).is_err() {
            return Ok(UNRESOLVED_USER);
        }
        let root = root.map_err(|_| {
            TraitError::new(ErrorCode::FailedPrecondition, MSG_USER_ROOT_UNREADABLE)
        })?;
        lookup_user_in(&root, lookup)
    }

    /// 開いたディレクトリ `root` の passwd・group で `lookup` を解決する。利用者の値は message に入れない。
    fn lookup_user_in(root: &std::fs::File, lookup: &UserLookup) -> Result<ProcessIds, TraitError> {
        let link = format!("/proc/self/fd/{}", root.as_raw_fd());
        let root = ExtractRoot::open_proc_fd_link(Path::new(&link)).map_err(|e| {
            TraitError::new(
                super::super::image::map_code(e.code()),
                MSG_USER_ROOT_UNREADABLE,
            )
        })?;
        let (uid, gid) = resolve_user(&root, lookup).map_err(|e| {
            let (code, message) = match e {
                UserLookupError::UserNotFound => (
                    ErrorCode::InvalidArgument,
                    "the exec user is not in /etc/passwd of the container",
                ),
                UserLookupError::GroupNotFound => (
                    ErrorCode::InvalidArgument,
                    "the exec group is not in /etc/group of the container",
                ),
                UserLookupError::Unreadable(EtcReadError::Untrusted) => (
                    ErrorCode::FailedPrecondition,
                    "/etc/passwd or /etc/group of the container is not a readable plain file within the size limit",
                ),
                UserLookupError::Unreadable(EtcReadError::Unsupported) => (
                    ErrorCode::Unimplemented,
                    "this host cannot read /etc/passwd of the container safely",
                ),
            };
            TraitError::new(code, message)
        })?;
        Ok(ProcessIds { uid, gid })
    }

    /// 要求を構築する（`ExecRequest::new` がパスの形・argv・件数・長さ・NUL を検証する）。環境変数は `--env-file`（指定順）、
    /// `--env` の順に、上限を検証して足す（後勝ちなので `--env` が常に勝つ。`create` と同じ優先順）。
    /// `--cwd` が無ければ `with_cwd` を呼ばない（`/` を渡すと `process.cwd` を上書きする）。`--user` も同じ。
    /// 名前を含む `--user` は [`UNRESOLVED_USER`] にしておき、`run_exec_inner` が実行役の直前に解決する。
    fn build_request(
        args: &ExecArgs,
        read: impl FnOnce(&[PathBuf]) -> Result<Vec<EnvFile>, TraitError>,
    ) -> Result<ExecRequest, TraitError> {
        let argv = std::iter::once(args.path.clone()).chain(args.args.iter().cloned());
        let mut request = ExecRequest::new(args.path.as_str(), argv)?;
        if let Some(cwd) = &args.cwd {
            request = request.with_cwd(cwd)?;
        }
        if let Some(user) = &args.user {
            let ids = match parse_uid_gid(user) {
                Some((uid, gid)) => ProcessIds { uid, gid },
                None if parse_named_user(user).is_some() => UNRESOLVED_USER,
                None => {
                    return Err(TraitError::new(
                        ErrorCode::InvalidArgument,
                        "the exec user must be user[:group], each a name or a numeric ID",
                    ));
                }
            };
            request = request.with_user(ids);
        }
        if args.tty {
            request = request.with_terminal(terminal::initial_size());
        }
        read(&args.env_files)?
            .iter()
            .try_fold(request, |r, f| r.with_env(f.vars()))?
            .with_env(&args.env)
    }

    /// `--env-file` を呼び出しスレッドで読む（委譲スコープ内の子は単一スレッドでなければならず、作業スレッドを使えない）。
    /// 応答しない FS で止まったときの歯止めは、[`exec_in_container`] の `launch_env_for` と同じ親の期限と SIGKILL
    /// （REPAIR-5）。親は同じファイルを期限つきで読み終えてから子を起動する。
    fn read_env_files_inline(paths: &[PathBuf]) -> Result<Vec<EnvFile>, TraitError> {
        paths.iter().map(|p| EnvFile::read(p)).collect()
    }

    /// 子の終了状態をプロセスの終了コードへ写す。範囲外の値は `OCI_EXIT_INTERNAL`（1）に倒す（値を捏造しない）。
    ///
    /// 終了コード（ERR-2 との重なり）:
    /// - コマンドが起動した（`ExecExit::Command`）: `Exited(n)` は `n`、`Signaled(s)` は `128 + s`。
    /// - コマンドが起動していない（`ExecExit::SetupFailed`。`execve` 前の失敗）: 子の終了状態（通常 125 / 126 / 127）と、
    ///   段を示す構造化エラー 1 行（[`cli_exit`]）。分離違反の拒否は supervisor 側で層 `entrypoint` の監査に 1 件記録済み。
    /// - 拒否・期限超過・到達不能（`run_command_with_pidfd` の `Err`、pidfd の受け渡しの失敗等）: エラーコードを ERR-2 の
    ///   `OCI_EXIT_*`（1〜10）に写し、stderr に `{"code","message"}` の 1 行を出す。
    /// - `--cwd`・`process.cwd` の拒否も同じ: 規則に反する値・symlink・非ディレクトリは 2、不在は 3（コンテナの不在と同じ
    ///   コードで、message の段 `working_dir` で見分ける）。コマンドは起動しない。
    /// - `--user` の拒否は 2（形に合わない・passwd / group に無い名前・コンテナの ID 写像の外）。passwd / group が symlink・
    ///   上限超えなどで読めなければ 5。コマンドは起動しない。
    /// - コマンド自身の終了コード 1〜10 は `OCI_EXIT_*` と重なり、**確実には見分けられない**。基盤側の失敗は stderr の
    ///   最後に構造化エラー行を出すが、コマンドの stderr も同じ所へ流れ、同じ形の行を書ける。コマンドの stderr が改行で
    ///   終わらなければ、エラー行はその行の続きに出る。
    fn child_exit_code(exit: ChildExit) -> u8 {
        let code = match exit {
            ChildExit::Exited(n) => u8::try_from(n).ok(),
            ChildExit::Signaled(s) => s.checked_add(128).and_then(|c| u8::try_from(c).ok()),
            _ => None,
        };
        code.unwrap_or(OCI_EXIT_INTERNAL.get())
    }

    /// 子の結果を CLI の結果へ写す。コマンドが起動していなければ [`CliExit::NotStarted`]（SUP-6・ERR-1）。
    ///
    /// - message: `exec stage <段名>: <段の固定文>`。パスなどコンテナ側が決める文字列は入れない（SEC-1）。
    ///   子は別に自由文の 1 行（パスを含みうる）を stderr へ書く。launch・CRI と共有する core の挙動
    /// - 子が状態を書かずに 0 で終わったとき: コマンドの成功に見せないよう 125 にする
    fn cli_exit(exit: ExecExit) -> CliExit {
        let status = child_exit_code(exit.child_exit());
        let ExecExit::SetupFailed { code, step, .. } = exit else {
            return CliExit::Executed(status);
        };
        let message = step.map_or_else(
            || "the exec command did not start".to_owned(),
            |s| format!("exec stage {}: {}", s.as_str(), s.message()),
        );
        CliExit::NotStarted {
            exit_code: NonZeroU8::new(status).unwrap_or(SETUP_FAILED),
            error: CliError::new(code, message),
        }
    }

    /// 配線の本体。成功は子の結果（コマンドが起動していない [`ExecExit::SetupFailed`] を含む）、
    /// 失敗は基盤側の構造化エラー。
    ///
    /// 配線の順（なぜこの順か）:
    /// 1. 要求の構築（`ExecRequest`: 絶対パス・argv・`--env-file` と `--env` の上限検証）。状態ルートを触る前に不正入力を断る
    /// 2. 状態ストアを開き、記録が `Running` で pid を持つことを確かめ、launch 時の env 上書き（create の起動
    ///    オプション文書。`container_options::store::launch_env_for`）を状態記録の世代と照合して読む（SUP-12。
    ///    launch の Entrypoint と exec の env を揃える）。文書が欠けている・世代が合わない場合は
    ///    **exec しない**（`FailedPrecondition`）
    /// 3. 監査の記録先を作る（[`default_audit_sink`]。`<状態ルート>/@audit.log`）。**作れなければ exec しない**（fail-closed。
    ///    SEC-4）。supervisor へ接続する前に作るのは、監査できない exec のために pidfd を複製させないため
    /// 4. supervisor の制御チャネルから起動時 pidfd の複製を受け取る（`ExecPidfdSource`。`state.json` の pid から `pidfd_open`
    ///    する縮退はしない。SEC-1）。失敗の `code` はそのまま写す: `Hello` を返さない supervisor は `TIMEOUT`、
    ///    接続できない・存在しない supervisor は `UNAVAILABLE`（期限切れ〔REPAIR-5〕と不在〔SUP-8。
    ///    exec は拒否する SUP-6〕を区別させる。`control::client` の doc）
    /// 5. `run_command_with_pidfd_output_notify` を呼ぶ（監査 sink は必須。env は `config.json` の `process.env`、2 の launch 時 env、
    ///    `--env` の順に重ねる）。exec 子 cgroup の排他作成の直後（worker の fork 前）に、4 の接続で cgroup の名前を
    ///    supervisor へ通知して ack を待つ。通知に失敗したら cgroup を消して exec しない（fail-closed）
    ///
    /// 子孫の回収（SUP-6・REPAIR-5）: `PR_SET_PDEATHSIG` は内側の CLI → worker → 直接のコマンドの 1 段にしか効かず、
    /// コマンドの子孫へは継承されない。そこで 4 の **接続を閉じずに** 5 の終わりまで保持し、
    /// cgroup の名前を通知する。supervisor のガード（`control::exec_guard`）が、接続の切断（CLI が SIGKILL されても閉じる）
    /// か保持期限（`--timeout` + 猶予）でその cgroup を `cgroup.kill` と削除で回収する。通知の ack より前に消えた窓は
    /// 次回の exec 開始時・delete 前の掃除が、supervisor 自身が消えたときはコンテナ cgroup ごと delete 前の掃除が
    /// 回収する。
    ///
    /// 5 の呼び出しプロセスは **単一スレッド** でなければならない（`setns` は多スレッドを拒否する。
    /// core の `fork_single_threaded` が実行時にも強制する）。本 module は 1〜4 でスレッドを起こさない（`plugin_backend` を
    /// 通る非 Linux の経路は別）。pidfd（`OwnedFd`）は関数を抜けると閉じ、コマンドへは渡らない（core が `execveat` の
    /// 前に `close_range` で閉じる）。
    pub(super) fn exec_in_container(
        store: &dyn StateStore,
        source: &dyn ExecPidfdSource,
        make_sink: &SinkFactory<'_>,
        run: &Runner<'_>,
        id: &ContainerId,
        request: &ExecRequest,
        timeout: Duration,
    ) -> Result<ExecExit, TraitError> {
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
        // launch 時の env 上書きを状態記録の世代と照合して読む（欠落・世代不一致は exec しない。SUP-12）。
        // 期限の前提（REPAIR-5）: 作業スレッドでは包まない（後段が単一スレッドを要求しスレッドを残せないため）。
        // open は nofollow・nonblock、読み取りは上限つきで、
        // 止まり得るのはハングしたネットワーク FS / FUSE 上の状態ルートだけ。
        // 歯止めは委譲スコープの親の期限（`--timeout` + `PARENT_GRACE`。超えると `kill_and_reap` の SIGKILL で、
        // 子は PDEATHSIG で連動する）。残余: D 状態で SIGKILL が届かない場合と、目印の環境変数を手で与えて
        // 内側を直接走らせた場合は外側の期限が効かない（同じ uid の利用者自身のプロセスで権限は増えない）。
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
            Ok(exit) => Ok(exit),
            // 拒否は記録の成否に関わらず覆らない。記録の失敗は sink が通知し、出せなかった行は main が出す。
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

    /// `fd` が pipe（FIFO）でなければ拒否する（SEC-1）。目印の環境変数を手で与えて内側を直接走らせたときに、利用者の
    /// 端末やファイルの fd をコンテナへ渡さないため。
    fn ensure_pipe(fd: BorrowedFd<'_>) -> Result<(), TraitError> {
        let kind = fd
            .try_clone_to_owned()
            .and_then(|fd| std::fs::File::from(fd).metadata())
            .map(|m| m.file_type());
        match kind {
            Ok(k) if k.is_fifo() => Ok(()),
            _ => Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "the standard streams inside the user scope must be pipes",
            )),
        }
    }

    /// 委譲スコープの内側で、コマンドへ渡す標準入出力（外側の CLI が作った pipe）を組む。
    fn scoped_stdio<'a>(
        interactive: bool,
        stdin: BorrowedFd<'a>,
        stdout: BorrowedFd<'a>,
        stderr: BorrowedFd<'a>,
    ) -> Result<ExecStdio<'a>, TraitError> {
        let stdin = interactive.then_some(stdin);
        for fd in stdin.into_iter().chain([stdout, stderr]) {
            ensure_pipe(fd)?;
        }
        Ok(ExecStdio {
            stdin,
            stdout: Some(stdout),
            stderr: Some(stderr),
        })
    }

    /// 再実行した子が「CLI として最後まで走った」ことを親へ伝える目印ファイルの絶対パス（環境変数）。
    /// systemd-run 自身の失敗（スコープ登録の失敗・user マネージャの stale ソケット等）は、子の CLI が走らないため
    /// 目印が作られず、親が「コマンドの失敗」と取り違えない（終了コード 1〜10 は ERR-2 と重なるため。ERR-2・SUP-6）。
    const RESULT_FILE_ENV: &str = "FANDHE_CONTAINER_EXEC_RESULT_FILE";
    /// 再実行した子へ渡す絶対期限（`/proc/uptime` の経過時間による、ミリ秒の単調な絶対時刻。`CLOCK_BOOTTIME` で
    /// 同一ホストの別プロセスと比較できる）。子は実行開始時にここから残り時間を算出し、`--timeout` と小さい方を
    /// 全体の期限にする（延長はしない）。残り時間そのものを渡すと、子の起動（D-Bus 接続・scope 登録）に使った時間が
    /// 差し引かれず `--timeout` を超えて実行できる（REPAIR-5）ため、絶対時刻で渡す。
    const DEADLINE_MS_ENV: &str = "FANDHE_CONTAINER_EXEC_DEADLINE_MS";
    /// 再実行した子へ渡す親 CLI の pid。子は `PR_SET_PDEATHSIG` の設定後に実際の親と照合し、設定前に親が
    /// 終わっていた競合を検出する（SUP-6）。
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
        if let Some(grace) = test_millis(TEST_PARENT_GRACE_MS_ENV) {
            return grace;
        }
        PARENT_GRACE
    }

    /// 試験専用: 期限を差し替える環境変数 `name`（10 進ミリ秒）の値。無い・読めないときは `None`（本番の値を使う）。
    #[cfg(feature = "start-test-support")]
    fn test_millis(name: &str) -> Option<Duration> {
        let ms = std::env::var(name).ok()?.parse().ok()?;
        Some(Duration::from_millis(ms))
    }

    /// 親が子を `SIGKILL` した後の回収待ちの上限（無期限に待たない。REPAIR-5）。
    const REAP_BOUND: Duration = Duration::from_secs(2);
    /// systemd-run の stderr を一度に読む量と、子の後に残った出力を流す時間の下限。
    const STDERR_CHUNK: usize = 4096;
    const DRAIN_WAIT: Duration = Duration::from_secs(1);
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

    /// 委譲スコープ内の子が、親 CLI の終了に追従して止まるようにする（親の SIGTERM・SIGHUP・SIGKILL を含む。SUP-6）。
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

    /// 子が最後まで走ったことを示す目印を作る（`create_new` で既存・symlink を辿らない。失敗は親が wrapper 失敗と判断する）。
    fn write_result_marker() {
        write_marker(RESULT_FILE_ENV);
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

    /// 環境変数 `env` が指すパスへ目印ファイルを作る（無ければ何もしない）。
    fn write_marker(env: &str) {
        let Some(path) = std::env::var_os(env) else {
            return;
        };
        let _ = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path);
    }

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
    /// 何も流さない（子が走っていない＝wrapper の失敗。親は固定文言の構造化エラーにする）。
    /// 戻り値は最初の読み書きの失敗（書けなくても読み続ける）。書き先が閉じただけなら失敗にしない（[`relay`] と同じ）。
    /// 書き込みは `out()`（本番は stderr のロック）を通し、`guard` が切り離された後は書かない（ERR-1。
    /// 親が待ち終えた後に最終のエラー行より後へ書かない。[`LateWriteGuard`]）。切り離した後も EOF まで読み捨てる
    /// （読み端を閉じると、まだ走る子が SIGPIPE で死に、親の `try_wait` が本来の終了状態でなくそれを拾う）。
    fn forward_after_start<W: std::io::Write>(
        mut stderr: impl Read,
        nonce: String,
        guard: LateWriteGuard,
        out: impl Fn() -> W,
    ) -> std::io::Result<()> {
        let needle = format!("{START_LINE_PREFIX}{nonce}\n").into_bytes();
        let mut scan: Vec<u8> = Vec::new();
        let mut started = false;
        let mut abandoned = false;
        let mut result = Ok(());
        let mut buf = [0u8; STDERR_CHUNK];
        loop {
            let n = match stderr.read(&mut buf) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return result.and(Err(e)),
            };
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
            if !rest.is_empty() && !abandoned {
                match guard.write_locked(out(), rest) {
                    GuardedWrite::Abandoned => abandoned = true,
                    GuardedWrite::Written(Err(e)) if e.kind() != std::io::ErrorKind::BrokenPipe => {
                        result = result.and(Err(e));
                    }
                    GuardedWrite::Written(_) => {}
                }
            }
            if started {
                scan.clear();
            }
        }
        result
    }

    /// `from` を `to` へ EOF まで写す。書き先が閉じた（`exec ... | head -1` 等）なら止めるだけで、失敗にしない。
    /// 戻ると両端が閉じ、相手には EOF（標準入力）か `EPIPE`（標準出力）が伝わる。
    fn relay(mut from: impl Read, mut to: impl std::io::Write) -> std::io::Result<()> {
        match std::io::copy(&mut from, &mut to) {
            Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e),
            _ => Ok(()),
        }
    }

    /// 利用者の入力 `from` を `forward` で写し、読めなければ `failure` に記録する（`-i` と `-it` の入力のスレッドの本体）。
    ///
    /// 写す前に長さ 0 の read で、始めから読めない入力（書き込み専用の fd の `EBADF`・ディレクトリの `EISDIR` など）を見つけ、
    /// 結果を記録してから `checked` を捨てる。[`Relays::finish`] がこれを待つので、短く終わるコマンドでも失敗を成功に見せない。
    /// データは消費しない。長さ 0 を受けない fd（eventfd の `EINVAL`）などは失敗と決めず、本物の read に任せる。
    fn relay_user_input<R: Read>(
        mut from: R,
        checked: Sender<()>,
        failure: &OnceLock<&'static str>,
        forward: impl FnOnce(R) -> std::io::Result<()>,
    ) {
        use std::io::ErrorKind::{Interrupted, InvalidInput, WouldBlock};
        let readable = match from.read(&mut []) {
            Err(e) => matches!(e.kind(), Interrupted | InvalidInput | WouldBlock),
            Ok(_) => true,
        };
        let fail = || {
            let _ = failure.set("failed to read the standard input");
        };
        if !readable {
            fail();
        }
        drop(checked);
        if readable && forward(from).is_err() {
            fail();
        }
    }

    /// 自プロセスの標準入出力の複製（std のバッファを通さずに読み書きする）。
    fn raw_stdio(fd: BorrowedFd<'_>) -> std::io::Result<std::fs::File> {
        fd.try_clone_to_owned().map(std::fs::File::from)
    }

    /// 旗が立つのを `deadline` まで待ち、立ったかを返す（過ぎていても 1 回は見る）。
    fn wait_flag(flag: &AtomicBool, deadline: Instant) -> bool {
        while !flag.load(Ordering::SeqCst) {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(WAIT_POLL);
        }
        true
    }

    /// 子が終わった直後の出力を取りこぼさないよう、転送の終了（`drained`）を `deadline` まで待ち、転送を切り離す。
    /// 戻り値は流し切れたか。戻った後は転送のスレッドが書かない（以後に出す最終のエラー行より後へ子の出力が
    /// 出ない。ERR-1・REPAIR-5）。転送は切り離した後も読み捨てを続けるので、子に SIGPIPE を起こさない。
    fn await_drain(drained: &AtomicBool, forwarding: &LateWriteGuard, deadline: Instant) -> bool {
        let done = wait_flag(drained, deadline);
        forwarding.abandon();
        done
    }

    /// 子の 3 本の pipe と自プロセスの標準入出力をつなぐ中継（スレッド）の状態。
    #[derive(Default)]
    struct Relays {
        stdout_done: Arc<AtomicBool>,
        stderr_done: Arc<AtomicBool>,
        stderr_guard: LateWriteGuard,
        /// 利用者側の読み書きの失敗（最初の 1 件の固定文言）。黙って欠けた入出力を成功に見せないため。
        failure: Arc<OnceLock<&'static str>>,
        /// 入力を読めるかの確認が済むと切れる（[`relay_user_input`]）。入力が無い・スレッドを作れない・master が届かない
        /// ときも、送り手が捨てられて切れる。
        input_checked: Option<Receiver<()>>,
    }

    impl Relays {
        /// 中継を始める。標準入力（`child.stdin` があるときだけ）は終わりを待たない（端末の read で止まっていてよく、
        /// プロセスの終了で消える）。失敗はスレッドか fd の複製を作れないときで、呼び出し側が子を回収する。先に始めた
        /// 標準エラーの転送は切り離すので、回収中の子の出力は最終のエラー行より後に出ない（ERR-1）。
        /// `terminal`（`--tty` のとき）があれば、標準出力の pipe の代わりに端末の出力を写す。
        fn start(
            &mut self,
            child: &mut std::process::Child,
            nonce: String,
            terminal: Option<TerminalRelay>,
        ) -> std::io::Result<()> {
            self.spawn_all(child, nonce, terminal)
                .inspect_err(|_| self.stderr_guard.abandon())
        }

        fn spawn_all(
            &mut self,
            child: &mut std::process::Child,
            nonce: String,
            terminal: Option<TerminalRelay>,
        ) -> std::io::Result<()> {
            let spawn = |name: &str, job: Box<dyn FnOnce() + Send>| {
                std::thread::Builder::new()
                    .name(name.into())
                    .spawn(job)
                    .map(drop)
            };
            let missing = || std::io::Error::other("the child pipe is missing");
            let from = child.stderr.take().ok_or_else(missing)?;
            let guard = self.stderr_guard.clone();
            let (done, failure) = (Arc::clone(&self.stderr_done), Arc::clone(&self.failure));
            spawn(
                "exec-stderr",
                Box::new(move || {
                    if forward_after_start(from, nonce, guard, || std::io::stderr().lock()).is_err()
                    {
                        let _ = failure.set("failed to write the command output");
                    }
                    done.store(true, Ordering::SeqCst);
                }),
            )?;
            let (checked, input_checked) = channel();
            self.input_checked = Some(input_checked);
            let to = raw_stdio(std::io::stdout().as_fd())?;
            let output: Box<dyn FnOnce() -> Result<(), &'static str> + Send> = match terminal {
                Some((channel, deadline, input, slot)) => {
                    let failure = Arc::clone(&self.failure);
                    let input = input.map(|from| (from, checked.clone()));
                    Box::new(move || {
                        terminal::relay_output(channel, deadline, input, to, &slot, failure)
                    })
                }
                None => {
                    let from = child.stdout.take().ok_or_else(missing)?;
                    Box::new(move || {
                        relay(from, to).map_err(|_| "failed to write the command output")
                    })
                }
            };
            let (done, failure) = (Arc::clone(&self.stdout_done), Arc::clone(&self.failure));
            spawn(
                "exec-stdout",
                Box::new(move || {
                    if let Err(message) = output() {
                        let _ = failure.set(message);
                    }
                    done.store(true, Ordering::SeqCst);
                }),
            )?;
            if let Some(to) = child.stdin.take() {
                let from = raw_stdio(std::io::stdin().as_fd())?;
                let failure = Arc::clone(&self.failure);
                spawn(
                    "exec-stdin",
                    Box::new(move || {
                        // `&to` を渡し、失敗を記録してから書き端を閉じる（EOF で終わった子を成功と見せない）。
                        relay_user_input(from, checked, &failure, |from| relay(from, &to));
                    }),
                )?;
            }
            Ok(())
        }

        /// 出力の中継の終わりを `deadline` まで待ち、流し切れたかを返す。戻った後に `failure` を見て成否を決める（ERR-1）。
        ///
        /// 入力は、始めから読めない失敗が記録されるまで待つ。途中の失敗は、コマンドへ入力の終わりを伝える前に記録される
        /// （端末では終わりを伝えないので、コマンドは入力を待ったまま残る）。コマンドが終わった後の入力は結果に影響しないので、中継は止めずに残す（止めると、途中で切れた入力をコマンドが
        /// 終わりと取り違える・利用者の次のシェルへ渡る文字を捨てる、が起きうる）。
        ///
        /// 確認が [`DRAIN_WAIT`] で済まないのは、別のプロセスが同じ端末を読んでいて順番を待つとき（`exec -i ... | less` 等）。
        /// 読み取りの失敗ではないので、エラーにしない。
        fn finish(&self, deadline: Instant) -> bool {
            let stdout = wait_flag(&self.stdout_done, deadline);
            let drained = await_drain(&self.stderr_done, &self.stderr_guard, deadline);
            if let Some(checked) = &self.input_checked {
                let _ = checked.recv_timeout(DRAIN_WAIT);
            }
            drained && stdout
        }
    }

    /// `cmd` を、コマンドがパスで開き直せる pipe の標準入出力で起動する。標準入力は `interactive` のときだけで、ほかは `/dev/null`。
    /// `cmd` を消費するのは、子側の端の複製を親に残さないため（残ると中継に EOF も `EPIPE` も届かない）。
    fn spawn_with_pipes(
        mut cmd: Command,
        interactive: bool,
    ) -> std::io::Result<std::process::Child> {
        let stdin = interactive.then(command_stdin_pipe).transpose()?;
        let (stdout, child_stdout) = command_output_pipe()?;
        let (stderr, child_stderr) = command_output_pipe()?;
        let (child_stdin, stdin) = stdin.unzip();
        cmd.stdin(child_stdin.map_or_else(Stdio::null, Stdio::from))
            .stdout(child_stdout)
            .stderr(child_stderr);
        let mut child = cmd.spawn()?;
        child.stdin = stdin.map(Into::into);
        child.stdout = Some(stdout.into());
        child.stderr = Some(stderr.into());
        Ok(child)
    }

    /// `cmd` を `--tty` 用に起動する。標準入力は端末の master を受ける socket で、もう一方の端を返す。コマンドの出力は端末から
    /// 届くので、標準出力は `/dev/null`。標準エラー（内側の開始行とエラー行）は pipe。
    fn spawn_with_terminal(mut cmd: Command) -> std::io::Result<(std::process::Child, UnixStream)> {
        let (channel, inner) = UnixStream::pair()?;
        let (stderr, child_stderr) = command_output_pipe()?;
        cmd.stdin(OwnedFd::from(inner))
            .stdout(Stdio::null())
            .stderr(child_stderr);
        let mut child = cmd.spawn()?;
        child.stderr = Some(stderr.into());
        Ok((child, channel))
    }

    /// 呼び出しプロセスを user マネージャの委譲スコープへ移すため、自分自身を `systemd-run --user --scope` で
    /// 再実行する。
    ///
    /// - 理由: core の cgroup 参加（`exec/cgroup_join.rs`）は移動元と移動先の共通祖先の `cgroup.procs` への書き込み権を要し、
    ///   ログインセッションの cgroup からでは祖先が root 所有で `PermissionDenied` になる。委譲済みの user マネージャ
    ///   配下の scope で実行する。
    /// - 子が終了コードと stderr の構造化エラー行を決め、親は終了コードを引き継いで標準入出力を中継する（[`Relays`]。
    ///   stderr は子の開始行までの wrapper の診断を捨て、以降を流す）。出力を期限までに流し切れなければ `Timeout`、
    ///   利用者側の読み書きに失敗すれば `Unavailable`（欠けた入出力を成功に見せない）。
    /// - 親は全体の期限（`timeout` + 猶予）の間だけ待ち、超えたら子を止めて回収し `Timeout` を返す（REPAIR-5）。
    ///   子が目印を作らずに終わったとき（systemd-run 自身の失敗）は固定文言の構造化エラーにする。
    ///   前提（systemd-run・user マネージャ）が満たせないときは exec せず失敗する（fail-closed）。
    /// - 戻り値の後ろは「計測を子が行った」かどうか（起動前の失敗・wrapper の失敗・親の期限切れは親が計測する。
    ///   REPAIR-4）。
    fn rerun_in_user_scope(timeout: Duration, args: &ExecArgs) -> (CliExit, bool) {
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
        let mut cmd = scoped_command(&systemd_run, &exe, std::env::args_os().skip(1), &xdg);
        cmd.env(RESULT_FILE_ENV, &marker);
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
        let deadline = started
            .checked_add(timeout)
            .and_then(|d| d.checked_add(parent_grace()))
            .unwrap_or(started);
        // 子と中継のスレッドを作る前に raw モードにする。どの return でも drop が元の設定へ戻す。
        let enter_raw = || -> std::io::Result<(RawStdin, std::fs::File)> {
            Ok((RawStdin::enter()?, raw_stdio(std::io::stdin().as_fd())?))
        };
        let raw = (args.tty && args.interactive).then(enter_raw).transpose();
        let Ok(raw) = raw else {
            return fail(
                ErrorCode::Unavailable,
                "failed to set the terminal to raw mode",
            );
        };
        let (_raw, input) = raw.unzip();
        let mut window = args.tty.then(|| Window::start(&mut cmd));
        let spawned = if let Some(window) = &window {
            spawn_with_terminal(cmd)
                .map(|(child, channel)| (child, Some((channel, deadline, input, window.slot()))))
        } else {
            spawn_with_pipes(cmd, args.interactive).map(|child| (child, None))
        };
        let (mut child, terminal) = match spawned {
            Ok(s) => s,
            Err(_) => {
                return fail(
                    ErrorCode::Unavailable,
                    "failed to run the command in a user scope",
                );
            }
        };
        let mut relays = Relays::default();
        // 中継を始められなければ panic させず、起動済みの子を止めて回収してから構造化エラーにする。
        if relays.start(&mut child, start_nonce, terminal).is_err() {
            let _ = kill_and_reap(&mut child);
            let _ = std::fs::remove_file(&marker);
            return fail(
                ErrorCode::Unavailable,
                "failed to relay the standard streams of the user scope command",
            );
        }
        let mut waited = loop {
            let limit = window
                .as_ref()
                .map_or(deadline, |w| w.deadline(started, deadline));
            match child.try_wait() {
                Ok(Some(status)) => break Some(Ok(status)),
                Ok(None) if Instant::now() >= limit => break None,
                Ok(None) => {
                    if let Some(window) = &mut window {
                        window.follow();
                    }
                    std::thread::sleep(WAIT_POLL);
                }
                Err(e) => break Some(Err(e)),
            }
        };
        // 子が終わっていれば、読み手が遅くても（`| less` 等）全体の期限までは残りの出力を流す。
        let now = Instant::now();
        let short = now + DRAIN_WAIT;
        let drain_deadline = match waited {
            None => short,
            Some(_) => started.checked_add(timeout).map_or(short, |d| d.max(short)),
        };
        let relayed = relays.finish(drain_deadline);
        // 待機が期限切れと判定した後の drain 待機中に子が終了していることがある。終了していれば本当の終了状態を採用し、
        // 親の timeout として捨てない（子が目印を書いて終わっていれば `ran` もその結果を反映する）。
        if waited.is_none() {
            match child.try_wait() {
                Ok(Some(status)) => waited = Some(Ok(status)),
                Ok(None) => {}
                Err(e) => waited = Some(Err(e)),
            }
        }
        let ran = marker.exists();
        let _ = std::fs::remove_file(&marker);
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
            Some(Ok(status)) if ran => {
                let failed = |code, msg| (CliExit::Error(CliError::new(code, msg)), true);
                match relays.failure.get() {
                    Some(msg) => failed(ErrorCode::Unavailable, *msg),
                    None if !relayed => failed(
                        ErrorCode::Timeout,
                        "exec timed out while relaying the command output",
                    ),
                    None => (CliExit::Executed(status_to_code(status)), true),
                }
            }
            Some(Ok(_)) => fail(
                ErrorCode::Unavailable,
                "the user scope wrapper failed before running the command",
            ),
        }
    }

    /// 本番入口の `exec`。コマンドの終了コードで終了し、基盤側の失敗は構造化エラー 1 行で終了する。
    ///
    /// 不正入力・コンテナ不在・非稼働は委譲スコープへ移る前に断る。通ったら（まだ委譲スコープの外なら）自分自身を
    /// 委譲スコープで再実行し、スコープ内の実行が本体を行う。全体の成否とレイテンシは 1 回だけ計測する（REPAIR-4）。
    pub(in super::super) fn run_exec(global: &GlobalArgs, args: &ExecArgs) -> CliExit {
        let started = Instant::now();
        let recorder = OpRecorder::new();
        // 委譲スコープ内の子は、最初の出力として開始行を stderr へ書く（wrapper の診断と pipe 内の順序で見分ける）。
        write_start_line();
        let (exit, delegated) = run_exec_inner(global, args, started);
        // 委譲スコープ内の子は、最後まで走ったことを親へ伝える（systemd-run 自身の失敗と見分ける）。
        write_result_marker();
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
    fn run_exec_inner(global: &GlobalArgs, args: &ExecArgs, started: Instant) -> (CliExit, bool) {
        let in_scope = std::env::var_os(IN_SCOPE_ENV).is_some();
        // 親 CLI の終了に追従して止まる（親へ届いた中断を無視して最長 `--timeout` 走り続けない）。利用者指定の
        // `--env-file` を読む前に設定し、読み取りが止まっても親と一緒に終わるようにする。
        if in_scope && let Err(e) = bind_to_parent_lifetime() {
            return (failure(&e), false);
        }
        let read = |paths: &[PathBuf]| {
            if in_scope {
                read_env_files_inline(paths)
            } else {
                read_env_files(paths, args.timeout.min(ENV_FILE_READ_TIMEOUT))
            }
        };
        let prepared = ContainerId::new(args.id.as_str())
            .and_then(|id| build_request(args, read).map(|request| (id, request)));
        let (id, request) = match prepared {
            Ok(v) => v,
            Err(e) => return (failure(&e), false),
        };
        let store = match open_store(global) {
            Ok(s) => s,
            Err(e) => return (store_open_failure(&e), false),
        };
        if !in_scope {
            // raw モードにできる端末が無ければ、入力を黙って変えずに断る（docker/cli と同じ）。
            if args.tty && args.interactive && !std::io::stdin().is_terminal() {
                return (
                    failure(&TraitError::new(
                        ErrorCode::FailedPrecondition,
                        "the standard input must be a terminal when --interactive and --tty are used together",
                    )),
                    false,
                );
            }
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
            return rerun_in_user_scope(remaining, args);
        }
        // 親の絶対期限が読めない場合に備え、入口からの残りを上限にする（`scoped_timeout` はさらに小さい方を採る）。
        let Some(remaining) = remaining_budget(args.timeout, started.elapsed()) else {
            return (budget_exhausted(), false);
        };
        let (stdin, stdout, stderr) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
        let channel = args.tty.then(|| TerminalChannel::new(stdin.as_fd()));
        let hook = |event: ExecPtyEvent<'_>| match &channel {
            Some(Ok(channel)) => channel.hand_over(event),
            _ => Ok(()),
        };
        let io = match &channel {
            Some(Ok(_)) => CommandIo::Terminal(&hook),
            Some(Err(e)) => return (failure(e), false),
            None => {
                let (stdout, stderr) = (stdout.as_fd(), stderr.as_fd());
                match scoped_stdio(args.interactive, stdin.as_fd(), stdout, stderr) {
                    Ok(stdio) => CommandIo::Pipes(stdio),
                    Err(e) => return (failure(&e), false),
                }
            }
        };
        let run: &Runner<'_> = &|record, pidfd, request, ctx, timeout, audit| {
            let Some(lookup) = args.user.as_deref().and_then(parse_named_user) else {
                return production_runner(record, pidfd, request, ctx, timeout, audit, io);
            };
            let started = Instant::now();
            let ids = resolve_named_user(record, pidfd, &lookup)
                .map_err(AuditedRejection::not_applicable)?;
            let request = request.clone().with_user(ids);
            let timeout = timeout.saturating_sub(started.elapsed());
            production_runner(record, pidfd, &request, ctx, timeout, audit, io)
        };
        let source = production_exec_pidfd_source(&store);
        let (source, runner): (&dyn ExecPidfdSource, &Runner<'_>) = (source.as_ref(), run);
        #[cfg(feature = "start-test-support")]
        let (source, runner) = test_rejection::replace(source, runner);
        let result = exec_in_container(
            &store,
            source,
            &production_sink,
            runner,
            &id,
            &request,
            scoped_timeout(remaining),
        );
        match result {
            Ok(exit) => (cli_exit(exit), false),
            Err(e) => (failure(&e), false),
        }
    }

    /// 基盤側の失敗: `code` / `message` の構造化エラー（終了コードは ERR-2 の表）。message は core / supervisor が組んだ
    /// 固定文言で、`CliError::new` がサニタイズと上限切り詰めを施す。
    fn failure(e: &TraitError) -> CliExit {
        CliExit::Error(CliError::new(e.code(), e.message()))
    }

    /// 試験専用: pidfd の取得元と実行役を、決めた結果を返す偽物に差し替える口（SEC-4・SUP-6・REPAIR-12）。
    /// 本番のビルドには存在しない（`lib.rs`）。
    ///
    /// 通らない部分: supervisor との接続と、本番の実行役（supervisor の `exec`）が拒否を sink へ渡す所。
    #[cfg(feature = "start-test-support")]
    mod test_rejection {
        use std::num::NonZeroU32;

        use fandhe_container_core::audit_log::record_exit_signal;
        use fandhe_container_core::exec::ExecChildStep;
        use fandhe_container_supervisor::control::{ExecCreatedNotifier, ExecHandover};

        use super::*;

        /// 差し替えを有効にする環境変数。値ごとの結果:
        /// - `command`: コマンドが起動し 127 で終わる
        /// - `silent`: 子が状態を書かずに 0 で終わる
        /// - `ExecChildStep` の段名: その段で失敗し、`NotFound`・127 で終わる
        /// - ほか: 記録を 1 件 sink へ渡して拒否する
        const ENV: &str = "FANDHE_CONTAINER_TEST_EXEC_REJECT";

        struct Fake;

        impl ExecPidfdSource for Fake {
            fn obtain(
                &self,
                _id: &ContainerId,
                _pid: NonZeroU32,
                _deadline: Instant,
            ) -> Result<ExecHandover, TraitError> {
                let file = std::fs::File::open("/dev/null")
                    .map_err(|_| TraitError::new(ErrorCode::Internal, "cannot open /dev/null"))?;
                Ok(ExecHandover::new(file.into(), Box::new(Fake)))
            }
        }

        impl ExecCreatedNotifier for Fake {
            fn notify_created(&self, _: &ExecCgroupName, _: Instant) -> Result<(), TraitError> {
                Ok(())
            }
        }

        fn run(
            record: &StateRecord,
            _pidfd: BorrowedFd<'_>,
            _request: &ExecRequest,
            _ctx: &RunContext<'_>,
            _timeout: Duration,
            audit: &dyn AuditSink,
        ) -> Result<ExecExit, AuditedRejection<TraitError>> {
            if let Some(exit) = scripted_exit() {
                return Ok(exit);
            }
            let _ = record_exit_signal(31, 1234, Some(record.status().id()), audit);
            Err(AuditedRejection::not_applicable(TraitError::new(
                ErrorCode::PermissionDenied,
                "rejected by the test runner",
            )))
        }

        /// 環境変数の値が決める子の結果（拒否の値は `None`）。
        fn scripted_exit() -> Option<ExecExit> {
            let value = std::env::var(ENV).ok()?;
            let (status, code, step) = match value.as_str() {
                "command" => return Some(ExecExit::Command(ChildExit::Exited(127))),
                "silent" => (0, ErrorCode::Internal, None),
                token => (
                    127,
                    ErrorCode::NotFound,
                    Some(ExecChildStep::from_token(token)?),
                ),
            };
            Some(ExecExit::SetupFailed {
                exit: ChildExit::Exited(status),
                violation: None,
                code,
                step,
            })
        }

        /// 環境変数があれば偽物を、無ければ渡されたものを返す。
        pub(super) fn replace<'a>(
            source: &'a dyn ExecPidfdSource,
            runner: &'a Runner<'a>,
        ) -> (&'a dyn ExecPidfdSource, &'a Runner<'a>) {
            if std::env::var_os(ENV).is_some() {
                (&Fake, &run)
            } else {
                (source, runner)
            }
        }
    }

    #[cfg(test)]
    mod tests;
}

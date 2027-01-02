//! supervisor の bin の入口: 起動 → 結果の返却 → 監視（`monitor` / restart）を 1 プロセスで行う処理順
//! （TASK-157 追補・#1717・SUP-1・SUP-3・MS-9。関連: CORE-1・CORE-2・CORE-3・SEC-1・SEC-4・REPAIR-3・REPAIR-4・REPAIR-5・D-19）。
//!
//! 呼び出し元は `src/main.rs`（`run_main`）。CLI（#1718）が [`crate::start_contract`] の契約で起動し、結果チャネル
//! （stdout の pipe）の 1 行を読む。#1314 のオーナー判断（配置 1-A・cgroup 3-ii）により、`oci_runtime::start`
//! （Created → Running の予約と記録）を呼ぶ層は CLI から本入口へ移った。
//!
//! # 処理順（[`run_start`] と [`run_supervised`]）
//! 0a. 継承 fd（fd 3 以降）を閉じ、fd 0〜2 が開いていることを確かめる（ランチャーと同じ処理。結果チャネルの複製より前。
//!    #2070・#2132。fd 0〜2 は Rust std が `main` より前に `/dev/null` で埋めるため、実 bin では確認が通る多層防御の backstop）／
//! 0. 結果チャネルの検証（stdout が FIFO か。`run_main`）／1. argv の解析（[`crate::start_contract::StartArgs`]）／
//! 2. スレッド数が 1 か（`oci_runtime::start` の前提。以後のスレッドは手順 3〜7 の作業スレッド〔入口は待つだけ〕と
//!    手順 10 以降のログ捕捉・restart のワーカーと、制御チャネルの accept スレッド〔`control`。#2058〕に限る）／
//!    2b. supervisor の構造化ログの保存先を開き、`stderr_sink` の書き先を差し替える（レコードがあるときだけ。期限つきの
//!    作業スレッドで行い終了を確認してから進む。失敗は fail-closed。保存先と上限は [`crate::supervisor_log`]。#2067・REPAIR-4）／
//!    2c. 起動オプション文書(状態ルート配下の `@container-options/<id>`。CLI の create が書く。形式は
//!    [`crate::container_options::document`])を同じ期限つき作業スレッドで読む。無ければ既定値。読めない・壊れている
//!    ときは手順 4 の [`StartDeps::check_launcher_available`] が cgroup にも launch にも触れずに止める。
//!    期限超過だけは手順 3 に進まず `TIMEOUT` を報告して止まる(期限の配分に依らず固定。#3509・REPAIR-4)。#2713・SUP-12／
//! 3. 状態の事前確認（Created・pid なし。副作用なし。Running・pid なしの予約が残っていれば
//!    [`StartDeps::recover_interrupted`] で Created へ戻し、読み直して続ける。#2011・#4780）／4. [`StartDeps::check_launcher_available`]
//!    （副作用なし。権限モデルと Landlock ABI を確かめ、満たさなければここで止まる）／5. cgroup の連鎖
//!    （[`StartDeps::prepare_cgroup`]）／6. 監査 sink（[`StartDeps::build_audit_sink`]。fork の前）・ログ sink／
//!    7. launcher の構築と [`SpecCapturingLauncher`] での包み／8. `oci_runtime::start`（**入口スレッドが直接行う**）／
//!    9. `FCSUP1 OK <pid>` の報告／10. `SupervisedState::attach` → [`supervise_with_restart_health`]。
//!
//! 手順 3・4 は cgroup の連鎖（手順 5）より前に置く。スコープの追記は 1 回限りで取り消す API が無いため、
//! launcher が使えない場合や状態が Created でない場合に、スコープを残さずに止める。
//!
//! # 手順 8 を入口スレッドで行う理由（CORE-1・REPAIR-5・#1819）
//! 本番 launcher（`oci_runtime::ProductionLauncher`）は `LaunchMode::SelfBounded` を宣言し、fork の前に呼び出し
//! プロセスが単一スレッドであることを確かめる（満たさなければ副作用なしで `FailedPrecondition`）。そのため手順 3〜7
//! だけを作業スレッドで行い、作業スレッドを `join` で終了させてから、入口スレッドが手順 8 を直接呼ぶ
//! （`join` が返った直後はスレッド数にまだ数えられ得るため、`SelfBounded` の launcher の前に、作業スレッドだけでなく
//! 手順 2b・2c のスレッドも含めて自分だけになるのを `thread_settle` で短く待つ。#6024）。
//! 状態の読み取り・bundle の検証・所有ロック・起動権の予約（`claim_start`。`StateStore` と bundle のファイル I/O）は
//! 作業スレッドの末尾で行うため、入口は期限で待ち切れる（FUSE 上の bundle が止まっても報告できる。REPAIR-5）。入口
//! スレッドが行うのは launcher の呼び出しと Running の記録（`launch_claimed`）だけで、launch の後の状態 I/O は
//! 期限つきの別スレッドで実行して打ち切る（`deadline_store`。止まっても期限内に報告し、残る予約は報告の後に回復する）。
//! 手順 8 の上限は launcher 自身が守る。入口は launch の前に [`crate::start_contract::launch_step_budget`] が期限内に
//! 残っているかを確かめ、足りなければ launch しない。手順 8 より前に常駐スレッドを作らないよう、成功経路の
//! 手順 3〜7 では `log_event`（`stderr_sink` の常駐スレッドを作る）を呼ばない。
//!
//! # 期限と報告の後の後始末（fail-closed。#1541 と同じ要求・REPAIR-5）
//! 手順 3〜7 は作業スレッドで行い、入口は `result_deadline` から [`REPORT_RESERVE`] を引いた時点まで結果を待つ
//! （手順 2 の確認の後に作るスレッドで、入口は Condvar で待つだけでロックを持たない）。報告は期限までに必ず 1 回書き、
//! 後始末は報告の後に行う（契約は [`crate::start_contract`] の「報告の後の後始末」）。
//! - 手順 5〜7 の失敗: 作った cgroup を [`StartDeps::release_cgroup`] で消す。
//! - `start` の失敗（Timeout を含む）は、状態を読み直して分ける。
//!   - Created に戻っている（launch の失敗・launcher 自身が期限内に返した Timeout 等。core の `start` が予約を戻し、
//!     子を terminate 済み）: 予約の解放と core のワーカー完了を確かめてから cgroup を消す。
//!   - 予約（Running・pid なし）が残る（呼び出し境界の期限超過や、回収を確かめられなかった launch の失敗）:
//!     `recover_interrupted_start` を約 50ms 刻みで再試行して Created へ戻し、`take_unreaped_processes` で
//!     引き取ったハンドルを terminate する。戻せたら cgroup を消し、戻せなければ cgroup を消さない。
//!   - pod の pid namespace を共有する起動では、init を回収しても init が起動した子が残り得る。cgroup を消す前に
//!     その cgroup だけを kill-all する（`crate::pid_share`）。
//! - 手順 3〜7 の期限超過、または手順 8 の見込みが残らない: `TIMEOUT`（[`DEADLINE_EXCEEDED_MESSAGE`]）を報告する
//!   （ERR-3 の「期限内に完了しない操作」。2b・2c の期限超過と揃える。#3557）。
//!   launch はしない。作業スレッドが後から準備を終えたら、launch せずに作った cgroup を消す。
//! - 期限超過の後も、後始末を確かめられなければ・作業スレッドを放棄したときの終了コードは `INTERNAL`（報告は `TIMEOUT` のまま）。
//! - 後始末を確かめられなければ終了コードは `INTERNAL`。後始末自体の失敗は元のエラーを隠さず、構造化ログ（stderr）に出す。
//! - 失敗した start の後もスコープは記録されたまま残る。同じコンテナの再 start は手順 5 で記録済みの配置から再開する
//!   （`DelegatedCgroup::resume_recorded_scope`。旧い配置の不在を確かめて記録し直す。`docs/design/start-chain-resume.md`・#4780）。
//! - 別プロセスの supervisor が落ちて予約（Running・pid なし）だけが残った場合、次の `start` は手順 3 で
//!   [`StartDeps::recover_interrupted`] を呼ぶ（core が記録済みの cgroup 配置から残存を確かめ、居れば止めて Created へ戻す。
//!   CLI は状態を書かず、回復は supervisor が行う）。戻した後はその start を続ける。回復の分類は `start_recovery_op` の
//!   名前で記録する。回復に失敗したらそのエラーを報告し、予約は残る（再試行できる）。
//!
//! # 未実装・残余（REPAIR-3）
//! - **restart の再 launch**（#2043・SUP-3・CORE-1）: start と同じ launcher と `LaunchSpec` を使い、`SelfBounded` の launcher は
//!   監視ループのスレッド（入口スレッド）で直接呼ぶ（`fandhe-relaunch` スレッドを作らない）。再 launch の直前に、
//!   制御チャネルの accept スレッド（`PausableServer::pause`）・捕捉と seccomp 通知のスレッド・出力先ごとの書き手（#4946）・
//!   `stderr_sink` の専用スレッドを止め、スレッド数が 1 に落ち着くのを有界に待ってから launch し、成否に関わらず再開する。止められなければ launch せず
//!   `RelaunchFailed`（fail-closed。core の `Threads: 1` の検査は弱めない）。
//!   healthcheck の定期実行スレッドは monitor の 1 回の呼び出しの間だけ回り、monitor が戻る前に止めて回収する（#2953。
//!   `run_supervised_with_health`）ため、再 launch の時点では居ない。期限内に止まらず残ったスレッドは `thread_settle` が
//!   検出して再 launch を止める（fail-closed）。判定の本番アダプタは #2441。
//!   pasta・netns holder 構成での restart の確認は #341・#3331。`legacy_tiocsti` の警告は supervisor からは再出力しない
//!   （core が launch のたびに出す）。設計記録は `docs/design/restart-relaunch-single-thread.md`。
//! - CLI の `stop`・`kill` からのシグナル送信は `control`（制御チャネル。#2058）が受け、CLI の `stop` は結線済み（#2059）。`kill` への結線も済み（#1902。
//!   意図は立てない）。明示的な stop の意図の伝達（SUP-9）は実装済み
//!   （#2162・#2440。制御チャネルの StopRequest が意図を立て、restart ループは再起動を取りやめて `Stopped` と「明示 stop 済み」を記録する）。
//! - 権限モデルは rootless のみ（実効 uid が 0 の rootful 起動は手順 4 で拒否する。SEC-5）。1 対 1 の `RootlessSingleId` か
//!   範囲写像の `RootlessSubordinateIds` かは `/etc/subuid`・`/etc/subgid` の設定で選ぶ（#2243・CORE-6。規則と所有者名の
//!   取得は `id_model`）。
//!
//! フェイクの [`StartDeps`] を使う試験（`tests/start_entry.rs`）が処理順・報告・後始末・relaunch のアダプタを照合し、
//! 実プロセスでの通し（bin → 本番 launcher → `monitor`）は `tests/supervisor_bin_real.rs`（実機前提・`--ignored`）が照合する。

use std::cell::Cell;
use std::io::Write;
use std::num::{NonZeroU8, NonZeroU32};
use std::sync::{Arc, Condvar, Mutex, PoisonError, TryLockError};
use std::time::{Duration, Instant};

use fandhe_container_core::observability::{OpName, OpOutcome, OpRecorder};
use fandhe_container_core::oci_runtime::{
    ClaimedNetnsStart, ClaimedStart, LAUNCHER_REPLY_GRACE, LaunchMode, LaunchedProcess,
    LifecycleOp, NetnsJoinTarget, NoProcessEvidence, OciRuntimeError, ProcessLauncher,
    RecordedCgroupOutcome, StartTimeouts, claim_start, claim_start_awaiting_netns, exit_code_for,
    launch_claimed, recover_interrupted_start, take_unreaped_processes,
};
use fandhe_container_core::traits::{
    CgroupPlacement, ContainerId, ContainerState, ContainerStatus, ErrorCode, ExitTime,
    ExplicitStop, GetStateRequest, StartRequest, StateRecord, StateRevision, StateStore,
    SupervisionState, TraitError, UpdateStateRequest,
};

use crate::deadline_store::{DeadlineStore, LateWrites};
use crate::healthcheck::HealthWiring;
use crate::log_pipeline::CaptureHub;
use crate::logs::LogSink;
use crate::restart::{
    LateOrphans, LauncherRelauncher, Relauncher, RestartConfig, RestartPolicy,
    SpecCapturingLauncher, SuperviseOutcome, supervise_with_restart_health,
};
use crate::run::{MonitorConfig, StderrLogObserver, StopToken};
use crate::seccomp_notify::SeccompNotifyHub;
use crate::start_contract::{StartReport, launch_step_budget};
use crate::state::SupervisedState;
use crate::thread_settle::{SETTLE_LIMIT, wait_single_threaded};

/// 監視ループの 1 回の `wait` の上限（restart レイテンシに効くため短くする）。
const POLL_INTERVAL: Duration = Duration::from_millis(100);
/// `recover_interrupted_start` の再試行間隔。
const RECOVER_RETRY_INTERVAL: Duration = Duration::from_millis(50);

/// start が network plugin への接続を伴うか（[`StartDeps::network_attach_mode`]。NET-1・D12）。
///
/// 予約と巻き戻しの手順はこの値で決まる。接続の方式を足すときは variant を足し、入口の `match` で手順を決める。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NetworkAttachMode {
    /// 接続しない（netns を自分で作る・共有する・pasta へ渡す構成）。
    None,
    /// 予約の後に network plugin へ接続し、受け取った netns を固定してから launch する（rootful のユーザー定義 bridge）。
    Plugin,
}

/// 起動手順の副作用を持つ部分の注入点（フェイクと本番の差し替えはここ 1 か所）。
///
/// 呼ばれる順は [`run_start`] の doc の手順 4〜7 と §後始末のとおり。
pub trait StartDeps {
    /// 手順 3 の前に、起動の計測の記録器（[`start_metrics_line`] が出すもの）を渡す。手順 5 の計測（CDI の名前の解決・cgroup の
    /// 制限の適用）と launcher の中の計測（CDI の hook）を同じ行に載せる実装だけが上書きする（REPAIR-4・GPU-2）。
    fn use_recorder(&mut self, recorder: &Arc<OpRecorder>) {
        let _ = recorder;
    }

    /// 手順 4: 本番 launcher を作れるかの事前確認（副作用なし）。使えなければ `Unimplemented` 等で fail-closed。
    fn check_launcher_available(&self) -> Result<(), TraitError>;

    /// 手順 5: cgroup の連鎖（スコープの記録 → mkdir → 制限 → 参加フック）。`observed` は事前確認済みのレコード。
    /// 配置が記録済み（中断された start の回復後）なら、記録し直すか一致を確かめて再開する
    /// （`DelegatedCgroup::resume_recorded_scope`。不在を確かめられなければ `FailedPrecondition`。#4780・CORE-2）。
    /// 成功した cgroup は実装が保持し、[`Self::release_cgroup`] と [`Self::build_launcher`] が使う。
    ///
    /// 記録したスコープの instance（`CgroupScope::instance`）を返す（スコープを記録しない実装は `None`）。
    /// 入口は launch の時点（core の起動権の予約の後）のレコードとこれを照合し、同じ ID の削除・再作成で世代が
    /// 変わっていれば launch しない（CORE-2・CORE-3・SEC-1）。
    fn prepare_cgroup(
        &mut self,
        store: &dyn StateStore,
        observed: &StateRecord,
    ) -> Result<Option<StateRevision>, TraitError>;

    /// 手順 4b: ネットワーク指定の準備（`/etc/hosts`・`/etc/resolv.conf` の生成と host netns の基準照合。
    /// #1873・NET-6・NET-12・D14）。起動権の予約（`claim_start`）の後・`launch_claimed` の前に呼ぶ（cgroup・監査 sink・launcher の構築より後）。
    ///
    /// 失敗する場合は実装が自分で作ったものを巻き戻してから返す。成功した場合の削除は [`Self::release_network`]。
    /// 既定は何もしない（ネットワーク指定を持たないフェイクの [`StartDeps`] は上書きしなくてよい）。
    fn prepare_network(&mut self, id: &ContainerId) -> Result<(), TraitError> {
        let _ = id;
        Ok(())
    }

    /// 手順 4b で作った生成ファイルを消す。cgroup の削除が確かめられた後（逆順）にだけ呼ぶ。
    /// 生存し得るコンテナの bind 元を消さないため、cgroup を消せなかった経路では呼ばれない。
    /// 起動権の予約を手放した後の失敗（`start` の失敗の後始末）でも呼ばれない（別世代の生成物を消さないため）。
    fn release_network(&mut self) -> Result<(), TraitError> {
        Ok(())
    }

    /// network plugin への接続の方式（NET-1・D12・#3074）。start の入口で 1 回だけ呼び、その値で最後まで進む。
    /// `Plugin` を返す実装は [`Self::attach_network`]・[`Self::detach_network`]・[`Self::hand_over_network`] を上書きする。
    fn network_attach_mode(&self) -> NetworkAttachMode {
        NetworkAttachMode::None
    }

    /// 起動権の予約を握ったままネットワークを作り（あればそのまま使い）、接続して、参加する netns を返す（NET-1・D12）。
    /// [`Self::prepare_network`] の後に呼ぶ。
    ///
    /// - `until`: plugin の結果を待つ期限。呼び出し元は途中で打ち切らないので、実装が守る（REPAIR-5）
    /// - 失敗でも接続とネットワークが残り得る。呼び出し元は成否によらず、予約を手放す前に [`Self::detach_network`] を呼ぶ
    fn attach_network(
        &mut self,
        id: &ContainerId,
        until: Instant,
    ) -> Result<NetnsJoinTarget, TraitError> {
        let _ = (id, until);
        Err(TraitError::new(
            ErrorCode::Unimplemented,
            "attaching a network is not supported",
        ))
    }

    /// [`Self::attach_network`] が残した接続を外し、続けて使われなくなったネットワークの削除を頼む（何も頼んでいなければ
    /// 何もしない）。期限は実装が新しく取る（REPAIR-5・D15）。
    ///
    /// 戻り値は接続を外せたか。削除の結果は含めず、実装が知らせる。
    /// 前提: コンテナのプロセスが残っておらず、同じ ID の別の start が接続していないこと（SEC-1）。
    /// 既定は `Unimplemented`（上書きを忘れた実装の接続を、外したことにしない）。
    fn detach_network(&mut self) -> Result<(), TraitError> {
        Err(TraitError::new(
            ErrorCode::Unimplemented,
            "detaching a network is not supported",
        ))
    }

    /// [`Self::attach_network`] の接続を手放し、最後の終了で 1 回だけ外す（続けて削除も頼む）操作として返す（NET-1・D13）。start の成功の後に呼び、
    /// 以後の [`Self::detach_network`] は何もしない。前提と期限は `detach_network` と同じ。
    /// 既定は `Unimplemented` を返す操作（上書きを忘れた実装の接続を、外したことにしない）。
    fn hand_over_network(&mut self) -> DetachNetwork {
        Box::new(|| {
            Err(TraitError::new(
                ErrorCode::Unimplemented,
                "detaching a network is not supported",
            ))
        })
    }

    /// start の成功後に構造化ログへ残す network モードの固定語彙（host のみ `Some("host")`。#1873・D8）。
    fn network_log_mode(&self) -> Option<&'static str> {
        None
    }

    /// 手順 6: 監査 sink を構築する（fork の前。SEC-4）。実装が保持し [`Self::build_launcher`] が使う。
    fn build_audit_sink(&mut self) -> Result<(), TraitError>;

    /// 手順 6: コンテナの stdout / stderr の記録先（ログ sink）を開く（fork の前。TASK-164 追補・#1471・SUP-7）。
    ///
    /// `Some` を返すと、入口は捕捉ハブ（[`CaptureHub`]）を作り、起動・再起動のたびに新プロセスの出力を行単位で
    /// この sink へ流す。開けなければ失敗させる（ログ喪失を黙って許さない。ERR-1・REPAIR-4）。既定は `None`
    /// （出力は記録せず読み捨てる。フェイクの [`StartDeps`] は上書きしなくてよい）。
    fn open_log_sink(&mut self, id: &ContainerId) -> Result<Option<Arc<dyn LogSink>>, TraitError> {
        let _ = id;
        Ok(None)
    }

    /// seccomp の通知に応答するハブ（SEC-4・REPAIR-5・#2025）。`Some` を返す実装は、launcher を `UserNotif` 版の filter で
    /// 構築し、入口が起動・再起動のたびに listener を受け取ってハブへ渡す。既定は `None`（従来の ERRNO 版。通知なし）。
    fn seccomp_hub(&self) -> Option<Arc<SeccompNotifyHub>> {
        None
    }

    /// restart の再 launch を単一スレッドで成り立たせるか（本番 launcher の `Threads: 1` の要求のため。#2043・SUP-3・CORE-1）。
    ///
    /// `true` を返す実装（本番）は、再 launch の直前に共有の stderr の専用スレッドを止め、スレッド数が 1 に落ち着くのを
    /// 待ってから launch する。既定は `false`（フェイクの [`StartDeps`] は共有の出口を止めない）。
    fn single_thread_relaunch(&self) -> bool {
        false
    }

    /// argv の `--stdin`（init の stdin を core の pipe で開く指定。SUP-7・SUP-3・CRI-6・#4074）。`Some` を返す実装
    /// （本番）は launcher へ `LaunchStdinMode::Pipe` を渡し、入口が起動・再起動のたびに書き込み端が届くことを確かめて
    /// 世代ごとに保持する。既定は `None`（従来の `/dev/null`）。
    fn stdin_option(&self) -> Option<crate::start_contract::StdinOption> {
        None
    }

    /// 手順 2c で起動オプション文書を照合したときの、状態記録の作成世代(`Some(None)` は「世代なしの記録だった」)。
    ///
    /// `Some` のとき入口は、手順 3 で観測した記録の世代がこれと一致しない start を拒否する。2c の読み取りの後に同じ ID が
    /// 削除・再作成されても、前の世代の env・ulimit・`--ipc=host` 等で新しいコンテナを起動しない(SEC-1・SUP-12・#2713)。
    /// 既定は `None`(照合しない。フェイクの [`StartDeps`] は上書きしなくてよい)。
    fn expected_options_generation(&self) -> Option<Option<String>> {
        None
    }

    /// 単一スレッドの区間（手順 3〜8）で積んだ構造化ログを、start の報告の後に出す（成功・失敗の両方と、
    /// 準備期限超過・放棄の後始末 `abandoned_cleanup` から呼ばれる。
    /// rootless の pasta 構成の `pasta_verify` / `pasta_ready` など。#1940・#3359・REPAIR-4）。既定は何もしない。
    /// 複数の経路から呼ばれうるため、実装は取り出しで空にする冪等なものでなければならない（各行は 1 度だけ出る）。
    fn flush_deferred_logs(&self) {}

    /// 手順 7: launcher を構築する（保持している cgroup の参加フックと監査 sink を使う）。
    fn build_launcher(&mut self) -> Result<Arc<dyn ProcessLauncher>, TraitError>;

    /// 作った cgroup を消す（`remove_child`）。mkdir 前なら何もしない。
    fn release_cgroup(&mut self) -> Result<(), TraitError>;

    /// 手順 3: 前の supervisor が start の途中で落ち、起動権の予約（Running・pid なし）だけが残っているコンテナを、
    /// Created へ戻す（別プロセスからの回復。`oci_runtime::recover_interrupted_start`。#2011・CORE-2・SEC-1）。
    ///
    /// - 戻り値: 残存プロセスが居ないと確かめた根拠。入口は記録し直した状態を読み直して手順 3 から続ける
    /// - 既定実装: 回復の手段を持たないため fail-closed で `Unimplemented`（フェイクは上書きしなくてよい）
    /// - cgroup の連鎖には触れない（記録済みの配置からの再開は [`Self::prepare_cgroup`] が行う。#4780）
    fn recover_interrupted(
        &mut self,
        store: &dyn StateStore,
        id: &ContainerId,
        timeouts: &StartTimeouts,
    ) -> Result<NoProcessEvidence, TraitError> {
        let _ = (store, id, timeouts);
        Err(TraitError::new(
            ErrorCode::Unimplemented,
            "recovering an interrupted start is not supported",
        ))
    }
}

/// 接続を外す操作（[`StartDeps::hand_over_network`]）。呼ばずに drop すると接続は残る。
pub type DetachNetwork = Box<dyn FnOnce() -> Result<(), TraitError> + Send>;

/// 起動に成功したコンテナの、監視に必要なもの。
#[must_use = "the launched process must be monitored and reaped by its owner"]
pub struct Running {
    /// 起動済みプロセスのハンドル（回収責任は監視側。CORE-1）。
    pub process: Box<dyn LaunchedProcess>,
    /// restart の再 launch（start で使った launcher と `LaunchSpec` をそのまま使う。SUP-3）。
    pub relauncher: Arc<dyn Relauncher>,
    /// start が返したレコードの cgroup の instance（無ければ `None`）。回収後の `Stopped` 記録で、同じ ID の
    /// 削除・再作成による別インスタンスのレコードを上書きしないための照合に使う（CORE-2・SEC-1）。
    pub instance: Option<StateRevision>,
    /// コンテナ出力の捕捉ハブ（ログ sink を開いたときだけ。`run_supervised` が初回の出力を渡し、全終了経路で畳む。
    /// 再起動後の出力は `relauncher` が同じハブへ渡す。TASK-164 追補・#1471・SUP-7）。
    pub logs: Option<Arc<CaptureHub>>,
    /// seccomp の通知への応答ハブ（`StartDeps::seccomp_hub` が `Some` のときだけ。`run_supervised` が初回の listener を
    /// 渡し、全終了経路で畳む。再起動後の listener は `relauncher` が同じハブへ渡す。SEC-4・#2025）。
    pub seccomp: Option<Arc<SeccompNotifyHub>>,
    /// pod の pid namespace を共有するか（core の `StartedContainer::shares_pod_pid_namespace`）。真なら init の終了時と
    /// 停止時にコンテナの cgroup を kill-all する（CRI-2・SUP-1・CORE-4・#4811。`crate::pid_share`）。
    pub kill_all_on_init_exit: bool,
    /// start が返したレコードの cgroup の配置（無ければ `None`）。停止の経路の kill-all が、ストアを読み直さずに
    /// この世代の cgroup だけを止めるために使う（同じ ID の削除・再作成で別の世代を止めない。CORE-2・SEC-1・#4811）。
    pub placement: Option<CgroupPlacement>,
    /// network plugin への接続を外す操作（接続した start だけ `Some`）。`run_supervised` が、再起動も終わった最後の終了で、
    /// プロセスの回収を確かめてから 1 回だけ呼ぶ（NET-1・D13）。
    pub network: Option<DetachNetwork>,
}

/// spec を捕捉できなかったときの再 launch（常に失敗させる。fail-closed）。
struct NoSpecRelauncher;

impl Relauncher for NoSpecRelauncher {
    fn relaunch(&self, _timeout: Duration) -> Result<Box<dyn LaunchedProcess>, TraitError> {
        Err(TraitError::new(
            ErrorCode::Internal,
            "launch spec was not captured",
        ))
    }
}

/// 呼び出し元のスレッドで、待たずに書く関数。
type DirectWrite<W> = fn(&W, &[u8]) -> std::io::Result<()>;

/// 書き込みを別スレッドで行い、期限までに終わらなければ `TimedOut` を返す書き手（REPAIR-5）。
///
/// 読み手が止まって pipe が満杯でも、呼び出し側は期限で次へ進める（起動済みプロセスの監視・回収を止めない）。
/// 期限後も書き込みスレッドは残り得るが、完了すれば終わる。1 回の `write_all` を 1 スレッドで行うため、
/// 単一スレッド前提の区間（`oci_runtime::start` より前）の成功経路では使わない。
///
/// 契約（SUP-1・#3453・#2070）: 書き込みが期限内に終わって戻った時点で、作業スレッドは書き手への参照を
/// 手放し終えている。戻った後にこの値を drop すれば書き手（結果チャネルの複製 fd）は同期的に閉じる。
/// 期限超過（`TimedOut`）のときは、作業スレッドの書き込みが終わるまで書き手は開いたまま残る（従来どおりの残余）。
///
/// 作業スレッドを作れなければ何も書かずに失敗を返す。結果チャネルだけは呼び出し元のスレッドで待たずに書く（#5734）。
pub struct BoundedWriter<W: Write + Send + 'static> {
    inner: Arc<Mutex<W>>,
    deadline: Duration,
    /// 全体の期限（`Some` なら 1 回の上限を残り時間で切り詰める）。
    until: Option<Instant>,
    /// 作業スレッドを作れないときに、呼び出し元のスレッドで待たずに書く方法（結果チャネルだけが持つ）。
    without_thread: Option<DirectWrite<W>>,
}

impl<W: Write + Send + 'static> BoundedWriter<W> {
    /// `deadline` を 1 回の書き込みの上限にして包む。
    pub fn new(inner: W, deadline: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(inner)),
            deadline,
            until: None,
            without_thread: None,
        }
    }

    /// 以後の書き込みの上限を `min(deadline, until までの残り)` にする（報告を内部上限内に収める。REPAIR-5）。
    pub fn limit_until(&mut self, until: Option<Instant>) {
        self.until = until;
    }

    /// 作業スレッドを作れなかったときの書き込み。待たない（REPAIR-5）。
    ///
    /// 作れなかったスレッドは 1 バイトも書いていない。期限を超えた前の書き込みが残っていればロックを取れず、
    /// 書かずに `ResourceBusy` を返す。このため同じ報告が 2 回届くことはない。
    fn write_without_thread(&self, buf: &[u8]) -> std::io::Result<()> {
        let write = self.without_thread.ok_or_else(write_thread_unavailable)?;
        match self.inner.try_lock() {
            Ok(inner) => write(&inner, buf),
            Err(TryLockError::WouldBlock) => Err(std::io::Error::new(
                std::io::ErrorKind::ResourceBusy,
                "the previous write is still in progress",
            )),
            Err(TryLockError::Poisoned(_)) => Err(write_thread_unavailable()),
        }
    }
}

/// 作業スレッドを作れず、代わりの書き方も使えないときの失敗。
fn write_thread_unavailable() -> std::io::Error {
    std::io::Error::other("failed to spawn the write thread")
}

/// 1 回の書き込みの上限: `min(base, until までの残り)`（`until` が `None` なら `base`、過ぎていれば 0）。
fn write_limit(base: Duration, until: Option<Instant>, now: Instant) -> Duration {
    until.map_or(base, |u| base.min(u.saturating_duration_since(now)))
}

impl<W: Write + Send + 'static> Write for BoundedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.write_all(buf)?;
        Ok(buf.len())
    }

    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        let inner = Arc::clone(&self.inner);
        let data = buf.to_vec();
        let (tx, rx) = std::sync::mpsc::channel();
        let spawned = std::thread::Builder::new()
            .name("supervisor-write".into())
            .spawn(move || {
                let result = {
                    let mut guard = inner.lock().unwrap_or_else(PoisonError::into_inner);
                    guard.write_all(&data).and_then(|()| guard.flush())
                };
                // 結果を送る前に書き手への参照を手放す。送った後まで持つと、呼び出し側が戻って
                // `BoundedWriter` を drop しても書き手（結果チャネルの複製 fd）が閉じず、入口の後の
                // fd 走査に fd 3 が見える窓ができる（#3453・#2070）。
                drop(inner);
                let _ = tx.send(result);
            });
        if spawned.is_err() {
            return self.write_without_thread(buf);
        }
        match rx.recv_timeout(write_limit(self.deadline, self.until, Instant::now())) {
            Ok(result) => result,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "write deadline exceeded",
            )),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // 各 `write_all` が flush まで行う。
        Ok(())
    }
}

/// 構造化ログを stderr に 1 行出す（値は固定語彙だけ。入力値・OS のエラー文字列は載せない。REPAIR-4）。
///
/// stderr の読み手が止まっても回収・監視を止めないよう、[`crate::stderr_sink`] の専用スレッドへ渡すだけで待たない
/// （キューが満杯なら捨てる。REPAIR-5）。
pub(crate) fn log_event(event: &'static str, code: Option<ErrorCode>) {
    let _ = crate::stderr_sink::stderr().emit(event_line(event, code, None).into_bytes());
}

/// 再 launch の失敗の 1 行（`restart_failed`）を出す（SUP-3・REPAIR-4）。
///
/// `"primary"` は副原因があるときだけ出る。`bundle_lock_busy` は、overlay の rootfs の再 launch が bundle の所有ロックを
/// 待っても取れず、launch せずに終わったこと（`LaunchSpec::lock_for_relaunch`）。
fn log_relaunch_failed(error: &TraitError) {
    let line = event_line("restart_failed", Some(error.code()), error.detail());
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
}

/// [`log_event`] の 1 行。副原因 `detail`（固定トークン。#4702）があるときだけ `"primary"` を足す。
pub(crate) fn event_line(
    event: &'static str,
    code: Option<ErrorCode>,
    detail: Option<fandhe_container_core::traits::ErrorDetail>,
) -> String {
    let code = code.map(|c| c.as_str()).unwrap_or("");
    let primary = detail.map_or(String::new(), |d| {
        format!(",\"primary\":\"{}\"", d.as_str())
    });
    // 満杯・書き込み失敗でも処理は止めない（ログの欠落は許す）。
    format!("{{\"component\":\"supervisor\",\"event\":\"{event}\",\"code\":\"{code}\"{primary}}}\n")
}

/// `dev.tty.legacy_tiocsti` の観測値が警告対象なら、固定の 1 行を `sink` へ待たずに入れる（CORE-5・SEC-1・REPAIR-4・
/// REPAIR-5・#2008）。対象外なら何もせず `None`。キュー満杯でも待たず、結果は起動の可否に使わない。
fn log_legacy_tiocsti_to(
    sink: &crate::stderr_sink::StderrSink,
    state: fandhe_container_core::legacy_tiocsti::LegacyTiocsti,
) -> Option<crate::stderr_sink::EmitOutcome> {
    let line = fandhe_container_core::legacy_tiocsti::warning_line(state)?;
    Some(sink.emit(format!("{line}\n").into_bytes()))
}

/// start の成功後に `dev.tty.legacy_tiocsti` の警告を supervisor のログ（`@supervisor-logs`）へ 1 行残す（#2008）。
///
/// core の出力（fd 2 が AF_UNIX の socket のときだけ届く）は CLI の `start`（stderr が null）では捨てられるため、
/// supervisor が自分で観測して残す。`stderr_sink` の常駐スレッドを作るので、単一スレッド前提の区間が終わった後
/// （`oci_runtime::start` の成功後）にだけ呼ぶ。fd 2 が socket の構成では core の出力と重複するが、出力先が別なので
/// 許容する。restart の再 launch では再出力しない（host のグローバルな値で、初回に記録済みのため）。
/// 結線の検証: `observe` で観測値を差し替えられる（`run_start_until_observing`）。結合試験
/// `tests/start_tiocsti_wiring.rs` が別プロセスで共有 sink へ届くことを照合する（REPAIR-12）。
fn log_legacy_tiocsti(observe: fn() -> fandhe_container_core::legacy_tiocsti::LegacyTiocsti) {
    let _ = log_legacy_tiocsti_to(crate::stderr_sink::stderr(), observe());
}

/// start の成功後に network モードの固定 1 行を `sink` へ待たずに入れる（#1873・NET-6・D8・REPAIR-4）。
///
/// `mode` は `StartDeps::network_log_mode` の固定語彙（host のみ）で、入力値は載せない。`None` なら何もしない。
/// host は分離を緩める指定のため、使われたことを構造化ログに残す（監査ログには書かない。分離違反の試行ではないため）。
fn log_network_mode_to(
    sink: &crate::stderr_sink::StderrSink,
    mode: Option<&'static str>,
) -> Option<crate::stderr_sink::EmitOutcome> {
    let mode = mode?;
    let line = format!(
        "{{\"component\":\"supervisor\",\"event\":\"network_mode\",\"network_mode\":\"{mode}\"}}\n"
    );
    Some(sink.emit(line.into_bytes()))
}

/// 成功報告の後に [`log_network_mode_to`] を共有 sink へ出す（`log_legacy_tiocsti` と同じ位置・同じ制約。
/// 常駐スレッドを作るため、単一スレッド前提の区間が終わった後にだけ呼ぶ）。
fn log_network_mode(mode: Option<&'static str>) {
    let _ = log_network_mode_to(crate::stderr_sink::stderr(), mode);
}

/// launch が評価した監査の網羅(`launchIsolation.auditCoverage`)が縮退していれば、固定の警告 1 行を `sink` へ待たずに入れる
/// (SEC-4・REPAIR-4・REPAIR-5・#2027)。縮退していない・評価の記録が無いときは何もせず `None`。
/// キュー満杯でも待たず、結果は起動の可否に使わない。
fn log_audit_coverage_to(
    sink: &crate::stderr_sink::StderrSink,
    record: Option<&fandhe_container_core::launch_isolation::LaunchIsolationRecord>,
) -> Option<crate::stderr_sink::EmitOutcome> {
    use fandhe_container_core::launch_isolation::RecordedAuditCoverage;
    let RecordedAuditCoverage::Evaluated { coverage, .. } = record?.audit_coverage() else {
        return None;
    };
    let line = coverage.log_line()?;
    Some(sink.emit(format!("{line}\n").into_bytes()))
}

/// 縮退の監査記録(層 `audit_coverage`)を記録先へ書けなかった launch なら、固定の診断行 1 行を `sink` へ待たずに入れる
/// (SEC-4・REPAIR-4・REPAIR-5・#2468)。失敗していない・評価の記録が無いときは何もせず `None`。結果は起動の可否に使わない。
fn log_audit_coverage_record_failed_to(
    sink: &crate::stderr_sink::StderrSink,
    record: Option<&fandhe_container_core::launch_isolation::LaunchIsolationRecord>,
) -> Option<crate::stderr_sink::EmitOutcome> {
    let line = record?.audit_coverage_record().log_line()?;
    Some(sink.emit(format!("{line}\n").into_bytes()))
}

/// start の成功後に、launch が評価した監査の網羅の縮退警告を supervisor のログ(`@supervisor-logs`)へ 1 行残す(#2027)。
///
/// core の launch 中の出力(`emit_diagnostic_line`)は fd 2 が AF_UNIX の socket のときだけ届き、CLI の `start`(stderr が
/// null)では捨てられるため、`legacy_tiocsti` と同じく成功後に supervisor が起動結果の評価値から出し直す。
/// `stderr_sink` の常駐スレッドを作るので、単一スレッド前提の区間が終わった後にだけ呼ぶ。restart の再 launch では
/// 再出力しない(初回に記録済み)。
fn log_audit_coverage(process: &dyn LaunchedProcess) {
    let _ = log_audit_coverage_to(crate::stderr_sink::stderr(), process.launch_isolation());
    // 縮退の行に続けて、その監査記録を書けなかった事実を出す(core が fd 2 へ出す順と同じ。#2468)。
    let _ = log_audit_coverage_record_failed_to(
        crate::stderr_sink::stderr(),
        process.launch_isolation(),
    );
}

/// 回収を確かめられなかったハンドルの保管先（`Drop` は回収しないため、捨てずに保持する。REPAIR-5）。
static STRANDED: Mutex<Vec<Box<dyn LaunchedProcess>>> = Mutex::new(Vec::new());

fn keep_stranded(process: Box<dyn LaunchedProcess>) {
    STRANDED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(process);
}

/// [`terminate_bounded`] の実行スレッドと待ち手の間の受け渡し状態（同じ Mutex で守る）。
enum TerminateSlot {
    /// 実行スレッドの結果待ち。
    Pending,
    /// 実行スレッドの結果（`Err` ならハンドルを返す）。
    Done(Result<(), (ErrorCode, Box<dyn LaunchedProcess>)>),
    /// 待ち手が期限で待ちをやめた（または結果を取り出した）。
    Abandoned,
}

/// 実行スレッドの終了時に [`LateOrphans`] へ通知するガード。
struct LateWorkerGuard(LateOrphans);

impl Drop for LateWorkerGuard {
    fn drop(&mut self) {
        self.0.worker_finished();
    }
}

/// [`terminate_bounded`] の失敗。
enum TerminateFailure {
    /// 期限内に `Err` で戻った。ハンドルは手元にあり再試行できる。
    Returned(Box<dyn LaunchedProcess>),
    /// 期限内に戻らなかった。ハンドルは実行スレッドが持つ（`Err` で戻れば [`STRANDED`] へ入る）。
    Pending,
}

/// `f` を名前付きの別スレッドで走らせる。スレッドを作れなければ、戻る前に呼び出したスレッドで走らせる。
///
/// - 戻り値: スレッドを作れたか。どちらでも `f` は 1 回だけ走る
/// - 作れないときも走らせるのは、プロセス数の上限が続いても回収と記録を済ませるため（SUP-1・CORE-1）
/// - 呼び出したスレッドで走る間は、呼び出し側の期限が効かない。`f` の中の期限だけに頼る
///   （REPAIR-5。残る隙は `docs/design/audit-delivery.md` 7.2 節）
fn spawn_or_run<F: FnOnce() + Send + 'static>(name: &str, f: F) -> bool {
    // 生成に失敗するとクロージャごと捨てられるため、`f` は共有の置き場から取らせる。
    let slot = Arc::new(Mutex::new(Some(f)));
    let run = |slot: &Mutex<Option<F>>| {
        let f = slot.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(f) = f {
            f();
        }
    };
    let worker_slot = Arc::clone(&slot);
    let builder = std::thread::Builder::new().name(name.into());
    let spawned = builder.spawn(move || run(&worker_slot)).is_ok();
    if !spawned {
        run(&slot);
    }
    spawned
}

/// ハンドルの所有権を別スレッドへ渡して `terminate` を呼び、呼び出し境界でも期限を強制する（REPAIR-5）。
///
/// スレッドを作れなければ呼び出したスレッドで `terminate` を呼び、実装が守る `timeout` だけに頼る（[`spawn_or_run`]）。
/// 実装が `timeout` を守らず戻らない場合も、本関数は `timeout` に猶予を足した時点で `Pending` を返す。
/// 回収を確かめられたら回収した pid を返す。`Err` で戻ったハンドルは捨てずに返す（再試行のため）。
/// 実行スレッドは `late` に登録し、待ちを打ち切った後に terminate が成功したら pid を `late` に積む
/// （restart の後始末と同じ仕組み。呼び出し側は [`LateOrphans::wait_settled`] の後に `take_reaped` で受け取る）。
fn terminate_bounded(
    process: Box<dyn LaunchedProcess>,
    timeout: Duration,
    late: &LateOrphans,
) -> Result<NonZeroU32, TerminateFailure> {
    let pid = process.pid();
    // 結果の引き渡しと待ちの放棄を同じ Mutex 配下で決める（期限後に戻ったハンドルを必ず保管先へ移す。CORE-1・REPAIR-5）。
    let shared: Arc<(Mutex<TerminateSlot>, Condvar)> =
        Arc::new((Mutex::new(TerminateSlot::Pending), Condvar::new()));
    let (worker_shared, worker_late) = (Arc::clone(&shared), late.clone());
    late.worker_started();
    let spawned = spawn_or_run("supervisor-terminate", move || {
        // 全経路（panic を含む）で実行の終了を通知する。
        let _finished = LateWorkerGuard(worker_late.clone());
        let result = process.terminate(timeout).map_err(|e| e.code());
        let (lock, cvar) = &*worker_shared;
        let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if matches!(*slot, TerminateSlot::Abandoned) {
            // 受け手は待ちをやめた。`Err` のハンドルは捨てずに保管し、`Ok` は回収済みの pid を残す。
            drop(slot);
            match result {
                Ok(()) => worker_late.push_reaped(pid),
                Err(_) => keep_stranded(process),
            }
            return;
        }
        *slot = TerminateSlot::Done(result.map_err(|code| (code, process)));
        cvar.notify_all();
    });
    if !spawned {
        log_event("terminate_thread_failed", None);
    }
    let deadline = Instant::now().checked_add(timeout.saturating_add(LAUNCHER_REPLY_GRACE));
    let (lock, cvar) = &*shared;
    let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        match std::mem::replace(&mut *slot, TerminateSlot::Abandoned) {
            TerminateSlot::Done(Ok(())) => return Ok(pid),
            TerminateSlot::Done(Err((code, p))) => {
                drop(slot);
                log_event("handle_terminate_failed", Some(code));
                return Err(TerminateFailure::Returned(p));
            }
            other => *slot = other,
        }
        let now = Instant::now();
        let remaining = match deadline {
            Some(d) if d > now => d - now,
            _ => {
                // 同じロックの下で放棄を記す。以後に戻った結果は実行スレッドが保管する。
                *slot = TerminateSlot::Abandoned;
                drop(slot);
                log_event("handle_terminate_timed_out", Some(ErrorCode::Timeout));
                return Err(TerminateFailure::Pending);
            }
        };
        slot = cvar
            .wait_timeout(slot, remaining)
            .unwrap_or_else(PoisonError::into_inner)
            .0;
    }
}

/// [`terminate_bounded`] を、`Err` で戻ったハンドルについて 1 回だけ再試行する。回収できたらその pid。
///
/// 再試行も失敗したハンドルは [`STRANDED`] に保管する（`Drop` で捨てて子を孤児化させない）。
/// 待ちを打ち切った後に成功した回収は、もう 1 回分の期限（`timeout`＋猶予）まで待って pid を返す。
/// 1 回の待ちは `timeout`＋猶予で打ち切るため、全体も有限時間で終わる（REPAIR-5）。
fn terminate_retrying(process: Box<dyn LaunchedProcess>, timeout: Duration) -> Option<NonZeroU32> {
    let pid = process.pid();
    let late = LateOrphans::default();
    let mut process = process;
    for _ in 0..2 {
        match terminate_bounded(process, timeout, &late) {
            Ok(pid) => return Some(pid),
            Err(TerminateFailure::Pending) => {
                // 待ちを打ち切った後に成功した回収も、もう 1 回分の期限まで待って受け取る（Stopped 記録の対象。
                // SUP-1・CORE-2）。それでも戻らなければ確かめられなかった扱い。
                let settled = late.wait_settled(timeout.saturating_add(LAUNCHER_REPLY_GRACE));
                if settled && late.take_reaped().contains(&pid) {
                    log_event("handle_terminated_late", None);
                    return Some(pid);
                }
                return None;
            }
            Err(TerminateFailure::Returned(p)) => process = p,
        }
    }
    keep_stranded(process);
    None
}

fn op_err(e: TraitError) -> OciRuntimeError {
    OciRuntimeError::from_trait_error(LifecycleOp::Start, e)
}

/// 報告 1 行を書いて flush する。
fn write_report(out: &mut dyn Write, report: &StartReport) -> std::io::Result<()> {
    out.write_all(report.encode().as_bytes())?;
    out.flush()
}

/// cgroup だけを消す。失敗はログへ出し、`false` を返す。
fn release_cgroup_logged(deps: &mut dyn StartDeps) -> bool {
    match deps.release_cgroup() {
        Ok(()) => true,
        Err(e) => {
            log_event("cgroup_release_failed", Some(e.code()));
            false
        }
    }
}

/// cgroup を消す。失敗は元のエラーを隠さずにログへ出し、`false` を返す（後始末の成否へ反映する）。
fn release_logged(deps: &mut dyn StartDeps) -> bool {
    match deps.release_cgroup() {
        Ok(()) => match deps.release_network() {
            Ok(()) => true,
            Err(e) => {
                log_event("etc_files_release_failed", Some(e.code()));
                false
            }
        },
        Err(e) => {
            log_event("cgroup_release_failed", Some(e.code()));
            false
        }
    }
}

/// 接続の片付けに人の手が要り得ることと、手順書の場所を知らせる 1 行（固定語彙だけ。NET-1・REPAIR-4・D12）。
/// 終わった後の切り離しの失敗でも出すので、start し直せないコンテナへの対処も含める。
/// plugin の応答では、作成の途中の記録だけが残るときも、`-p` の誤りで何も残らないときも見分けられず出すので、全部を挙げる。
fn network_left_line(code: ErrorCode) -> String {
    format!(
        "{{\"component\":\"supervisor\",\"event\":\"network_attachment_left\",\"code\":\"{}\",\"detail\":\"the network attachment, or records of an unfinished network creation, may remain; if a start with -p failed, first check that each host address exists on this host and each host port is free; then start the container again, or another one on the same network if this one has stopped, or see docs/setup/network-reclaim-recovery.md\"}}",
        code.as_str()
    )
}

/// 前の supervisor が残した、ほかのコンテナの接続を外せなかったことを知らせる 1 行（NET-1・REPAIR-4・D13）。
#[cfg(any(test, all(target_os = "linux", feature = "net-plugin")))]
fn network_orphan_line(code: ErrorCode) -> String {
    format!(
        "{{\"component\":\"supervisor\",\"event\":\"network_orphan_left\",\"code\":\"{}\",\"detail\":\"a network attachment of another container that is no longer running may remain; see docs/setup/network-reclaim-recovery.md\"}}",
        code.as_str()
    )
}

/// 使う者の居ないネットワークの資源を消せたか分からないことを知らせる 1 行（NET-1・REPAIR-4・D13）。
#[cfg(any(test, all(target_os = "linux", feature = "net-plugin")))]
fn network_delete_failed_line(code: ErrorCode) -> String {
    format!(
        "{{\"component\":\"supervisor\",\"event\":\"network_delete_failed\",\"code\":\"{}\",\"detail\":\"an unused network may remain; the next container on it reuses it and deletes it when it ends; see docs/setup/network-reclaim-recovery.md\"}}",
        code.as_str()
    )
}

/// ネットワークの削除を頼んだ結果の計測の 1 行と、失敗ならそれを知らせる 1 行（REPAIR-4）。ほかのメンバーが居て断られたのは
/// 成功に数える。
#[cfg(any(test, all(target_os = "linux", feature = "net-plugin")))]
fn network_deleted_lines(started: Instant, result: Result<(), ErrorCode>) -> String {
    let recorder = OpRecorder::new();
    record_op(&recorder, NETWORK_DELETE_OP, started, result.is_ok());
    let mut lines = metrics_line("network_delete_metrics", &recorder);
    if let Err(code) = result {
        lines += &(network_delete_failed_line(code) + "\n");
    }
    lines
}

/// [`network_deleted_lines`] を出す（単一スレッドの区間では呼ばない）。終了コードと記録は変えない。
#[cfg(all(target_os = "linux", feature = "net-plugin"))]
fn tell_network_deleted(started: Instant, result: Result<(), ErrorCode>) {
    let lines = network_deleted_lines(started, result);
    let _ = crate::stderr_sink::stderr().emit(lines.into_bytes());
}

/// 切り離しを試していないことを知らせる 1 行。切り離しが断られた [`network_left_line`] とは対処が違うので分ける（REPAIR-4・D12）。
const NETWORK_DETACH_SKIPPED_LINE: &str = concat!(
    r#"{"component":"supervisor","event":"network_detach_skipped","detail":"the network was not detached because the container may still be running; check its state, or see docs/setup/network-reclaim-recovery.md"}"#,
    "\n"
);

/// `safe`（プロセスも並行する start も居ないと確かめた）なら接続を外す。外せず残り得るなら 1 行残して `false`。
/// 接続を持たない構成では何もせず `true`。
fn detach_logged(deps: &mut dyn StartDeps, mode: NetworkAttachMode, safe: bool) -> bool {
    match mode {
        NetworkAttachMode::None => return true,
        NetworkAttachMode::Plugin => {}
    }
    if !safe {
        let _ = crate::stderr_sink::stderr().emit(NETWORK_DETACH_SKIPPED_LINE.into());
        return false;
    }
    deps.detach_network()
        .inspect_err(|e| tell_network_left(e.code()))
        .is_ok()
}

/// 接続が残り得ることを 1 行出す（単一スレッドの区間では呼ばない）。
fn tell_network_left(code: ErrorCode) {
    let line = network_left_line(code) + "\n";
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
}

/// 最後の終了の後に接続を外す（NET-1・D13）。`Stopped` の記録の後に呼び、結果は終了コードに含めない。
///
/// - `gone`: プロセスの回収を確かめた。`false` なら外さずに 1 行残す（SEC-1）
/// - 期限: `limit`。外せない・戻らないときは 1 行残して戻る。印から次の start が回収する（REPAIR-5）
fn detach_after_exit(detach: DetachNetwork, gone: bool, limit: Duration) {
    if !gone {
        let _ = crate::stderr_sink::stderr().emit(NETWORK_DETACH_SKIPPED_LINE.into());
        return;
    }
    let started = Instant::now();
    let detached = run_or_tell_left(
        "supervisor-net-detach",
        limit,
        NetworkAttachMode::Plugin,
        move || {
            detach()
                .inspect_err(|e| tell_network_left(e.code()))
                .is_ok()
        },
    );
    let recorder = OpRecorder::new();
    record_op(&recorder, EXIT_DETACH_OP, started, detached == Ok(true));
    let line = metrics_line("network_detach_metrics", &recorder);
    let _ = crate::stderr_sink::stderr().emit(line.into_bytes());
}

/// 切り離し 1 回が最悪かける約 31 秒（往復 10 秒・終了の待ち 9.5 秒・監査の 11.45 秒）に余裕を足した上限（REPAIR-5・D15）。
const NETWORK_DETACH_LIMIT: Duration = Duration::from_secs(35);

/// 切り離しを含み得る後始末の枠。切り離しを除いた上限 `rest` に、接続を持つ構成なら [`NETWORK_DETACH_LIMIT`] を足す（REPAIR-5）。
fn with_detach_limit(rest: Duration, mode: NetworkAttachMode) -> Duration {
    match mode {
        NetworkAttachMode::None => rest,
        NetworkAttachMode::Plugin => rest.saturating_add(NETWORK_DETACH_LIMIT),
    }
}

/// launch の前の巻き戻し（切り離し・生成ファイルの削除・予約の解放・cgroup の削除）の枠（REPAIR-5・D15）。
fn discard_claim_limit(timeouts: &StartTimeouts, mode: NetworkAttachMode) -> Duration {
    with_detach_limit(crate::start_contract::result_deadline(timeouts), mode)
}

/// [`run_within`] に、確かめられなかったときの知らせを足す。`mode` が接続を持つ構成なら、切り離しが済んだか分からないので
/// 残り得ることを 1 行出す。済んでいて `f` の後半で止まったときも出る。
fn run_or_tell_left<F>(
    name: &str,
    limit: Duration,
    mode: NetworkAttachMode,
    f: F,
) -> Result<bool, ErrorCode>
where
    F: FnOnce() -> bool + Send + 'static,
{
    run_within(name, limit, f).inspect_err(|code| match mode {
        NetworkAttachMode::None => {}
        NetworkAttachMode::Plugin => tell_network_left(*code),
    })
}

/// 期限までに起動の結果が出なかったときの報告の message。
pub const DEADLINE_EXCEEDED_MESSAGE: &str = "start did not finish within the result deadline; the container stays reserved until cleanup ends";

/// 期限超過の報告を書くために、結果待ちを `result_deadline` より手前で打ち切る幅（報告の書き込みに残す時間）。
pub const REPORT_RESERVE: Duration = Duration::from_secs(1);

/// 起動の計測に使う操作名（`OpRecorder`。REPAIR-4）。
pub const START_OP: &str = "supervisor.start";

/// 最後の終了での切り離しの計測に使う操作名（REPAIR-4・NET-1）。
const EXIT_DETACH_OP: &str = "supervisor.network_detach";

/// 切り離しの後にネットワークの削除を頼んだ計測に使う操作名（REPAIR-4・NET-1）。
#[cfg(any(test, all(target_os = "linux", feature = "net-plugin")))]
const NETWORK_DELETE_OP: &str = "supervisor.network_delete";

/// 手順 3〜9（報告まで）と、報告の後の後始末。成功なら `Running`、失敗なら終了コード。
///
/// 準備（手順 3〜7）は作業スレッドで行い、本関数は `deadline` から [`REPORT_RESERVE`] を引いた時点まで結果を
/// 待つ。準備が済んだら作業スレッドの終了を確かめ、入口スレッドが手順 8（`oci_runtime::start`）を直接行う
/// （本番 launcher は単一スレッドの呼び出しを要求するため。モジュール doc「手順 8 を入口スレッドで行う理由」）。
/// 報告（`out` への 1 行）は期限までに必ず 1 回書き、失敗後の後始末（予約・cgroup の解放・terminate）は報告の後に
/// 行う（REPAIR-5。core の API を変えずに起動処理全体へ期限を課す）。
/// - 期限内に成功: `OK <pid>` を報告して `Ok(Running)`（報告の書き込みに失敗しても監視は続ける）。
/// - 期限内に失敗: そのエラーを報告してから後始末する。後始末を確かめられなければ終了コードは `Internal`。
/// - 準備の期限超過、または手順 8 の見込み（[`launch_step_budget`]）が残らない: `TIMEOUT`
///   （[`DEADLINE_EXCEEDED_MESSAGE`]。ERR-3。#3557）を報告する。launch はしない。作業スレッドが後から準備を終えたら、
///   作った cgroup を消す（`result_deadline` の長さまで待つ。それでも戻らなければ待つのをやめる）。終了コードは
///   後始末を確かめられれば `Timeout`、確かめられない・作業スレッドを放棄したときは `Internal`。
///
/// 計測行（`start_metrics`）の区間は手順 3〜8 の 1 回の呼び出しに限る。手順 3 より前の入口の失敗（0a〜2c。
/// 2b・2c の期限超過を含む）は本関数を通らず、計測行を出さない。入口全体の件数は呼び出し側の計測（CLI の
/// `start`・CRI の `cri.start_container`）と報告行のコードが担い、別の操作名は足さない（#3572。理由は
/// `docs/design/rootless-network.md`）。
///
/// 起動の成否とレイテンシは `recorder` の [`START_OP`] に記録し（準備と手順 8 を合わせた時間）、本関数の最後に
/// 構造化ログ 1 行（[`start_metrics_line`]）で出す。
pub fn run_start(
    deps: Box<dyn StartDeps + Send>,
    store: &Arc<dyn StateStore>,
    recorder: &Arc<OpRecorder>,
    req: &StartRequest,
    timeouts: &StartTimeouts,
    out: &mut dyn Write,
) -> Result<Running, NonZeroU8> {
    let deadline = Instant::now().checked_add(crate::start_contract::result_deadline(timeouts));
    run_start_until(deps, store, recorder, req, timeouts, deadline, out)
}

/// [`run_start`] の全体の期限を呼び出し側が渡す版（bin の入口は同じ期限で報告の書き込みも切り詰める）。
pub fn run_start_until(
    deps: Box<dyn StartDeps + Send>,
    store: &Arc<dyn StateStore>,
    recorder: &Arc<OpRecorder>,
    req: &StartRequest,
    timeouts: &StartTimeouts,
    deadline: Option<Instant>,
    out: &mut dyn Write,
) -> Result<Running, NonZeroU8> {
    run_start_until_observing(
        deps,
        store,
        recorder,
        req,
        timeouts,
        deadline,
        out,
        fandhe_container_core::legacy_tiocsti::read_host,
    )
}

/// [`run_start_until`] の `dev.tty.legacy_tiocsti` の観測を差し替えられる版（試験用の継ぎ目。#2008・REPAIR-12）。
///
/// 本番は [`run_start_until`] 経由で `read_host` を渡す。起動成功の経路から共有の `stderr_sink` へ警告が届く
/// 結線を、host の sysctl に依らず結合試験で確かめるために公開する。
#[doc(hidden)]
// 理由: `run_start_until` と同じ deps・store・recorder・req・timeouts・各 sink に read_host を足した入力で、
// 結合試験が個別に差し替えるため束ねる型を作らず引数のまま渡す。
#[allow(clippy::too_many_arguments)]
pub fn run_start_until_observing(
    deps: Box<dyn StartDeps + Send>,
    store: &Arc<dyn StateStore>,
    recorder: &Arc<OpRecorder>,
    req: &StartRequest,
    timeouts: &StartTimeouts,
    deadline: Option<Instant>,
    out: &mut dyn Write,
    observe: fn() -> fandhe_container_core::legacy_tiocsti::LegacyTiocsti,
) -> Result<Running, NonZeroU8> {
    let result = start_reporting(deps, store, recorder, req, timeouts, deadline, out, observe);
    // 満杯・書き込み失敗でも処理は止めない（ログの欠落は許す）。手順 8 の後なので常駐スレッドを作ってよい。
    let _ = crate::stderr_sink::stderr().emit(start_metrics_line(recorder).into_bytes());
    result
}

/// 手順 8 の前に、期限内に手順 8 の見込み（[`launch_step_budget`]）が残っているか。
///
/// 残り時間は `deadline − REPORT_RESERVE`（報告の書き込みに残す幅）まで。見込みは手順 8 の予算に、launch の前の
/// スレッドの消滅の待ち（[`SETTLE_LIMIT`]）を加えたもの。期限が無ければ（加算があふれる巨大な
/// 上限）常に残っているとみなす。
fn has_launch_budget(deadline: Option<Instant>, timeouts: &StartTimeouts) -> bool {
    let Some(deadline) = deadline else {
        return true;
    };
    let limit = deadline.checked_sub(REPORT_RESERVE).unwrap_or(deadline);
    // launch の前にスレッドの消滅を最大 SETTLE_LIMIT まで待つため、その分も見込みに含める。
    Instant::now()
        .checked_add(launch_step_budget(timeouts))
        .and_then(|t| t.checked_add(SETTLE_LIMIT))
        .is_some_and(|end| end <= limit)
}

/// [`StartDeps::attach_network`] へ渡す期限。後に残る launch の見込み（[`has_launch_budget`] と同じ内訳）を先に取り分ける（REPAIR-5・D15）。
///
/// 期限を守るのは deps の実装で、start は接続を途中で打ち切らない。守らずに遅れて戻った接続は、launch せずに外す。
/// 期限を決められなければ「今」を返す（守る実装なら、接続を始めずに `TIMEOUT` を返す）。
fn attach_deadline(deadline: Option<Instant>, timeouts: &StartTimeouts) -> Instant {
    let reserved = launch_step_budget(timeouts)
        .saturating_add(SETTLE_LIMIT)
        .saturating_add(REPORT_RESERVE);
    deadline
        .and_then(|d| d.checked_sub(reserved))
        .unwrap_or_else(Instant::now)
}

/// 準備の結果から手順 8 を行う（入口スレッドで呼ぶ。作業スレッドは終了済み）。
fn launch_after_prepare(
    outcome: PrepareOutcome,
    worker_exited: bool,
    store: &Arc<dyn StateStore>,
    recorder: &Arc<OpRecorder>,
    timeouts: &StartTimeouts,
    deadline: Option<Instant>,
) -> Attempt {
    let prepared = match outcome {
        PrepareOutcome::Failed { error, cleanup } => return Attempt::Failed { error, cleanup },
        PrepareOutcome::Ready(p) => p,
    };
    if !worker_exited {
        // 作業スレッドが異常終了した。launch の前提（単一スレッド）を確かめられないため進まない。
        return Attempt::Failed {
            error: op_err(TraitError::new(
                ErrorCode::Internal,
                "the start worker terminated abnormally",
            )),
            // 予約を持つ claim を落とすと pid なしの Running が残り、cgroup だけ消えて回復が cgroup を失う。
            // 報告の後に予約を戻してから cgroup を消す（戻せなければ cgroup を残す。CORE-2）。
            cleanup: discard_prepared(prepared),
        };
    }
    if !has_launch_budget(deadline, timeouts) {
        // 期限内に終わらない launch を始めない（子を作ってから期限を超えない。REPAIR-5）。
        log_event("start_launch_skipped", Some(ErrorCode::Timeout));
        let cleanup = discard_prepared(prepared);
        return Attempt::Failed {
            error: OciRuntimeError::new(
                LifecycleOp::Start,
                ErrorCode::Timeout,
                DEADLINE_EXCEEDED_MESSAGE,
            ),
            cleanup,
        };
    }
    if prepared.launcher.launch_mode() == LaunchMode::SelfBounded {
        // 手順 2b・2c のスレッドも `join` の後に残り得るので、作業スレッドだけでなく全部を待つ。
        // 戻り値は見ない: 残っていれば launcher が副作用なしで拒否する（CORE-5・SEC-1）。
        let _ = wait_single_threaded(SETTLE_LIMIT);
    }
    launch_prepared(prepared, store, recorder, timeouts, deadline)
}

/// 起動の計測を [`START_OP`] に記録する（準備の開始から手順 8 の終わりまで）。
fn record_start(recorder: &OpRecorder, started: Instant, success: bool) {
    record_op(recorder, START_OP, started, success);
}

/// `started` からの所要時間と成否を `op` に記録する（REPAIR-4）。
fn record_op(recorder: &OpRecorder, op: &str, started: Instant, success: bool) {
    let outcome = if success {
        OpOutcome::Success
    } else {
        OpOutcome::Failure
    };
    if let Ok(name) = OpName::new(op) {
        let _ = recorder.record(&name, outcome, started.elapsed());
    }
}

/// 中断された start の回復結果の op 名（REPAIR-4・#4780。固定語彙だけ。パス・errno・pid・ID は載せない）。`None` は回復の失敗。
pub(crate) fn start_recovery_op(evidence: Option<NoProcessEvidence>) -> &'static str {
    match evidence {
        None => "supervisor.start_recovery.failed",
        Some(NoProcessEvidence::LaunchLedger) => "supervisor.start_recovery.launch_ledger",
        Some(NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::AlreadyAbsent)) => {
            "supervisor.start_recovery.already_absent"
        }
        Some(NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::WasEmpty)) => {
            "supervisor.start_recovery.was_empty"
        }
        Some(NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::Killed)) => {
            "supervisor.start_recovery.killed"
        }
        // 未知の根拠（`non_exhaustive`）は内訳を持たない扱いにする。
        Some(_) => "supervisor.start_recovery.unreported",
    }
}

/// 回復の結果を `start_recovery_op` の名前で記録する（所要時間は数えないため 0）。
fn record_recovery(recorder: &OpRecorder, evidence: Option<&NoProcessEvidence>) {
    let outcome = if evidence.is_some() {
        OpOutcome::Success
    } else {
        OpOutcome::Failure
    };
    if let Ok(name) = OpName::new(start_recovery_op(evidence.copied())) {
        let _ = recorder.record(&name, outcome, Duration::ZERO);
    }
}

/// [`run_start_until`] の本体（計測ログの出力を除く）。
// 理由: 入口 `run_start_until` が受けた値を分解せずそのまま渡す本体で、束ねる型を作ると
// 呼び出し側の組み立てコードが増えるだけのため引数のまま渡す。
#[allow(clippy::too_many_arguments)]
fn start_reporting(
    deps: Box<dyn StartDeps + Send>,
    store: &Arc<dyn StateStore>,
    recorder: &Arc<OpRecorder>,
    req: &StartRequest,
    timeouts: &StartTimeouts,
    deadline: Option<Instant>,
    out: &mut dyn Write,
    observe: fn() -> fandhe_container_core::legacy_tiocsti::LegacyTiocsti,
) -> Result<Running, NonZeroU8> {
    let started = Instant::now();
    let attach_mode = deps.network_attach_mode();
    let attach = (attach_mode, attach_deadline(deadline, timeouts));
    let worker = match StartWorker::spawn(deps, store, recorder, req, *timeouts, attach) {
        Ok(w) => w,
        Err(e) => {
            let err = op_err(e);
            record_start(recorder, started, false);
            report(out, &StartReport::failed(&err));
            return Err(err.exit_code());
        }
    };
    let wait_until = deadline.map(|d| d.checked_sub(REPORT_RESERVE).unwrap_or(d));
    if let Some((deps, outcome)) = worker.wait_until(wait_until) {
        // 成功後の構造化ログに使う network モード（deps は後始末へ移るため先に取る。#1873・D8）。
        let net_mode = deps.network_log_mode();
        // 作業スレッドは結果を渡した直後に終わる。launch の前に終了を確かめる（単一スレッドの要求。CORE-1）。
        let worker_exited = worker.join();
        let attempt =
            launch_after_prepare(outcome, worker_exited, store, recorder, timeouts, deadline);
        // Started 以外はここで確定する。Started はハブへの引き渡しまで含めた最終結果で記録する（二重計上しない。REPAIR-4）。
        if !matches!(attempt, Attempt::Started(_)) {
            record_start(recorder, started, false);
        }
        return match attempt {
            #[cfg(target_os = "linux")]
            Attempt::IoFailed { error, running } => {
                log_event("attach_io_failed", Some(error.code()));
                let error = op_err(error);
                report(out, &StartReport::failed(&error));
                deps.flush_deferred_logs();
                Err(reclaim_launched(
                    running,
                    deps,
                    store,
                    req.id(),
                    timeouts,
                    attach_mode,
                    &error,
                ))
            }
            Attempt::Started(running) => {
                // 応答ハブの開始を成功報告の前に済ませる（報告の後に失敗すると、CLI へ成功を返したコンテナを
                // 回収して非 0 で終えることになるため。失敗なら回収して ERR を報告する。ERR-1・ERR-2・SEC-4）。
                #[cfg(target_os = "linux")]
                let (running, deps) = match attach_seccomp_before_report(
                    running,
                    deps,
                    store,
                    req.id(),
                    timeouts,
                    attach_mode,
                    out,
                ) {
                    Ok(r) => r,
                    Err(code) => {
                        record_start(recorder, started, false);
                        return Err(code);
                    }
                };
                let (mut running, mut deps) = (running, deps);
                match attach_mode {
                    NetworkAttachMode::None => {}
                    NetworkAttachMode::Plugin => running.network = Some(deps.hand_over_network()),
                }
                record_start(recorder, started, true);
                report(
                    out,
                    &StartReport::Started {
                        pid: running.process.pid(),
                    },
                );
                // 以後のログの書き込みで監視への移行を止めない（SUP-1・#5739）。
                crate::stderr_sink::hold_stderr_without_worker();
                log_legacy_tiocsti(observe);
                log_network_mode(net_mode);
                log_audit_coverage(running.process.as_ref());
                // 単一スレッドの区間で積んだログは報告の後に出す（#1940）。
                deps.flush_deferred_logs();
                Ok(running)
            }
            Attempt::Failed { error, cleanup } => {
                report(out, &StartReport::failed(&error));
                deps.flush_deferred_logs();
                if cleanup_after_report(deps, store, req.id(), timeouts, attach_mode, cleanup) {
                    Err(error.exit_code())
                } else {
                    Err(exit_code_for(ErrorCode::Internal))
                }
            }
        };
    }
    // 準備の期限超過: 先に報告し、作業スレッドの結果を有限の期限まで待ってから後始末する。launch はしない。
    let overdue = OciRuntimeError::new(
        LifecycleOp::Start,
        ErrorCode::Timeout,
        DEADLINE_EXCEEDED_MESSAGE,
    );
    log_event("start_deadline_exceeded", Some(ErrorCode::Timeout));
    record_start(recorder, started, false);
    report(out, &StartReport::failed(&overdue));
    let late_until = Instant::now().checked_add(crate::start_contract::result_deadline(timeouts));
    match worker.wait_or_abandon(late_until) {
        Some((deps, outcome)) => {
            // 報告は TIMEOUT のまま、後始末を確かめられなければ終了コードだけ INTERNAL にする（#3557）。
            if abandoned_cleanup(deps, store, req.id(), timeouts, attach_mode, outcome) {
                return Err(exit_code_for(ErrorCode::Timeout));
            }
        }
        None => {
            // 作業スレッドがまだ戻らない（放棄は待ちの打ち切りと同じロックの下で記した）。以後に戻った結果は
            // 作業スレッドが後始末する（プロセスの終了まで）。
            log_event("start_worker_abandoned", Some(ErrorCode::Timeout));
            match attach_mode {
                NetworkAttachMode::None => {}
                NetworkAttachMode::Plugin => tell_network_left(ErrorCode::Timeout),
            }
        }
    }
    Err(exit_code_for(ErrorCode::Internal))
}

/// 成功報告の前に seccomp の応答ハブへ初回の listener を渡す。ハブが無い・渡し済みなら何もしない。
/// 渡せなければ ERR 行を先に書いてから（回収の待ちで CLI が報告を取り逃さないため）起動したプロセスを回収して
/// `Stopped` を記録し、終了コードを返す（fail-closed）。
#[cfg(target_os = "linux")]
fn attach_seccomp_before_report(
    running: Running,
    deps: Box<dyn StartDeps + Send>,
    store: &Arc<dyn StateStore>,
    id: &ContainerId,
    timeouts: &StartTimeouts,
    attach_mode: NetworkAttachMode,
    out: &mut dyn Write,
) -> Result<(Running, Box<dyn StartDeps + Send>), NonZeroU8> {
    let Some(hub) = running.seccomp.clone() else {
        return Ok((running, deps));
    };
    if hub.is_attached() {
        return Ok((running, deps));
    }
    let attached = match running.process.take_seccomp_listener() {
        Some(listener) => hub.attach(listener),
        None => Err(TraitError::new(
            ErrorCode::Internal,
            "the seccomp listener was not delivered",
        )),
    };
    let Err(e) = attached else {
        return Ok((running, deps));
    };
    log_event("seccomp_notify_failed", Some(e.code()));
    let error = op_err(e);
    report(out, &StartReport::failed(&error));
    // 失敗の早期 return でも積んだログを捨てない。
    deps.flush_deferred_logs();
    Err(reclaim_launched(
        running,
        deps,
        store,
        id,
        timeouts,
        attach_mode,
        &error,
    ))
}

/// launch の後に失敗した start のプロセスを回収して `Stopped` を記録し、終了コードを返す（報告の後に呼ぶ）。
///
/// 接続は、回収を確かめた後・`Stopped` を記録する前に外す。記録した後だと、作り直された同じ ID の接続を外し得る（SEC-1・D12）。
/// 切り離しが上限までに戻らないときも、まだ動いていて同じことが起き得るので記録しない（REPAIR-5）。
#[cfg(target_os = "linux")]
fn reclaim_launched(
    running: Running,
    mut deps: Box<dyn StartDeps + Send>,
    store: &Arc<dyn StateStore>,
    id: &ContainerId,
    timeouts: &StartTimeouts,
    attach_mode: NetworkAttachMode,
    error: &OciRuntimeError,
) -> NonZeroU8 {
    let Running {
        process,
        instance,
        kill_all_on_init_exit,
        placement,
        ..
    } = running;
    let (disposed, kill_ok) = kill_after_dispose(
        dispose(Some(process), None, timeouts),
        kill_all_on_init_exit,
        id,
        placement.as_ref(),
    );
    let safe = disposed.0 && kill_ok;
    let detached = match attach_mode {
        NetworkAttachMode::None => Ok(true),
        NetworkAttachMode::Plugin => run_or_tell_left(
            "supervisor-net-detach",
            NETWORK_DETACH_LIMIT,
            attach_mode,
            move || detach_logged(deps.as_mut(), attach_mode, safe),
        ),
    };
    let Ok(detached) = detached else {
        return exit_code_for(ErrorCode::Internal);
    };
    let code = finish_disposed(
        store,
        id,
        instance,
        disposed,
        killed_code(kill_ok && detached, error.exit_code().get()),
    );
    NonZeroU8::new(code).unwrap_or_else(|| exit_code_for(ErrorCode::Internal))
}

/// 報告 1 行を書く（失敗はログに出すだけで、監視・後始末は続ける）。
fn report(out: &mut dyn Write, report: &StartReport) {
    if write_report(out, report).is_err() {
        log_event("report_failed", None);
    }
}

/// 起動の計測結果の構造化ログ 1 行（JSON。キーは英語・値は検証済みの操作名と数値のみ。REPAIR-4）。
///
/// `{"component":"supervisor","event":"start_metrics","ops":[{"op":"supervisor.start","success":1,"failure":0,
/// "p95_us":120,"max_us":150}],"dropped_records":0}` の形（標本が無ければ `p95_us`・`max_us` は `null`）。
pub fn start_metrics_line(recorder: &OpRecorder) -> String {
    metrics_line("start_metrics", recorder)
}

/// [`start_metrics_line`] の形で、`event` の名前だけを変えた 1 行（`event` は固定語彙）。
pub(crate) fn metrics_line(event: &str, recorder: &OpRecorder) -> String {
    let ops: Vec<String> = recorder
        .snapshot()
        .iter()
        .map(|op| {
            let (p95, max) = op
                .latency()
                .map_or(("null".to_owned(), "null".to_owned()), |l| {
                    (
                        l.p95().as_micros().to_string(),
                        l.max().as_micros().to_string(),
                    )
                });
            format!(
                "{{\"op\":\"{}\",\"success\":{},\"failure\":{},\"p95_us\":{p95},\"max_us\":{max}}}",
                op.name().as_str(),
                op.success(),
                op.failure()
            )
        })
        .collect();
    format!(
        "{{\"component\":\"supervisor\",\"event\":\"{event}\",\"ops\":[{}],\"dropped_records\":{}}}\n",
        ops.join(","),
        recorder.dropped_records()
    )
}

/// 手順 8 まで行った起動の結果（報告の材料と、報告の後の後始末に要るもの）。
enum Attempt {
    Started(Running),
    /// launch は成功したが、期待した入出力（tty の master・stdin の書き込み端）が届かなかった。報告の前に ERR を書いて
    /// 起動したプロセスを回収する（`attach_seccomp_before_report` と同じ。D8 の fail-closed。#4074）。
    #[cfg(target_os = "linux")]
    IoFailed {
        error: TraitError,
        running: Running,
    },
    Failed {
        error: OciRuntimeError,
        cleanup: Cleanup,
    },
}

/// 報告の後に行う後始末の種類。
enum Cleanup {
    /// cgroup の準備より前の失敗（後始末なし）。
    Nothing,
    /// cgroup の準備・監査 sink・launcher の構築の失敗、または launch しなかった場合（作った cgroup を消す）。
    ReleaseCgroup,
    /// `start` が失敗（Timeout を含む。予約が残れば Created へ戻し、予約の解放と core のワーカー完了を確かめ、
    /// 未回収のハンドルを terminate してから cgroup を消す）。
    ///
    /// 第 3 要素は期限で打ち切った状態 I/O の完了待ちと、遅れて成功した記録の受け渡し口。遅れた Running・pid ありの
    /// 記録は、子の回収を確かめてから照合して Created へ戻す（CORE-2・REPAIR-5）。第 4 要素は
    /// [`ClaimedStart::shared_pid_cgroup`]（[`release_after_failure`]）。第 5 要素は netns の接続の状態。
    AfterFailure(
        Arc<dyn ProcessLauncher>,
        Vec<Box<dyn LaunchedProcess>>,
        Arc<LateWrites>,
        Option<CgroupPlacement>,
        FailedAttachment,
    ),
    /// launch しなかった準備済みの起動権の予約を、報告の後に Created へ戻す（`StateStore` の更新は報告を
    /// 止め得るため報告の前に行わない。REPAIR-5）。戻せたら cgroup を消し、戻せなければ消さない。
    DiscardClaim(Claim),
}

/// 起動権の予約。netns を network plugin から受け取る構成だけが `Netns`（NET-1・D12）。
enum Claim {
    Plain(Box<ClaimedStart>),
    Netns(Box<ClaimedNetnsStart>),
}

impl Claim {
    /// 予約を Created へ戻す。`Netns` は接続を外した後に呼ぶ。
    fn release(self, store: &dyn StateStore) -> Result<(), OciRuntimeError> {
        match self {
            Self::Plain(c) => c.release(store),
            Self::Netns(c) => c.release(store),
        }
    }
}

/// launch の失敗の後に残る接続（`NetnsLaunchFailure::claim` の有無に対応する。NET-1・D12）。
enum FailedAttachment {
    /// 接続していない。
    None,
    /// 接続済み。プロセスは無く、予約を握っている（その場で外せる）。
    Held(Box<ClaimedNetnsStart>),
    /// 接続済み。プロセスが残り得て、予約も手元に無い（回復して起動権を取り直してから外す）。
    Lost,
}

/// 手順 8（`oci_runtime::start`）に要るもの。準備（手順 3〜7）の成功の結果。
struct Prepared {
    /// 内側の launcher（restart の再 launch が同じものを使う。起動の経路を 2 つにしない。SUP-3）。
    inner: Arc<dyn ProcessLauncher>,
    /// `LaunchSpec` を捕捉する包み（restart の再 launch が start で検証済みの spec を再利用する）。
    capturing: Arc<SpecCapturingLauncher>,
    /// `start` へ渡す launcher（`capturing` を trait object にしたもの）。
    launcher: Arc<dyn ProcessLauncher>,
    /// コンテナ出力の捕捉ハブ。
    logs: Option<Arc<CaptureHub>>,
    /// seccomp の通知への応答ハブ。
    seccomp: Option<Arc<SeccompNotifyHub>>,
    /// 再 launch を単一スレッドで成り立たせる（本番のみ。#2043）。
    single_thread_relaunch: bool,
    /// `--stdin` の指定があるか（入出力の振り分けで stdin の書き込み端の到達を期待する。#4074）。
    stdin_expected: bool,
    /// 起動権の予約済みの状態（bundle の検証・所有ロック・予約の更新は作業スレッドで済ませてある。#1819）。
    claimed: Claim,
}

/// 作業スレッドで行った準備（手順 3〜7）の結果。
enum PrepareOutcome {
    /// 準備が済んだ。入口スレッドが手順 8 を行う。
    Ready(Prepared),
    Failed {
        error: OciRuntimeError,
        cleanup: Cleanup,
    },
}

/// 作業スレッドが入口へ渡す結果（`deps` は後始末のために返す）。
type Finished = (Box<dyn StartDeps + Send>, PrepareOutcome);

/// 作業スレッドと入口の間の受け渡し状態（同じ Mutex で守る）。
enum WorkerSlot {
    Pending,
    Done(Box<dyn StartDeps + Send>, PrepareOutcome),
    /// 入口が結果を取り出した、または待つのをやめた（以後の結果は作業スレッドが後始末する）。
    Abandoned,
}

/// 準備（手順 3〜7）を行う作業スレッド。
struct StartWorker {
    shared: Arc<(Mutex<WorkerSlot>, Condvar)>,
    handle: std::thread::JoinHandle<()>,
}

/// 作業スレッドのスレッド名。
const START_WORKER_NAME: &str = "supervisor-start";

impl StartWorker {
    fn spawn(
        deps: Box<dyn StartDeps + Send>,
        store: &Arc<dyn StateStore>,
        recorder: &Arc<OpRecorder>,
        req: &StartRequest,
        timeouts: StartTimeouts,
        attach: (NetworkAttachMode, Instant),
    ) -> Result<Self, TraitError> {
        let shared = Arc::new((Mutex::new(WorkerSlot::Pending), Condvar::new()));
        let worker_shared = Arc::clone(&shared);
        let (store, recorder, req) = (Arc::clone(store), Arc::clone(recorder), req.clone());
        // 準備は作業スレッドが行い、入口は Condvar で待つだけでロックを持たない。手順 8 は作業スレッドの終了後に
        // 入口スレッドが行う（単一スレッドの要求。core の launch の別スレッド実行は CallerBounded の launcher だけ）。
        let handle = std::thread::Builder::new()
            .name(START_WORKER_NAME.into())
            .spawn(move || {
                let mut deps = deps;
                let outcome =
                    prepare_start(deps.as_mut(), &store, &recorder, &req, &timeouts, attach);
                let (lock, cvar) = &*worker_shared;
                let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
                if matches!(*slot, WorkerSlot::Abandoned) {
                    drop(slot);
                    abandoned_cleanup(deps, &store, req.id(), &timeouts, attach.0, outcome);
                    return;
                }
                *slot = WorkerSlot::Done(deps, outcome);
                cvar.notify_all();
            })
            .map_err(|_| {
                TraitError::new(ErrorCode::Internal, "failed to spawn the start worker")
            })?;
        Ok(Self { shared, handle })
    }

    /// 作業スレッドの終了を待つ。結果を渡した直後に終わるため待ちは短い。返り値は正常に終わったか（panic なら `false`）。
    fn join(self) -> bool {
        self.handle.join().is_ok()
    }

    /// `until` まで結果を待ち、出ていれば取り出す（`None` は無期限）。
    fn wait_until(&self, until: Option<Instant>) -> Option<Finished> {
        let (lock, cvar) = &*self.shared;
        let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if matches!(*slot, WorkerSlot::Done { .. }) {
                // 取り出した後は Abandoned にして二重に取り出さない。
                return match std::mem::replace(&mut *slot, WorkerSlot::Abandoned) {
                    WorkerSlot::Done(deps, outcome) => Some((deps, outcome)),
                    _ => None,
                };
            }
            let wait = match until {
                Some(u) => match u.checked_duration_since(Instant::now()) {
                    Some(r) if !r.is_zero() => r,
                    _ => return None,
                },
                None => Duration::from_secs(3600),
            };
            slot = cvar
                .wait_timeout(slot, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// [`Self::wait_until`] と同じだが、期限までに結果が出なければ同じロックの下で放棄を記して `None` を返す
    /// （打ち切りと放棄の間に格納された結果を捨てない。以後の結果は作業スレッドが後始末する）。
    fn wait_or_abandon(&self, until: Option<Instant>) -> Option<Finished> {
        let (lock, cvar) = &*self.shared;
        let mut slot = lock.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if matches!(*slot, WorkerSlot::Done { .. }) {
                return match std::mem::replace(&mut *slot, WorkerSlot::Abandoned) {
                    WorkerSlot::Done(deps, outcome) => Some((deps, outcome)),
                    _ => None,
                };
            }
            let wait = match until {
                Some(u) => match u.checked_duration_since(Instant::now()) {
                    Some(r) if !r.is_zero() => r,
                    _ => {
                        *slot = WorkerSlot::Abandoned;
                        return None;
                    }
                },
                None => Duration::from_secs(3600),
            };
            slot = cvar
                .wait_timeout(slot, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

/// launch しない準備済みの結果を捨てる後始末へ変える（I/O はしない）。予約の解放は報告の後に
/// [`cleanup_after_report`] が行い、戻せたら cgroup を消す。戻せなければ cgroup を消さない（予約が Running・pid
/// なしで残るため `recover_interrupted_start` での回復を待つ。CORE-2・REPAIR-5）。
fn discard_prepared(prepared: Prepared) -> Cleanup {
    Cleanup::DiscardClaim(prepared.claimed)
}

/// 入口が待つのをやめた後に作業スレッドが戻ったとき（または期限超過の報告の後に結果が出たとき）の後始末。
///
/// launch はしない。準備が済んだ結果（`Ready`）は作った cgroup を消し、失敗の結果はその後始末を行う
/// （best effort。プロセスの終了までに終われば行う）。戻り値は後始末を確かめられたか（期限超過経路の終了コードの
/// 決定に使う。#3557）。
/// 報告の後に積んだ遅延ログ（`pasta_verify` の拒否行など）を先に出す。`deps` はここで消費されるため、
/// 期限超過経路の出口はこの 1 箇所に集約する（#3359・SEC-4・REPAIR-5。flush は待たない）。
fn abandoned_cleanup(
    deps: Box<dyn StartDeps + Send>,
    store: &Arc<dyn StateStore>,
    id: &ContainerId,
    timeouts: &StartTimeouts,
    attach_mode: NetworkAttachMode,
    outcome: PrepareOutcome,
) -> bool {
    deps.flush_deferred_logs();
    let cleanup = match outcome {
        PrepareOutcome::Ready(prepared) => discard_prepared(prepared),
        PrepareOutcome::Failed { cleanup, .. } => cleanup,
    };
    cleanup_after_report(deps, store, id, timeouts, attach_mode, cleanup)
}

/// `f`（状態ストア・cgroup への I/O を含む後始末の全体）を作業スレッドで実行し、`limit` まで結果を待つ。
/// `f` が `true` を返したと確認できたら `true`。
///
/// スレッドを作れなければ、呼び出したスレッドで `f` を最後まで実行する（`limit` は効かない。[`spawn_or_run`]）。
/// 期限内に確認できない場合・`f` が `false` の場合は `false`（予約と cgroup は残し、
/// `recover_interrupted_start` での回復に委ねる）。期限後も作業スレッドは `f` を最後まで実行する（プロセスの
/// 終了まで）。そのため、遅れて成功する予約の解放の後の cgroup の削除など、`f` の後半も取りこぼさない。
/// 状態ストア（FUSE・ストレージ上の `FileStateStore` の fsync 等）が止まっても、入口は無期限に止まらない
/// （REPAIR-5・CORE-2）。
fn run_bounded<F>(name: &str, limit: Duration, f: F) -> bool
where
    F: FnOnce() -> bool + Send + 'static,
{
    run_within(name, limit, f).unwrap_or(false)
}

/// [`run_bounded`] の本体。`f` の結果を得られなかったときは、時間切れを `Timeout`、panic を `Internal` で返す。
fn run_within<F>(name: &str, limit: Duration, f: F) -> Result<bool, ErrorCode>
where
    F: FnOnce() -> bool + Send + 'static,
{
    use std::sync::mpsc::RecvTimeoutError;
    let (tx, rx) = std::sync::mpsc::channel();
    spawn_or_run(name, move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit).map_err(|e| match e {
        RecvTimeoutError::Timeout => ErrorCode::Timeout,
        RecvTimeoutError::Disconnected => ErrorCode::Internal,
    })
}

/// 後始末が CDI の hook の作業ディレクトリの削除にかける上限（CDI は Linux だけ。GPU-2）。
#[cfg(target_os = "linux")]
const HOOK_DIR_REMOVE_LIMIT: Duration =
    fandhe_container_gpu::cdi_apply::hooks::CDI_HOOK_DIR_REMOVE_LIMIT;
#[cfg(not(target_os = "linux"))]
const HOOK_DIR_REMOVE_LIMIT: Duration = Duration::ZERO;

/// 失敗後の後始末（遅れた書き込みの完了待ち・修復・確認・terminate・cgroup の削除）を期限つきで行う上限。
///
/// 内側の待ち（`wait_settled`・`recover_after_timeout`・`settle_failed_start`・`terminate_retrying`・kill-all・
/// hook の作業ディレクトリの削除）の各上限の合計に余裕を足す。超えたら確かめられない扱いにし、cgroup を残して失敗終了する（REPAIR-5）。
fn after_failure_limit(timeouts: &StartTimeouts) -> Duration {
    let step = timeouts
        .terminate()
        .saturating_add(timeouts.confirm())
        .saturating_add(LAUNCHER_REPLY_GRACE.saturating_mul(2));
    crate::start_contract::result_deadline(timeouts)
        .saturating_add(step.saturating_mul(3))
        .saturating_add(crate::pid_share::KILL_ALL_LIMIT)
        .saturating_add(HOOK_DIR_REMOVE_LIMIT)
}

/// `start` の失敗の後始末の最後の段。`settled`（予約の解放と init の回収）を確かめられたときだけ `release` で cgroup を消す。
///
/// - `shared`（pod の pid namespace を共有する起動の配置）があれば、init の回収の後もそこに残る子を先に `kill` で止める。
///   `settled` でなくても止め、止めきれなければ cgroup を残す（CRI-2・CORE-2・CORE-4・REPAIR-5）
/// - 前提: init が起動した子はこの配置の中に居る。core は pivot 前の hook の直前に init をコンテナの cgroup へ入れ、入れなければ
///   hook を走らせない（`PrePivotHook` の契約）
/// - 前提: start ごとに cgroup のスコープが新しい（CLI・plugin-cri）。予約の解放の後に走るため、同じスコープで再 start
///   する構成（`--guest-cgroup`。pid の共有は未配線）へ広げるなら、作った cgroup との同一性の照合が要る
fn release_after_failure(
    settled: bool,
    shared: Option<&CgroupPlacement>,
    kill: impl FnOnce(&CgroupPlacement) -> bool,
    release: impl FnOnce() -> bool,
) -> bool {
    let killed = shared.is_none_or(kill);
    if !settled {
        // 予約か子が残り得る。cgroup は消さない（子が入っている可能性がある）。
        log_event("start_cleanup_unconfirmed", Some(ErrorCode::Internal));
    }
    settled && killed && release()
}

/// 報告の後の後始末。確かめられたら `true`（確かめられなければ cgroup は消さない。CORE-1・CORE-2）。
///
/// 状態ストアに触れる後始末はすべて作業スレッドで行い、待ちを有限にする（[`run_bounded`]。REPAIR-5）。
fn cleanup_after_report(
    mut deps: Box<dyn StartDeps + Send>,
    store: &Arc<dyn StateStore>,
    id: &ContainerId,
    timeouts: &StartTimeouts,
    attach_mode: NetworkAttachMode,
    cleanup: Cleanup,
) -> bool {
    match cleanup {
        Cleanup::Nothing => true,
        // 状態ルートにある hook の作業ディレクトリも消すため、これも期限つきで待つ。
        Cleanup::ReleaseCgroup => run_bounded(
            "supervisor-cgroup-release",
            crate::start_contract::result_deadline(timeouts),
            move || release_logged(deps.as_mut()),
        ),
        Cleanup::DiscardClaim(claimed) => {
            // `release` は `StateStore::update` を同期実行する。解放と、成功した場合の cgroup の削除を同じ作業
            // スレッドで行い、期限後に遅れて解放が成功しても cgroup が Created の記録つきで残らないようにする。
            let store = Arc::clone(store);
            let confirmed = run_or_tell_left(
                "supervisor-claim-release",
                discard_claim_limit(timeouts, attach_mode),
                attach_mode,
                move || {
                    // 接続も同じ理由で、予約を握っている間に外す（SEC-1・D12）。
                    let detached = detach_logged(deps.as_mut(), attach_mode, true);
                    // 生成物は所有ロック（予約）を握っている間に消す。手放した後だと、並行する start が作り直した
                    // 生成物を消し得る（CORE-2・SEC-1）。失敗はログへ残す。
                    if let Err(e) = deps.release_network() {
                        log_event("etc_files_release_failed", Some(e.code()));
                    }
                    if claimed.release(store.as_ref()).is_ok() {
                        release_logged(deps.as_mut()) && detached
                    } else {
                        // 予約が残り得る。cgroup は消さない。
                        log_event("start_claim_release_failed", Some(ErrorCode::Internal));
                        false
                    }
                },
            )
            .unwrap_or(false);
            if !confirmed {
                log_event("start_claim_release_unconfirmed", Some(ErrorCode::Internal));
            }
            confirmed
        }
        Cleanup::AfterFailure(launcher, pending, late, shared, attachment) => {
            let (store, id, timeouts_owned) = (Arc::clone(store), id.clone(), *timeouts);
            let confirmed = run_or_tell_left(
                "supervisor-cleanup",
                with_detach_limit(after_failure_limit(timeouts), attach_mode),
                attach_mode,
                move || {
                    let lost = matches!(attachment, FailedAttachment::Lost);
                    let mut detached = true;
                    if let FailedAttachment::Held(claim) = attachment {
                        detached = detach_logged(deps.as_mut(), attach_mode, true);
                        // 遅れて確定した記録があると失敗する。その記録と予約は直後の確認が直す。
                        if let Err(e) = claim.release(store.as_ref()) {
                            log_event("start_claim_release_failed", Some(e.code()));
                        }
                    }
                    let mut settled = settle_after_late_writes(
                        store.as_ref(),
                        &launcher,
                        &id,
                        &timeouts_owned,
                        pending,
                        &late,
                    );
                    if lost {
                        (detached, settled) = if settled {
                            reclaim_and_detach(
                                deps.as_mut(),
                                attach_mode,
                                store.as_ref(),
                                &launcher,
                                &id,
                            )
                        } else {
                            (detach_logged(deps.as_mut(), attach_mode, false), false)
                        };
                    }
                    let kill = |p: &CgroupPlacement| {
                        crate::pid_share::kill_remaining(&id, Some(p)).is_ok()
                    };
                    release_after_failure(settled, shared.as_ref(), kill, || {
                        // cgroup の削除の失敗も後始末の失敗として返す（終了コードを INTERNAL にする。CORE-3）。
                        // 手順 4b の生成ファイル（`@container-etc/<id>`）はここでは消さない。起動権の予約はこの時点で
                        // 解放済みで、並行する delete → 同じ ID の create / start が作った別世代の bind 元を消し得るため
                        // （CORE-2・CORE-3・SEC-1）。残りは delete か次の start の準備（予約を握って作り直す）が消す。
                        release_cgroup_logged(deps.as_mut())
                    }) && detached
                },
            )
            .unwrap_or(false);
            if !confirmed {
                log_event(
                    "start_cleanup_unbounded_or_failed",
                    Some(ErrorCode::Internal),
                );
            }
            confirmed
        }
    }
}

/// 回復で手放した起動権を取り直し、握ったまま接続を外して戻す（NET-1・SEC-1・D12）。
///
/// 取り直せない（並行する start が居る等）なら外さない。残った接続は次の start の attach が片付ける。
/// 戻り値は（接続を外せたか, 予約を戻せたか）。後者が `false` なら予約が残り得るので、cgroup を消さない（CORE-2）。
fn reclaim_and_detach(
    deps: &mut dyn StartDeps,
    attach_mode: NetworkAttachMode,
    store: &dyn StateStore,
    launcher: &Arc<dyn ProcessLauncher>,
    id: &ContainerId,
) -> (bool, bool) {
    let req = StartRequest::new(id.clone());
    let claim = claim_start_awaiting_netns(store, launcher.as_ref(), &req);
    let detached = detach_logged(deps, attach_mode, claim.is_ok());
    let released = claim.and_then(|c| c.release(store));
    if let Err(e) = &released {
        log_event("start_claim_release_failed", Some(e.code()));
    }
    (detached, released.is_ok())
}

/// 手順 3〜7（作業スレッドで実行）。後始末は行わず、要る後始末の種類を返す。
///
/// 成功経路では [`log_event`] を呼ばない（手順 8 の前に常駐スレッドを作らない。モジュール doc）。
fn prepare_start(
    deps: &mut dyn StartDeps,
    store_arc: &Arc<dyn StateStore>,
    recorder: &Arc<OpRecorder>,
    req: &StartRequest,
    timeouts: &StartTimeouts,
    (attach_mode, attach_until): (NetworkAttachMode, Instant),
) -> PrepareOutcome {
    deps.use_recorder(recorder);
    let fail = |e: TraitError, cleanup: Cleanup| PrepareOutcome::Failed {
        error: op_err(e),
        cleanup,
    };
    let store: &dyn StateStore = store_arc.as_ref();
    // 3: 副作用なしの事前確認。
    let get = || store.get(&GetStateRequest::new(req.id().clone()));
    let mut observed = match get() {
        Ok(r) => r,
        Err(e) => return fail(e, Cleanup::Nothing),
    };
    // 前の supervisor が落ちて残った起動権の予約(Running・pid なし)は、記録済みの cgroup 配置で残存を確かめて
    // Created へ戻し、読み直して続ける(#2011・#4780)。配置は記録済みのまま残り、手順 5 が再開する。
    if observed.status().state() == ContainerState::Running && observed.status().pid().is_none() {
        let recovered = deps.recover_interrupted(store, req.id(), timeouts);
        record_recovery(recorder, recovered.as_ref().ok());
        if let Err(e) = recovered {
            return fail(e, Cleanup::Nothing);
        }
        observed = match get() {
            Ok(r) => r,
            Err(e) => return fail(e, Cleanup::Nothing),
        };
    }
    let status = observed.status();
    if status.state() != ContainerState::Created || status.pid().is_some() {
        return fail(
            TraitError::new(
                ErrorCode::FailedPrecondition,
                "container is not in created state",
            ),
            Cleanup::Nothing,
        );
    }
    // 2c で文書を照合した作成世代と、ここで観測した記録の世代が違えば、2c の後に同じ ID が削除・再作成されている。
    // 観測した記録は後続の世代の照合(cgroup の instance)で予約時点の記録と結びつくため、ここで一致を確かめれば
    // 前の世代のオプションを新しいコンテナへ適用しない(SEC-1・SUP-12・#2713)。
    if let Some(expected) = deps.expected_options_generation() {
        let actual = observed
            .annotations()
            .get(crate::container_options::store::GENERATION_ANNOTATION)
            .map(str::to_owned);
        if actual != expected {
            return fail(
                TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "the container was recreated after its options were read; retry start",
                ),
                Cleanup::Nothing,
            );
        }
    }
    // 4: 副作用なしで launcher の可用性を確かめる。
    if let Err(e) = deps.check_launcher_available() {
        return fail(e, Cleanup::Nothing);
    }
    // 5〜7: ここから先の失敗は、作った cgroup を報告の後に消す。
    let prepared = match deps.prepare_cgroup(store, &observed) {
        Ok(instance) => instance,
        Err(e) => return fail(e, Cleanup::ReleaseCgroup),
    };
    if let Err(e) = deps.build_audit_sink() {
        return fail(e, Cleanup::ReleaseCgroup);
    }
    let logs = match deps.open_log_sink(req.id()) {
        // 記録先が無くても出力パイプは読み捨てる（読まないとコンテナの write が詰まる。SUP-1・SUP-7・REPAIR-5）。
        Ok(sink) => Some(Arc::new(CaptureHub::new(sink.unwrap_or_else(|| {
            Arc::new(crate::logs::DiscardLogSink) as Arc<dyn LogSink>
        })))),
        Err(e) => return fail(e, Cleanup::ReleaseCgroup),
    };
    let seccomp = deps.seccomp_hub();
    let single_thread_relaunch = deps.single_thread_relaunch();
    let stdin_expected = deps.stdin_option().is_some();
    let inner = match deps.build_launcher() {
        Ok(l) => l,
        Err(e) => return fail(e, Cleanup::ReleaseCgroup),
    };
    let capturing = Arc::new(SpecCapturingLauncher::new(Arc::clone(&inner)));
    let launcher: Arc<dyn ProcessLauncher> = capturing.clone();
    // 起動権の予約（状態の読み取り・bundle の検証・所有ロック・予約の更新）。ファイル I/O を含むため、入口が期限で
    // 待ち切れる作業スレッドで行う。ここまでで launcher は呼ばない（REPAIR-5・CORE-2）。
    let claimed = match attach_mode {
        NetworkAttachMode::None => {
            claim_start(store, launcher.as_ref(), req).map(|c| Claim::Plain(Box::new(c)))
        }
        NetworkAttachMode::Plugin => claim_start_awaiting_netns(store, launcher.as_ref(), req)
            .map(|c| Claim::Netns(Box::new(c))),
    };
    let mut claimed = match claimed {
        Ok(c) => c,
        // 予約は取れていない（状態は Created のまま）。作った cgroup だけを消す。
        Err(e) => {
            return PrepareOutcome::Failed {
                error: e,
                cleanup: Cleanup::ReleaseCgroup,
            };
        }
    };
    // 4b: ネットワーク指定の準備（hosts / resolv.conf の生成・host netns の基準照合。#1873・D14）。
    // 起動権の予約（所有ロック）を握った後に行う。予約より前に生成・削除すると、並行する同じ ID の start が
    // 先行する start の生成物を消してしまう（CORE-2・CORE-3・SEC-1）。失敗時は実装が自分で巻き戻し、予約は
    // 報告の後に戻す（`DiscardClaim` は予約を手放す前に生成物を消す）。
    if let Err(e) = deps.prepare_network(req.id()) {
        return PrepareOutcome::Failed {
            error: op_err(e),
            cleanup: Cleanup::DiscardClaim(claimed),
        };
    }
    // 世代の照合。予約中のレコードは delete が拒否するため、予約の後にここで照合すれば、準備の後・予約の前に同じ ID が
    // 削除・再作成された場合を漏れなく拒否できる。launch 時に `store.get` を入口スレッドで行うと期限の保護から外れる
    // ため、作業スレッドで済ませる（CORE-2・CORE-3・SEC-1・REPAIR-5）。
    let matches = store
        .get(&GetStateRequest::new(req.id().clone()))
        .map(|r| r.cgroup().map(|c| c.instance()) == prepared);
    match matches {
        Ok(true) => {}
        other => {
            let error = match other {
                Err(e) => op_err(e),
                _ => op_err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "the container was recreated after its cgroup was prepared",
                )),
            };
            // 予約は報告の後に戻す（ここでは I/O を足さない）。
            return PrepareOutcome::Failed {
                error,
                cleanup: Cleanup::DiscardClaim(claimed),
            };
        }
    }
    // ネットワークへの接続と参加先の固定（NET-1・D12）。同じ ID の世代を確かめた後、予約を握ったまま行う。
    if let Claim::Netns(claim) = &mut claimed {
        let pinned = deps
            .attach_network(req.id(), attach_until)
            .map_err(op_err)
            .and_then(|target| claim.pin_netns_join(launcher.as_ref(), &target));
        if let Err(error) = pinned {
            return PrepareOutcome::Failed {
                error,
                cleanup: Cleanup::DiscardClaim(claimed),
            };
        }
    }
    PrepareOutcome::Ready(Prepared {
        inner,
        capturing,
        launcher,
        logs,
        seccomp,
        single_thread_relaunch,
        stdin_expected,
        claimed,
    })
}

/// 手順 8（入口スレッドで実行）。`oci_runtime::launch_claimed` を呼び、成功なら監視に要るものを、失敗なら後始末の種類を返す。
fn launch_prepared(
    prepared: Prepared,
    store_arc: &Arc<dyn StateStore>,
    recorder: &Arc<OpRecorder>,
    timeouts: &StartTimeouts,
    deadline: Option<Instant>,
) -> Attempt {
    let Prepared {
        inner,
        capturing,
        launcher,
        logs,
        seccomp,
        single_thread_relaunch,
        stdin_expected,
        claimed,
    } = prepared;
    // 入出力の振り分けは Linux の launcher だけが渡す fd を扱う（他 OS の本番 launcher は無い）。
    #[cfg(not(target_os = "linux"))]
    let _ = stdin_expected;
    // launch の後の状態 I/O（Running の記録・失敗時の予約の解放）は期限（報告の書き込み分を除く）で打ち切る。
    // 打ち切られて残る予約は報告の後の後始末が回復する（REPAIR-5・CORE-2）。
    // 保存が期限で打ち切られると core は子の terminate を始める。その待ち（terminate と応答猶予）も報告の前に
    // 収まるよう、保存の期限をその分だけ前倒しする（REPAIR-5）。
    let terminate_reserve = timeouts.terminate().saturating_add(LAUNCHER_REPLY_GRACE);
    let until = deadline.map(|d| {
        d.checked_sub(REPORT_RESERVE)
            .and_then(|t| t.checked_sub(terminate_reserve))
            .unwrap_or(d)
    });
    let bounded = DeadlineStore::new(Arc::clone(store_arc), until);
    let late = bounded.late_writes();
    let (shared, launched) = match claimed {
        Claim::Plain(c) => {
            let shared = c.shared_pid_cgroup().cloned();
            let launched = launch_claimed(&bounded, recorder, &launcher, *c, timeouts);
            (shared, launched.map_err(|e| (e, FailedAttachment::None)))
        }
        // pod の pid namespace の共有（`--pid-target`）は特権の経路では拒否済みなので、共有の配置は無い。
        Claim::Netns(c) => {
            let launched = c.launch(&bounded, recorder, &launcher, timeouts);
            let launched = launched.map_err(|f| {
                let left = f
                    .claim
                    .map_or(FailedAttachment::Lost, FailedAttachment::Held);
                (f.error, left)
            });
            (None, launched)
        }
    };
    // 8（予約は作業スレッドで済ませてある。ここは launcher の呼び出しと Running の記録だけ）
    match launched {
        Ok(started) => {
            let kill_all_on_init_exit = started.shares_pod_pid_namespace();
            let (record, process) = started.into_parts();
            let instance = record.cgroup().map(|c| c.instance());
            let placement = record.cgroup().cloned();
            let captured = capturing.captured_spec();
            // 入出力の振り分け（tty の master を捕捉の stdout 1 本にし、stdin・master の複製を世代の保持先へ回す）。
            // `ControlledProcess::new`（`install`）より前、捕捉の `take_output` より前に行う（#4074）。
            #[cfg(target_os = "linux")]
            let process = match crate::attach_io::AttachIoProcess::wrap(
                process,
                crate::attach_io::AttachExpectation {
                    terminal: captured.as_ref().is_some_and(|s| s.terminal()),
                    stdin: stdin_expected,
                },
            ) {
                Ok(p) => p,
                Err((process, error)) => {
                    return Attempt::IoFailed {
                        error,
                        running: Running {
                            process,
                            relauncher: Arc::new(NoSpecRelauncher),
                            instance,
                            logs,
                            seccomp,
                            kill_all_on_init_exit,
                            placement,
                            network: None,
                        },
                    };
                }
            };
            let relauncher: Arc<dyn Relauncher> = match captured {
                Some(spec) => {
                    let mut relauncher =
                        LauncherRelauncher::new(inner, spec).with_metrics(Arc::clone(recorder));
                    #[cfg(target_os = "linux")]
                    {
                        relauncher = relauncher.with_stdin_expected(stdin_expected);
                    }
                    if let Some(hub) = &logs {
                        relauncher = relauncher.with_capture(Arc::clone(hub));
                    }
                    if let Some(hub) = &seccomp {
                        relauncher = relauncher.with_seccomp(Arc::clone(hub));
                    }
                    if single_thread_relaunch {
                        relauncher = relauncher.with_single_thread_launch();
                    }
                    Arc::new(relauncher)
                }
                None => Arc::new(NoSpecRelauncher),
            };
            Attempt::Started(Running {
                process,
                relauncher,
                instance,
                logs,
                seccomp,
                kill_all_on_init_exit,
                placement,
                network: None,
            })
        }
        // Timeout を含むすべての失敗を同じ確認に通す。呼び出し境界の期限超過なら予約（Running・pid なし）が残るので
        // 回復し、launcher 自身が期限内に Timeout 等を返したなら core が予約を Created へ戻し済みなので解放を確かめる。
        // 記録の失敗後に terminate も失敗・超過した場合、core はハンドルを未回収レジストリに残して返す。
        // レジストリが空でも、core の後始末スレッドがハンドルを保持中・予約が Running のまま残る場合があるため、
        // 報告の後に状態と core の予約の解放を確かめてから cgroup を消す（CORE-1・CORE-2・CORE-3）。
        Err((error, left)) => Attempt::Failed {
            error,
            cleanup: Cleanup::AfterFailure(launcher, take_unreaped_processes(), late, shared, left),
        },
    }
}
/// `start` 失敗後に予約を Created へ戻し、未回収のハンドル（`extra` と登録済み分）を terminate する。
/// 両方済んだら `true`。
fn recover_after_timeout(
    store: &dyn StateStore,
    launcher: &Arc<dyn ProcessLauncher>,
    id: &ContainerId,
    timeouts: &StartTimeouts,
    extra: Vec<Box<dyn LaunchedProcess>>,
) -> bool {
    let limit = timeouts
        .terminate()
        .saturating_add(timeouts.confirm())
        .saturating_add(LAUNCHER_REPLY_GRACE.saturating_mul(2));
    let started = Instant::now();
    let mut recovered = false;
    loop {
        match recover_interrupted_start(store, launcher, id, timeouts) {
            Ok(_) => {
                recovered = true;
                break;
            }
            // core の後始末スレッドが予約を保持している間だけ再試行する。
            Err(e) if e.code() == ErrorCode::FailedPrecondition && started.elapsed() < limit => {
                std::thread::sleep(RECOVER_RETRY_INTERVAL);
            }
            Err(e) => {
                log_event("recover_failed", Some(e.code()));
                break;
            }
        }
    }
    let mut all_reaped = true;
    for p in extra.into_iter().chain(take_unreaped_processes()) {
        if terminate_retrying(p, timeouts.terminate()).is_none() {
            all_reaped = false;
        }
    }
    recovered && all_reaped
}

/// 打ち切った状態 I/O の完了を待ち、遅れて成功した Running・pid ありの記録を修復してから
/// [`settle_failed_start`] で確かめる（CORE-2・REPAIR-5）。確かめられたら `true`。
///
/// 遅れた `update` が後から成功すると、core の予約の解放（revision 不一致）が外れ、回収済みの pid が Running のまま
/// 残る（`recover_interrupted_start` は pid ありを回復しない）。そこで完了を待ち、子の回収と不在確認を済ませてから、
/// 記録が遅れた書き込みのままのときだけ Created へ戻す。待ちが上限を超えたら、後から書かれ得るため確かめられない
/// 扱いにする（cgroup を消さない）。
fn settle_after_late_writes(
    store: &dyn StateStore,
    launcher: &Arc<dyn ProcessLauncher>,
    id: &ContainerId,
    timeouts: &StartTimeouts,
    pending: Vec<Box<dyn LaunchedProcess>>,
    late: &LateWrites,
) -> bool {
    let settled = late.wait_settled(timeouts.terminate().saturating_add(LAUNCHER_REPLY_GRACE));
    if !settled {
        log_event("late_store_write_unsettled", Some(ErrorCode::Timeout));
    }
    let commits = late.take_commits();
    if commits.is_empty() {
        return settle_failed_start(store, launcher, id, timeouts, pending) && settled;
    }
    // 遅れた記録がある。先に子を回収し、不在を確かめてから記録を戻す。
    let mut reaped = true;
    for p in pending.into_iter().chain(take_unreaped_processes()) {
        if terminate_retrying(p, timeouts.terminate()).is_none() {
            reaped = false;
        }
    }
    let mut repaired = reaped && launcher.confirm_no_process(id, timeouts.confirm()).is_ok();
    if repaired {
        for commit in &commits {
            if let Err(code) = revert_late_running(store, id, commit) {
                log_event("late_running_revert_failed", Some(code));
                repaired = false;
            }
        }
    }
    settle_failed_start(store, launcher, id, timeouts, Vec::new()) && settled && repaired
}

/// 遅れて成功した Running の記録が（revision・pid とも）そのまま残っていれば Created へ戻す。
/// 別の更新や再作成で変わっていれば書かない（別インスタンスを上書きしない。SEC-1）。
fn revert_late_running(
    store: &dyn StateStore,
    id: &ContainerId,
    commit: &StateRecord,
) -> Result<(), ErrorCode> {
    let record = store
        .get(&GetStateRequest::new(id.clone()))
        .map_err(|e| e.code())?;
    let status = record.status();
    let same = record.revision() == commit.revision()
        && status.state() == ContainerState::Running
        && status.pid().is_some()
        && status.pid() == commit.status().pid();
    if !same {
        return Ok(());
    }
    store
        .update(&UpdateStateRequest::new(
            ContainerStatus::created(id.clone(), None),
            record.revision(),
        ))
        .map(drop)
        .map_err(|e| e.code())
}

/// 記録の失敗など Timeout 以外で `start` が失敗した後に、cgroup を消してよいかを確かめる。確かめられたら `true`。
///
/// - 状態が Created 以外（Running の予約が残る等）や読めない場合は [`recover_after_timeout`] で戻す。
/// - Created でも、core の後始末スレッドがハンドルを保持したまま予約を解放していない場合がある。
///   `recover_interrupted_start` が「回復対象なし」で戻る（＝予約が解放済み）まで待ってから、
///   登録済みの未回収ハンドルを terminate する。待ちは上限つき（REPAIR-5）。
fn settle_failed_start(
    store: &dyn StateStore,
    launcher: &Arc<dyn ProcessLauncher>,
    id: &ContainerId,
    timeouts: &StartTimeouts,
    pending: Vec<Box<dyn LaunchedProcess>>,
) -> bool {
    let reverted = store
        .get(&GetStateRequest::new(id.clone()))
        .is_ok_and(|r| r.status().state() == ContainerState::Created && r.status().pid().is_none());
    if !reverted {
        return recover_after_timeout(store, launcher, id, timeouts, pending);
    }
    let limit = timeouts
        .terminate()
        .saturating_add(LAUNCHER_REPLY_GRACE.saturating_mul(2));
    let started = Instant::now();
    let idle = loop {
        match recover_interrupted_start(store, launcher, id, timeouts) {
            // Created のため回復対象は無い。予約が解放済みで、core のワーカーも残っていない。
            Err(e)
                if e.code() == ErrorCode::FailedPrecondition
                    && e.message() == "no interrupted start reservation to recover" =>
            {
                break true;
            }
            Err(e) if e.code() == ErrorCode::FailedPrecondition && started.elapsed() < limit => {
                std::thread::sleep(RECOVER_RETRY_INTERVAL);
            }
            Err(e) => {
                log_event("start_settle_failed", Some(e.code()));
                break false;
            }
            // Created から回復が成功することはない。想定外は確かめられなかった扱いにする。
            Ok(_) => break false,
        }
    };
    let mut all_reaped = true;
    for p in pending.into_iter().chain(take_unreaped_processes()) {
        if terminate_retrying(p, timeouts.terminate()).is_none() {
            all_reaped = false;
        }
    }
    idle && all_reaped
}

/// 返ってきたハンドルを terminate して回収を確かめる（CORE-1・REPAIR-5）。
///
/// 全件確かめられたかと、回収を確かめられた pid の一覧を返す。
fn dispose(
    process: Option<Box<dyn LaunchedProcess>>,
    late: Option<&LateOrphans>,
    timeouts: &StartTimeouts,
) -> (bool, Vec<NonZeroU32>) {
    let mut ok = true;
    let mut reaped = Vec::new();
    if let Some(p) = process {
        match terminate_retrying(p, timeouts.terminate()) {
            Some(pid) => {
                log_event("handle_terminated", None);
                reaped.push(pid);
            }
            None => ok = false,
        }
    }
    if let Some(late) = late {
        if !late.wait_settled(timeouts.terminate().saturating_add(LAUNCHER_REPLY_GRACE)) {
            log_event("late_orphans_unsettled", None);
            ok = false;
        }
        // supervise_with_restart の待ちが期限を過ぎた後に terminate が成功した分（記録が Running のまま残り得る）も
        // 照合つきの Stopped 記録の対象に含める（SUP-1・CORE-2）。
        reaped.extend(late.take_reaped());
        for (p, _reason) in late.take() {
            match terminate_retrying(p, timeouts.terminate()) {
                Some(pid) => {
                    log_event("handle_terminated", None);
                    reaped.push(pid);
                }
                None => ok = false,
            }
        }
    }
    (ok, reaped)
}

/// [`mark_stopped`] の試行回数と間隔（全体は数百 ms で、後始末の期限に比べ十分短い）。
const MARK_STOPPED_ATTEMPTS: u32 = 3;
const MARK_STOPPED_RETRY_INTERVAL: Duration = Duration::from_millis(50);
/// [`mark_stopped`] 全体の待ちの上限（REPAIR-5）。
const MARK_STOPPED_LIMIT: Duration = Duration::from_secs(10);

/// 回収を確かめられたハンドルに対応する Running の記録を、`Stopped` に落として監視権を解除する
/// （inspect が死んだ pid を生存中と表示せず、delete が拒否されないようにする。SUP-1・CORE-2）。
///
/// 同じ ID が回収中に削除・再作成されていても別インスタンスを上書きしないよう、試行ごとに最新レコードを読み直し、
/// 次を満たすときだけ書く（SEC-1）: cgroup の instance が start 時と一致／状態が Running で pid が回収済みの pid
/// のいずれか／`supervisor_pid` が無いか自プロセス。書き込みは読んだ revision への楽観的排他。
/// 読み取り・書き込みの失敗（health の更新との revision 競合等）は [`MARK_STOPPED_ATTEMPTS`] 回まで再試行する。
/// 記録できたか、照合に合わず書くべき記録が無ければ `true`、最後まで失敗したら `false`（呼び出し側が INTERNAL に
/// する）。
fn mark_stopped(
    store: &Arc<dyn StateStore>,
    id: &ContainerId,
    instance: Option<StateRevision>,
    reaped: &[NonZeroU32],
) -> bool {
    if reaped.is_empty() {
        return true;
    }
    // 読み書きは `StateStore` の同期呼び出し（FUSE・ストレージの停止で止まり得る）のため、作業スレッドで行い待ちを
    // 有限にする。期限を過ぎたら記録できなかった扱い（INTERNAL）で終わる。遅れて成功する書き込みは `Stopped` で
    // 照合つきのため害はない（REPAIR-5）。
    let (store, id, reaped) = (Arc::clone(store), id.clone(), reaped.to_vec());
    // 終了検知時刻は回収を確かめた直後に採り、再試行でも同じ値を使う（CRI-5・#3682）。
    let exited_at = ExitTime::now();
    run_bounded("supervisor-mark-stopped", MARK_STOPPED_LIMIT, move || {
        for attempt in 1..=MARK_STOPPED_ATTEMPTS {
            match try_mark_stopped(store.as_ref(), &id, instance, &reaped, exited_at) {
                Ok(()) => return true,
                Err(code) => {
                    log_event("mark_stopped_failed", Some(code));
                    if attempt < MARK_STOPPED_ATTEMPTS {
                        std::thread::sleep(MARK_STOPPED_RETRY_INTERVAL);
                    }
                }
            }
        }
        false
    })
}

/// [`mark_stopped`] の 1 回の試行。照合に合わなければ書かずに `Ok`（別インスタンス・別の監視者の記録）。
fn try_mark_stopped(
    store: &dyn StateStore,
    id: &ContainerId,
    instance: Option<StateRevision>,
    reaped: &[NonZeroU32],
    exited_at: Option<ExitTime>,
) -> Result<(), ErrorCode> {
    let record = store
        .get(&GetStateRequest::new(id.clone()))
        .map_err(|e| e.code())?;
    let status = record.status();
    let same_instance = record.cgroup().map(|c| c.instance()) == instance;
    let same_process = status.state() == ContainerState::Running
        && status.pid().is_some_and(|p| reaped.contains(&p));
    let ours = record
        .supervision()
        .supervisor_pid()
        .is_none_or(|p| p.get() == std::process::id());
    if !(same_instance && same_process && ours) {
        log_event("mark_stopped_skipped", None);
        return Ok(());
    }
    let supervision = SupervisionState::new(None, record.health(), record.restart_count());
    let req = UpdateStateRequest::new(
        ContainerStatus::stopped_at(id.clone(), None, exited_at),
        record.revision(),
    )
    .with_supervision(supervision);
    store.update(&req).map(drop).map_err(|e| e.code())
}

/// 回収の結果を終了コードにまとめる。確かめられたものは `Stopped` を記録し、`code` を返す。回収または記録を
/// 確かめられなければ `Internal`。
fn finish_disposed(
    store: &Arc<dyn StateStore>,
    id: &ContainerId,
    instance: Option<StateRevision>,
    disposed: (bool, Vec<NonZeroU32>),
    code: u8,
) -> u8 {
    let (ok, reaped) = disposed;
    if ok && mark_stopped(store, id, instance, &reaped) {
        code
    } else {
        exit_code_for(ErrorCode::Internal).get()
    }
}

/// [`finish_disposed`] に加え、`explicit_stop_pending`（再 launch 中に受理した明示 stop が未記録）なら、回収と
/// `Stopped` の記録を確かめられた後に世代を照合して「明示 stop 済み」を残す（#2440・SUP-9・SUP-3・契約 14）。
/// 回収を確かめられなかった場合は記録を動かさず、残せなかった場合は `Internal`（fail-closed。残さないと
/// `unless-stopped` が停止済みのコンテナを再起動対象にしてしまう）。
fn finish_disposed_explicit(
    store: &Arc<dyn StateStore>,
    id: &ContainerId,
    instance: Option<StateRevision>,
    disposed: (bool, Vec<NonZeroU32>),
    code: u8,
    explicit_stop_pending: bool,
) -> u8 {
    let internal = exit_code_for(ErrorCode::Internal).get();
    let (ok, reaped) = disposed;
    if !(ok && mark_stopped(store, id, instance, &reaped)) {
        return internal;
    }
    if explicit_stop_pending && !persist_explicit_stop(store, id, instance) {
        return internal;
    }
    code
}

/// [`persist_explicit_stop`] の待ちの上限（REPAIR-5）。
const PERSIST_EXPLICIT_STOP_LIMIT: Duration = Duration::from_secs(10);

/// `Stopped` の記録へ「明示 stop 済み」を書き足す。cgroup の instance が start 時と一致し、`Stopped` で、
/// 他の監視者が居ない記録だけに書く（同じ ID の再作成・別処理の再起動を取り違えない。SEC-1）。別世代・別の監視者の
/// 記録、または start 時の instance が無く世代を識別できない場合も書かずに `true`（`mark_stopped` と同じ扱い）。`Stopped` でない・読み書きが続けて失敗したら `false`。
fn persist_explicit_stop(
    store: &Arc<dyn StateStore>,
    id: &ContainerId,
    instance: Option<StateRevision>,
) -> bool {
    let (store, id) = (Arc::clone(store), id.clone());
    run_bounded(
        "supervisor-persist-explicit-stop",
        PERSIST_EXPLICIT_STOP_LIMIT,
        move || {
            for attempt in 1..=MARK_STOPPED_ATTEMPTS {
                match try_persist_explicit_stop(store.as_ref(), &id, instance) {
                    Ok(()) => return true,
                    Err(code) => {
                        log_event("persist_explicit_stop_failed", Some(code));
                        if attempt < MARK_STOPPED_ATTEMPTS {
                            std::thread::sleep(MARK_STOPPED_RETRY_INTERVAL);
                        }
                    }
                }
            }
            false
        },
    )
}

/// [`persist_explicit_stop`] の 1 回の試行。
fn try_persist_explicit_stop(
    store: &dyn StateStore,
    id: &ContainerId,
    instance: Option<StateRevision>,
) -> Result<(), ErrorCode> {
    let record = store
        .get(&GetStateRequest::new(id.clone()))
        .map_err(|e| e.code())?;
    // 世代の識別子（start 時の instance）が無い場合は `None == None` で別世代と取り違えるため、内容の一致に
    // 頼らず書かずに中止する（fail-closed。SEC-1・契約 14。`write_explicit_stop` と同じ扱い）。
    let Some(instance) = instance else {
        log_event("persist_explicit_stop_skipped_no_instance", None);
        return Ok(());
    };
    let same_instance = record.cgroup().map(|c| c.instance()) == Some(instance);
    let foreign = record
        .supervision()
        .supervisor_pid()
        .is_some_and(|p| p.get() != std::process::id());
    if !same_instance || foreign {
        log_event("persist_explicit_stop_skipped", None);
        return Ok(());
    }
    if record.status().state() != ContainerState::Stopped {
        return Err(ErrorCode::FailedPrecondition);
    }
    let req = UpdateStateRequest::new(record.status().clone(), record.revision())
        .with_supervision(record.supervision())
        .with_explicit_stop(ExplicitStop::Recorded);
    store.update(&req).map(drop).map_err(|e| e.code())
}

/// 手順 10: 監視と restart。返り値は supervisor プロセスの終了コード（0 = 記録して正常に終わった）。
///
/// 監視の結果が返したハンドルの所有者は本入口なので、終了の前に terminate して回収を確かめる。
/// 回収を確かめられれば、対応する Running の記録を `Stopped` に落とす（`mark_stopped`）。
/// 回収を確かめられなければ `Internal` の非 0 で終わる。
/// `running.network` があれば、記録の後に接続を外してから戻る（NET-1・D13。返り値は変えない）。
///
/// コンテナ出力の捕捉（TASK-164 追補・#1471・SUP-7・SUP-1）: `running.logs` があれば、監視の前に初回プロセスの
/// `take_output` を捕捉ハブへ渡し（読み取りスレッドは `start` の完了後にここで初めて作る）、全終了経路で
/// ハブを畳んで末尾の行を sink へ flush する。捕捉を開始できなければ、読み取り側を捨てるとコンテナが
/// SIGPIPE を受けるため、起動したプロセスを回収して非 0 で終わる（fail-closed）。
pub fn run_supervised(
    store: Arc<dyn StateStore>,
    id: ContainerId,
    running: Running,
    restart: RestartPolicy,
    timeouts: &StartTimeouts,
    stop: &StopToken,
) -> u8 {
    run_supervised_with_health(store, id, running, restart, timeouts, stop, None)
}

/// [`run_supervised`] に healthcheck の周期実行（#2953・SUP-4・TASK-161）を加える。
///
/// `health` は起動オプション文書の healthcheck 定義から入口が組む配線（本番の probe は Linux の
/// `ExecHealthProbeFactory`）。`None`（定義が無い）のときは従来どおり周期実行を起動せず、`health` も書かない。
/// 周期実行は世代ごとに monitor が起動・停止する（`crate::restart::supervise_with_restart_health`）。
pub fn run_supervised_with_health(
    store: Arc<dyn StateStore>,
    id: ContainerId,
    mut running: Running,
    restart: RestartPolicy,
    timeouts: &StartTimeouts,
    stop: &StopToken,
    health: Option<HealthWiring>,
) -> u8 {
    let network = running.network.take();
    let (code, gone) = supervise_to_last_exit(store, id, running, restart, timeouts, stop, health);
    if let Some(detach) = network {
        detach_after_exit(detach, gone, NETWORK_DETACH_LIMIT);
    }
    code
}

/// [`run_supervised_with_health`] の本体（接続の切り離しを除く）。2 つ目の戻り値は、コンテナのプロセスの回収を確かめたか。
fn supervise_to_last_exit(
    store: Arc<dyn StateStore>,
    id: ContainerId,
    running: Running,
    restart: RestartPolicy,
    timeouts: &StartTimeouts,
    stop: &StopToken,
    health: Option<HealthWiring>,
) -> (u8, bool) {
    let Running {
        process,
        relauncher,
        instance,
        logs,
        seccomp,
        kill_all_on_init_exit,
        placement,
        network: _,
    } = running;
    let supervised = Supervised {
        id,
        instance,
        kill_all_on_init_exit,
        placement,
        gone: Cell::new(false),
    };
    // 捕捉ハブが無いときは読み取り側を取り出さない（取り出して捨てるとコンテナが SIGPIPE を受ける）。
    if let Some(hub) = &logs
        && let Some(output) = process.take_output()
        && let Err(e) = hub.attach(output)
    {
        log_event("log_capture_failed", Some(e.code()));
        let (disposed, kill_ok) = supervised.reap(dispose(Some(process), None, timeouts));
        let code = finish_disposed(
            &store,
            &supervised.id,
            supervised.instance,
            disposed,
            killed_code(kill_ok, exit_code_for(e.code()).get()),
        );
        return (code, supervised.gone.get());
    }
    // seccomp の listener を取り出して応答ハブへ渡す（応答者のいない USER_NOTIF は拒否対象の syscall を止めるため、
    // 受け取れない・スレッドを作れないときは起動したプロセスを回収して非 0 で終わる。fail-closed。SEC-4・#2025）。
    #[cfg(target_os = "linux")]
    if let Some(hub) = &seccomp
        && !hub.is_attached()
    {
        let attached = match process.take_seccomp_listener() {
            Some(listener) => hub.attach(listener),
            None => Err(TraitError::new(
                ErrorCode::Internal,
                "the seccomp listener was not delivered",
            )),
        };
        if let Err(e) = attached {
            log_event("seccomp_notify_failed", Some(e.code()));
            let (disposed, kill_ok) = supervised.reap(dispose(Some(process), None, timeouts));
            // 捕捉は始まっている。回収で EOF になった末尾の行を書き切ってから終わる（SUP-7・#4946）。
            if let Some(hub) = &logs {
                let _ = hub.finish(timeouts.terminate());
            }
            let code = finish_disposed(
                &store,
                &supervised.id,
                supervised.instance,
                disposed,
                killed_code(kill_ok, exit_code_for(e.code()).get()),
            );
            return (code, supervised.gone.get());
        }
    }
    let code = supervise_running(
        store,
        process,
        relauncher,
        &supervised,
        restart,
        timeouts,
        stop,
        health.as_ref(),
    );
    // コンテナの回収の後に畳む（利用者が消えて listener が Closed になり、スレッドが終わる）。
    if let Some(hub) = seccomp {
        let _ = hub.finish(timeouts.terminate().min(crate::logs::MAX_DRAIN_TIMEOUT));
    }
    if let Some(hub) = logs {
        // 失敗（集計内の error_code を含む）は finish が構造化ログへ報告する。
        let _ = hub.finish(timeouts.terminate());
    }
    (code, supervised.gone.get())
}

/// 起動ハンドルを回収した後の kill-all（pod の pid ns を共有するコンテナだけ。CRI-2・SUP-1・CORE-4・#4811）。
///
/// init を回収しても子孫は pod の PID 1 へ付け替わって残るため、起動後のすべての回収の経路（停止・監視の失敗・
/// 捕捉の失敗等）で [`dispose`] の後に通す。配置は start 時に保持した値で、ストアを読み直さない（同じ ID の削除・再作成で
/// 別の世代を止めない）。止めきれなくても回収は済んでいるので `Stopped` の記録は続け、終了コードだけを INTERNAL にする
/// （[`killed_code`]。記録を Running のまま残すと delete が拒否され、明示 stop も残らないため）。戻り値の 2 つ目が
/// 止められたか（対象外なら `true`）。
fn kill_after_dispose(
    disposed: (bool, Vec<NonZeroU32>),
    enabled: bool,
    id: &ContainerId,
    placement: Option<&CgroupPlacement>,
) -> ((bool, Vec<NonZeroU32>), bool) {
    let killed = !enabled || crate::pid_share::kill_remaining(id, placement).is_ok();
    (disposed, killed)
}

/// kill-all が止めきれなかったときの終了コード（INTERNAL）。止められたなら `code` のまま（#4811）。
fn killed_code(kill_ok: bool, code: u8) -> u8 {
    if kill_ok {
        code
    } else {
        exit_code_for(ErrorCode::Internal).get()
    }
}

/// [`supervise_running`] へ渡す、start の結果から決まる値（引数の数を増やさないための束）。
struct Supervised {
    id: ContainerId,
    /// start が返したレコードの cgroup の instance（[`Running::instance`]）。
    instance: Option<StateRevision>,
    /// init の終了時と停止時の kill-all（[`Running::kill_all_on_init_exit`]）。
    kill_all_on_init_exit: bool,
    /// start 時の cgroup の配置（[`Running::placement`]）。
    placement: Option<CgroupPlacement>,
    /// プロセスの回収（と要る場合の kill-all）を確かめたか。接続を外してよいかの判断に使う（SEC-1・D13）。
    gone: Cell<bool>,
}

impl Supervised {
    /// 回収の結果に [`kill_after_dispose`] を通し、[`Self::gone`] に残す。
    fn reap(&self, disposed: (bool, Vec<NonZeroU32>)) -> ((bool, Vec<NonZeroU32>), bool) {
        let kill_all = self.kill_all_on_init_exit;
        let result = kill_after_dispose(disposed, kill_all, &self.id, self.placement.as_ref());
        self.gone.set(result.0.0 && result.1);
        result
    }
}

/// [`run_supervised`] の監視と回収の本体（出力の捕捉は呼び出し側が担う）。
// 理由: 入口 `run_supervised` が受けた store・id・process・relauncher・instance・restart・timeouts・stop は
// いずれも独立に所有・借用の区別が要る値で、束ねる型を作ると呼び出し側の分解コードが増えるだけのため引数のまま渡す。
#[allow(clippy::too_many_arguments)]
fn supervise_running(
    store: Arc<dyn StateStore>,
    process: Box<dyn LaunchedProcess>,
    relauncher: Arc<dyn Relauncher>,
    supervised: &Supervised,
    restart: RestartPolicy,
    timeouts: &StartTimeouts,
    stop: &StopToken,
    health: Option<&HealthWiring>,
) -> u8 {
    let mut state = match SupervisedState::attach(Arc::clone(&store), supervised.id.clone()) {
        Ok(s) => s,
        Err(e) => {
            log_event("attach_failed", Some(e.code()));
            let (disposed, kill_ok) = supervised.reap(dispose(Some(process), None, timeouts));
            return finish_disposed(
                &store,
                &supervised.id,
                supervised.instance,
                disposed,
                killed_code(kill_ok, exit_code_for(e.code()).get()),
            );
        }
    };
    let configs = MonitorConfig::new(POLL_INTERVAL).and_then(|m| {
        RestartConfig::new(restart)
            .with_terminate_timeout(timeouts.terminate())
            .map(|r| (m, r))
    });
    let (monitor_config, restart_config) = match configs {
        Ok((m, r)) => (
            m.with_kill_all_on_init_exit(supervised.kill_all_on_init_exit),
            r,
        ),
        Err(e) => {
            log_event("config_invalid", Some(e.code()));
            let (disposed, kill_ok) = supervised.reap(dispose(Some(process), None, timeouts));
            return finish_disposed(
                &store,
                &supervised.id,
                supervised.instance,
                disposed,
                killed_code(kill_ok, exit_code_for(e.code()).get()),
            );
        }
    };
    let outcome = supervise_with_restart_health(
        &mut state,
        process,
        &relauncher,
        &monitor_config,
        &restart_config,
        stop,
        &StderrLogObserver,
        health,
    );
    match outcome {
        Err(e) => {
            // 起動ハンドルは supervise_with_restart に移っており、ここでは回収できない。
            log_event("supervise_failed", Some(e.code()));
            exit_code_for(e.code()).get()
        }
        Ok(SuperviseOutcome::Finished { .. }) => {
            supervised.gone.set(true);
            0
        }
        Ok(SuperviseOutcome::Stopped {
            process,
            late,
            explicit_stop_pending,
            ..
        }) => {
            let (disposed, kill_ok) = supervised.reap(dispose(process, Some(&late), timeouts));
            finish_disposed_explicit(
                &store,
                &supervised.id,
                supervised.instance,
                disposed,
                killed_code(kill_ok, 0),
                explicit_stop_pending,
            )
        }
        Ok(SuperviseOutcome::RelaunchFailed {
            error,
            late,
            explicit_stop_pending,
            ..
        }) => {
            log_relaunch_failed(&error);
            let (disposed, kill_ok) = supervised.reap(dispose(None, Some(&late), timeouts));
            finish_disposed_explicit(
                &store,
                &supervised.id,
                supervised.instance,
                disposed,
                killed_code(kill_ok, exit_code_for(error.code()).get()),
                explicit_stop_pending,
            )
        }
        Ok(SuperviseOutcome::RestartUnrecorded {
            error,
            late,
            reaped,
            ..
        }) => {
            log_event("restart_failed", Some(error.code()));
            // supervise_with_restart の中で終了を確認できた新プロセスも、記録が Running のまま残り得るので
            // 照合つきの Stopped 記録の対象に含める（SUP-1・CORE-2）。
            let ((ok, mut pids), kill_ok) = supervised.reap(dispose(None, Some(&late), timeouts));
            pids.extend(reaped);
            finish_disposed(
                &store,
                &supervised.id,
                supervised.instance,
                (ok, pids),
                killed_code(kill_ok, exit_code_for(error.code()).get()),
            )
        }
        Ok(SuperviseOutcome::ExplicitStopUnrecorded { error, .. }) => {
            // 再起動はしていない。明示 stop を state.json に残せなかったことを非 0 で知らせる（fail-closed。#2440・SUP-9）。
            log_event("explicit_stop_unrecorded", Some(error.code()));
            supervised.gone.set(true);
            exit_code_for(error.code()).get()
        }
        Ok(SuperviseOutcome::MonitorFailed { process, .. }) => {
            log_event("monitor_failed", None);
            let (disposed, kill_ok) = supervised.reap(dispose(process, None, timeouts));
            finish_disposed(
                &store,
                &supervised.id,
                supervised.instance,
                disposed,
                killed_code(kill_ok, exit_code_for(ErrorCode::Internal).get()),
            )
        }
        Ok(SuperviseOutcome::MonitorError { error, process, .. }) => {
            log_event("monitor_error", Some(error.code()));
            let (disposed, kill_ok) = supervised.reap(dispose(Some(process), None, timeouts));
            finish_disposed(
                &store,
                &supervised.id,
                supervised.instance,
                disposed,
                killed_code(kill_ok, exit_code_for(error.code()).get()),
            )
        }
    }
}
#[cfg(all(target_os = "linux", feature = "start-status-test-support"))]
pub use linux::resolve_launch_privilege_with_status;
#[cfg(target_os = "linux")]
pub use linux::resolve_self_launch_privilege;
#[cfg(all(target_os = "linux", feature = "exec-test-support"))]
pub use linux::run_start_after_options_worker_for_test;
#[cfg(target_os = "linux")]
pub use linux::{LATE_DRAIN_BUDGET, ProductionStartDeps, TAMPER_AUDIT_BUDGET, run_main};

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsString;
    use std::fs::File;
    use std::os::fd::AsFd as _;
    use std::os::unix::fs::FileTypeExt as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use fandhe_container_core::audit_log::{
        AuditCoveragePolicy, AuditRecord, AuditSink, KernelAuditProbe, assess,
    };
    use fandhe_container_core::cgroups::{
        CgroupLimitPlan, CgroupStep, ContainerCgroup, DelegatedCgroup, ResourceLimitPlan,
    };
    use fandhe_container_core::exec::IsolationPrivilege;
    use fandhe_container_core::landlock::detect_landlock_abi;
    use fandhe_container_core::oci_runtime::{
        LinuxResourceLimits, PrePivotReport, ProductionLauncher, ProductionLauncherBuilder,
        RecoveredStart, SubordinateIdSource, load_resource_limits, load_resource_limits_audited,
        recover_interrupted_start_reported,
    };
    use fandhe_container_core::traits::{ContainerLogPath, ErrorDetail};

    use super::*;
    use crate::container_options::ContainerOptions;
    use crate::id_model::{
        RootlessIdResolution, SYSTEM_PASSWD, SYSTEM_SUBGID, SYSTEM_SUBUID,
        resolve_rootless_id_source,
    };
    use crate::privilege::{MAX_STATUS_BYTES, parse_proc_status};
    use crate::start_contract::StartArgs;

    /// fd 0〜2 がすべて開いているか（SEC-1・SUP-14・SUP-1・#2132）。
    ///
    /// 閉じていると後続の open が fd 0〜2 に割り当たり、結果チャネルの乗っ取りやログの状態ファイルへの混入を招く。
    /// `is_open` は `crate::sys::fd_is_open` を渡す（試験では偽の述語）。特権ランチャーと同じ文言で拒否する。
    fn check_stdio_open(is_open: impl Fn(i32) -> bool) -> Result<(), TraitError> {
        if (0..3).all(is_open) {
            Ok(())
        } else {
            Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "stdin, stdout and stderr must be open",
            ))
        }
    }

    /// 結果チャネルの書き込みの期限（読み手が読まず pipe が満杯でも監視へ進むため。REPAIR-5）。
    const REPORT_WRITE_DEADLINE: Duration = Duration::from_secs(5);
    /// stderr への報告 1 行（結果チャネルが使えないとき）と、終了前のログの書き出しを待つ期限（REPAIR-5）。
    const STDERR_DEADLINE: Duration = Duration::from_secs(1);
    /// supervisor ログの準備（手順 2b）を待つ上限（全体期限から報告の予約分を引いた残りでさらに絞る）。
    const LOG_PREPARE_DEADLINE: Duration = Duration::from_secs(5);

    /// start の検証の拒否の記録先を包み、記録できなかったことを固定語彙の構造化ログへ残す（SEC-4・REPAIR-4・#2481）。
    ///
    /// - 呼び出し元: core の `claim_start` と `build_launcher` の pid の TARGET の解決（#4819）。どちらも start の作業スレッドで呼び、
    ///   結果を捨てる
    /// - 拒否だけでなく、pod の namespace・pin 済み netns への参加の受理も届く。受理の後は launch へ進むため、成功経路でも書く
    /// - `stderr_sink` は最初の行で常駐スレッドを作り、手順 8 の単一スレッドの検査を落とす。そのため行は遅延バッファへ積み、
    ///   報告の後の flush が出す（CORE-1・#5735）
    struct ObservedRejectionSink {
        inner: Arc<dyn AuditSink>,
        logs: Arc<crate::pasta_attach::PastaLogBuffer>,
    }

    impl ObservedRejectionSink {
        /// 失敗なら `log` へ固定のイベント名とコード・副原因（fork の `EAGAIN` 等。#4702）を渡してから、同じ結果を
        /// 返す（`log` は試験で差し替える）。
        fn observe(
            result: Result<(), TraitError>,
            log: impl FnOnce(&'static str, Option<ErrorCode>, Option<ErrorDetail>),
        ) -> Result<(), TraitError> {
            if let Err(e) = &result {
                log("rejection_audit_record_failed", Some(e.code()), e.detail());
            }
            result
        }

        /// 本番の `log`（[`event_line`] を遅延バッファの監査の枠へ積む）。
        fn log_rejection(
            &self,
            event: &'static str,
            code: Option<ErrorCode>,
            detail: Option<ErrorDetail>,
        ) {
            self.logs
                .push_audit_failure(event_line(event, code, detail), code, detail);
        }
    }

    impl AuditSink for ObservedRejectionSink {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            Self::observe(self.inner.record(record), |e, c, d| {
                self.log_rejection(e, c, d)
            })
        }

        fn record_until(
            &self,
            record: &AuditRecord,
            deadline: std::time::Instant,
        ) -> Result<(), TraitError> {
            Self::observe(self.inner.record_until(record, deadline), |e, c, d| {
                self.log_rejection(e, c, d)
            })
        }
    }

    /// 回復結果を遅延バッファに積む 1 行(末尾の LF を除く)にする。符号化・UTF-8 化できなければ `None`
    /// (ログの欠落は許し、回復の成否は変えない。#2245・REPAIR-4)。
    pub(super) fn recovery_log_line(recovered: &RecoveredStart) -> Option<String> {
        let bytes = recovered.encode_log_line().ok()?;
        let text = String::from_utf8(bytes).ok()?;
        text.strip_suffix('\n').map(str::to_owned)
    }

    /// 本番の [`StartDeps`]。core の本番 `ProcessLauncher`（`oci_runtime::ProductionLauncher`）へ結線する
    /// （#1819・SUP-1・CORE-1・CORE-2・CORE-3・CORE-5・SEC-1・SEC-4・SEC-5）。
    ///
    /// 呼び出し元は [`run_main`]（手順 4〜7 を作業スレッドで呼ぶ）。権限モデルは自プロセスの資格情報から決め、
    /// 手順 4 で権限モデルと Landlock ABI を副作用なしで確かめる。cgroup の参加フックと監査 sink は launcher の
    /// 構築器へ渡し、restart の再 launch も同じ launcher を使う（起動の経路を 2 つにしない。SUP-3）。
    pub struct ProductionStartDeps {
        root: PathBuf,
        /// 自プロセスの資格情報と subuid / subgid の設定から決めた権限モデル。決められなければ手順 4 がそのエラーで止める。
        privilege: Result<LaunchPrivilege, TraitError>,
        /// 資格情報の検証だけで決めた権限モデル（rootful の拒否のみ。subuid / subgid・passwd に依存しない）。
        /// 残存確認の launcher（`recover_interrupted`）はこちらだけを使う（CORE-2・CORE-6）。
        recovery_privilege: Result<IsolationPrivilege, TraitError>,
        cgroup: Option<HeldCgroup>,
        audit: Option<Arc<dyn AuditSink>>,
        /// launcher の回収点（`wait` / `terminate`。複数スレッドから呼ばれる）が出す補助の `exit_signal` 監査だけの記録先
        /// （`with_exit_audit_sink`。入口が単一スレッドの間に作った `ControlAuditRelay`。SEC-4・ESC-06・#2236）。
        /// 無ければ `audit`（`FileAuditSink`）を使う。
        exit_audit: Option<Arc<dyn AuditSink>>,
        /// start の作業スレッドが出す拒否の記録先（`claim_start` の bind・sysfs・rootfs の固定の違反の mount 層と、
        /// `build_launcher` の pid の TARGET の解決の exec_target 層〔#4819〕）
        /// （`with_rejection_audit_sink`。`ObservedRejectionSink` で包んだ `ControlAuditRelay`。SEC-4・#2481）。
        /// 無ければ `audit`（`FileAuditSink`）を使う。
        rejection_audit: Option<Arc<dyn AuditSink>>,
        /// 退避で一緒に移す同伴プロセスの PID（監査 helper。`DelegatedCgroup::with_companions`）。
        companions: Vec<u32>,
        /// 自プロセスが既にスコープの退避リーフにいる（ゲスト向けモード。`with_pre_evacuated`。MAC-4・CORE-3）。
        pre_evacuated: bool,
        /// seccomp の通知に応答するハブ（`with_seccomp_hub`。持つときだけ start の launcher が USER_NOTIF 版になる。#2025）。
        seccomp: Option<Arc<SeccompNotifyHub>>,
        /// 監査の網羅を満たせない環境への方針（`with_audit_policy`。既定 `BestEffort`。SEC-4・#2027）。
        audit_policy: AuditCoveragePolicy,
        /// 起動オプション（`with_container_options`。`--ipc`・`--shm-size`・`--tmpfs`・secrets / configs。SUP-12・#2625）。
        /// 既定（指定なし）は従来の動作と同じ。
        container_options: ContainerOptions,
        /// CRI ログの書き先（`with_cri_log_path`。`--cri-log-path`。CRI-2・SUP-4・#2671）。指定があれば `open_log_sink` が
        /// `@container-logs` に加えて CRI 形式でここへも追記する。
        cri_log_path: Option<ContainerLogPath>,
        /// argv の `--stdin`（`with_stdin_option`。SUP-7・CRI-6・#4074）。`build_launcher` が core の
        /// `LaunchStdinMode::Pipe` へ変換する（[`apply_stdin_option`]）。
        stdin: Option<crate::start_contract::StdinOption>,
        /// argv の `--pod-shm`（`with_pod_shm`。CRI-2・CORE-3・SEC-1・SEC-5・#4822）。`build_launcher` が core の
        /// `LaunchOptions::with_pod_shm` へ渡す（[`apply_pod_shm`]）。特権ランチャー経由（ambient capability あり）では拒否する。
        pod_shm: Option<fandhe_container_core::oci_runtime::PodShmSource>,
        /// argv の `--pid-target`（`with_pid_target`。CRI-2・CORE-3・SEC-1・SEC-5・#4819）。`build_launcher` が対象の状態記録と
        /// 対象の supervisor の launch pidfd から pid ns を解決・固定して core の `LaunchOptions::with_pid_target` へ渡す
        /// （[`resolve_pid_target`]）。特権ランチャー経由（ambient capability あり）では拒否する。
        pid_target: Option<ContainerId>,
        /// 試験が init の pivot 前の段へ差し込む処理（[`Self::with_pre_pivot_hook_for_test`]）。
        #[cfg(feature = "exec-test-support")]
        test_pre_pivot_hook: Option<Arc<dyn fandhe_container_core::oci_runtime::PrePivotHook>>,
        /// 起動オプション文書の読み込みの失敗(`with_container_options_error`)。手順 4 が返して cgroup にも launch にも触れずに
        /// 止める(壊れた文書を既定値で黙って読み替えない。fail-closed。SUP-12・SEC-1・#2713)。
        container_options_error: Option<TraitError>,
        /// 手順 2c で文書を照合した状態記録の作成世代(`with_options_generation`。`expected_options_generation`)。
        options_generation: Option<Option<String>>,
        /// pasta 構成の結線に要るコンテナ ID と状態ルート(`with_pasta_target`。rootless のユーザー定義名のときだけ使う。#1940)。
        pasta_target: Option<(ContainerId, PathBuf)>,
        /// 単一スレッドの区間で積む pasta まわりの構造化ログ(`flush_deferred_logs` が報告の後に出す。#1940)。
        pasta_logs: Arc<crate::pasta_attach::PastaLogBuffer>,
        /// 手順 7 で作った pasta の結線(ユーザー定義名のときだけ `Some`)。手順 4b の準備と後始末が使う。
        pasta: Option<crate::pasta_attach::PastaWiring>,
        /// plugin-net への接続（rootful のユーザー定義 bridge。NET-1・D12）。
        #[cfg(feature = "net-plugin")]
        net_attachment: crate::net_plugin_start::StartAttachment,
        /// plugin-net の peer 認証と応答の拒否の記録先（`with_peer_audit`。SEC-4）。
        #[cfg(feature = "net-plugin")]
        peer_audit: fandhe_container_core::plugin_backend::PeerAuditTarget,
        /// 手順 4b で置き場所の準備を試みたか(`release_network` が回収する対象の有無)。
        pasta_prepare_attempted: bool,
        /// host モードのとき、起動オプションを受けた時点(start の入口の単一スレッド区間)の supervisor の netns。
        /// 手順 4b が作業スレッドの netns と照合する基準(#1873・NET-6・D8)。host 以外、または取得に失敗したら `None`。
        netns_baseline: Option<fandhe_container_net::network_mode::host::NsId>,
        /// 手順 4b で `@container-etc/<id>` を作ったか(`release_network` が消す対象の有無)。
        etc_created: Option<ContainerId>,
        /// 手順 5 で起動オプション文書の `cdi-device` を解決した計画([`Self::resolve_cdi`]。手順 7 が起動オプションへ載せる。#2774)。
        cdi: Option<crate::cdi_start::CdiStartPlan>,
        /// `cdi` の hook を init の pivot 前の段で走らせる処理(手順 5 で実行ファイルを検査して開く。手順 7 が launcher へ渡す。#5573)。
        cdi_hook: Option<Arc<dyn fandhe_container_core::oci_runtime::PrePivotHook>>,
        /// `cdi_hook` のために作った作業ディレクトリ。launch までの失敗は `release_cgroup` が消す（launch が成功した分は、再 launch も
        /// 使うため delete が消す。GPU-2）。
        cdi_hook_dir: Option<Arc<fandhe_container_gpu::cdi_apply::hooks::CdiHookOwnedDir>>,
        /// 起動の計測の記録器（`use_recorder` が差し替える）。手順 5 の計測を入れ、途中で失敗しても計測行に出す（REPAIR-4・#5561）。
        recorder: Arc<OpRecorder>,
        /// hook の計測を start の記録器へ返す口（`use_recorder` が作り直す）。`cdi_hook` と launcher に同じものを渡す（REPAIR-4）。
        pre_pivot_report: Arc<PrePivotReport>,
        /// 手順 5 で名前の解決の代わりに使う計画（[`Self::with_cdi_plan_for_test`]）。
        #[cfg(feature = "exec-test-support")]
        test_cdi: Option<crate::cdi_start::CdiStartPlan>,
    }

    /// 決めた権限モデルと、範囲写像のときの入力元（#2243・CORE-6）。
    #[derive(Clone)]
    struct LaunchPrivilege {
        privilege: IsolationPrivilege,
        /// `RootlessSubordinateIds` のときだけ `Some`（core の launcher 構築が取り違えを拒否する）。
        subordinate: Option<SubordinateIdSource>,
    }

    /// 手順 5 で作った cgroup（`release_cgroup` と launcher の参加フックの源で共有する）。
    struct HeldCgroup {
        delegated: DelegatedCgroup,
        cgroup: Arc<ContainerCgroup>,
        /// 制限ファイルへ書いた `linux.resources`。launcher が fork の前に config の値との一致を確かめる
        /// （手順 5 と手順 8 の間の書き換え対策。#2019・CORE-3・SEC-1）。
        applied_resources: Option<LinuxResourceLimits>,
    }

    /// `/proc/self/status` の内容から launcher の権限モデルを決める（純関数。#1819・SEC-5・CORE-6）。
    ///
    /// real / effective / saved / fs のいずれかの uid が 0 なら rootful で、core の本番 launcher が
    /// `RootfulHostRoot` を `PermissionDenied` で拒否するのと揃えて、同じコードで拒否する（コンテナ内 root を
    /// ホスト root に写す起動を作らない）。それ以外は `RootlessSingleId`（特権ランチャーの ambient capability 経由でも
    /// uid は非 root）。rootful の恒久拒否は #2241 の決定（D1 A・D2 A。`docs/design/rootful-host-root.md`）で、権限昇格は特権ランチャー（SUP-14）で行う。監査（SEC-4）には記録しない（構成の選択であり脱出の試行ではない）。読めない・壊れた入力は fail-closed に `FailedPrecondition`。
    ///
    /// ここでは rootful の拒否と 1 対 1 写像の既定だけを決める。範囲写像（`RootlessSubordinateIds`）への切り替えは
    /// `resolve_launch_privilege` が subuid / subgid の設定で行う（選択規則は `crate::id_model` の module doc。#2243）。
    fn privilege_for_status(text: &str) -> Result<IsolationPrivilege, TraitError> {
        let snapshot = parse_proc_status(text)
            .map_err(|e| TraitError::new(e.code, "failed to read the process credentials"))?;
        if snapshot.uid.any_root() {
            return Err(TraitError::new(
                ErrorCode::PermissionDenied,
                fandhe_container_core::oci_runtime::ROOTFUL_REFUSED_MESSAGE,
            ));
        }
        Ok(IsolationPrivilege::RootlessSingleId)
    }

    /// `/proc/self/status` の内容と 3 つの設定ファイルから権限モデルを決める（#2243・CORE-6・SEC-5）。
    ///
    /// 手順: rootful を拒否（`privilege_for_status`）→ `passwd` から実効 uid の名前を得る（無ければ `getent`）→ subuid / subgid を
    /// 分類 → `select_rootless_id_model`。名前は passwd、無ければ NSS(`getent`。#2390)。範囲写像のときは probe したのと同じ subuid / subgid を読む `SubordinateIdSource` を添える（`resolve_rootless_id_source`。pull の展開と共有。#2389）（helper の有無は
    /// ここでは見ず、core の launcher 構築が検証する。縮退しない）。構造化ログは出さない（手順 8 より前に常駐スレッドを
    /// 作らない制約のため。選んだモデルは子の `uid_map` のほか、launch が残す `state.json` の `launchIsolation.id_mapping` と `inspect` の `idMapping` で確かめられる。#2388）。
    fn resolve_launch_privilege(
        status_text: &str,
        passwd: &Path,
        subuid: &Path,
        subgid: &Path,
    ) -> Result<LaunchPrivilege, TraitError> {
        let single = privilege_for_status(status_text)?;
        let snapshot = parse_proc_status(status_text)
            .map_err(|e| TraitError::new(e.code, "failed to read the process credentials"))?;
        let (real, effective) = (snapshot.uid.real, snapshot.uid.effective);
        match resolve_rootless_id_source(real, effective, passwd, subuid, subgid)? {
            RootlessIdResolution::SingleId => Ok(LaunchPrivilege {
                privilege: single,
                subordinate: None,
            }),
            RootlessIdResolution::SubordinateIds(source) => Ok(LaunchPrivilege {
                privilege: IsolationPrivilege::RootlessSubordinateIds,
                subordinate: Some(source),
            }),
        }
    }

    /// 自プロセスの資格情報から権限モデルと範囲写像の入力元を決める（`start` の `ProductionStartDeps::new` と同じ
    /// `resolve_launch_privilege`・同じ既定パス）。pod の保持役（`pod_holder`。#2874・CRI-2・SEC-5）が
    /// `establish_pod_namespaces` へ渡す値を、`start` と食い違わせずに得るための入口。副作用は無い。
    /// plugin-cri の pull / create の展開設定（`ExtractOptions`）の選択も、同じ解決を使って start と食い違わせない
    /// （SEC-5・OCI-1・#2792）。
    pub fn resolve_self_launch_privilege()
    -> Result<(IsolationPrivilege, Option<SubordinateIdSource>), TraitError> {
        let text = read_self_status()?;
        let resolved = resolve_launch_privilege(
            &text,
            Path::new(SYSTEM_PASSWD),
            Path::new(SYSTEM_SUBUID),
            Path::new(SYSTEM_SUBGID),
        )?;
        Ok((resolved.privilege, resolved.subordinate))
    }

    /// [`resolve_self_launch_privilege`] の `/proc/self/status` の内容だけを差し替えた版（試験専用 feature
    /// `start-status-test-support`。uid 0 の拒否 SEC-5 を非 root で通すため。設定ファイルは既定パスのまま）。
    #[cfg(feature = "start-status-test-support")]
    pub fn resolve_launch_privilege_with_status(
        status_text: &str,
    ) -> Result<(IsolationPrivilege, Option<SubordinateIdSource>), TraitError> {
        let resolved = resolve_launch_privilege(
            status_text,
            Path::new(SYSTEM_PASSWD),
            Path::new(SYSTEM_SUBUID),
            Path::new(SYSTEM_SUBGID),
        )?;
        Ok((resolved.privilege, resolved.subordinate))
    }

    /// `/proc/self/status` を上限つきで読む。
    fn read_self_status() -> Result<String, TraitError> {
        use std::io::Read as _;
        let unreadable = || {
            TraitError::new(
                ErrorCode::FailedPrecondition,
                "process status is unreadable",
            )
        };
        let mut text = String::new();
        let limit = u64::try_from(MAX_STATUS_BYTES + 1).unwrap_or(u64::MAX);
        File::open("/proc/self/status")
            .and_then(|f| f.take(limit).read_to_string(&mut text))
            .map_err(|_| unreadable())?;
        Ok(text)
    }

    impl ProductionStartDeps {
        /// 状態ルート（`--root`）から作る。権限モデルは自プロセスの資格情報から決める（`/proc/self/status` は
        /// dumpable 0 の影響を受ける `/proc/self` の所有者ではなく、内容を読む）。
        pub fn new(root: PathBuf) -> Self {
            let status = read_self_status();
            let recovery_privilege = status.clone().and_then(|text| privilege_for_status(&text));
            let privilege = status.and_then(|text| {
                resolve_launch_privilege(
                    &text,
                    Path::new(SYSTEM_PASSWD),
                    Path::new(SYSTEM_SUBUID),
                    Path::new(SYSTEM_SUBGID),
                )
            });
            Self {
                root,
                privilege,
                recovery_privilege,
                cgroup: None,
                audit: None,
                exit_audit: None,
                rejection_audit: None,
                companions: Vec::new(),
                pre_evacuated: false,
                seccomp: None,
                audit_policy: AuditCoveragePolicy::default(),
                container_options: ContainerOptions::default(),
                cri_log_path: None,
                stdin: None,
                pod_shm: None,
                pid_target: None,
                #[cfg(feature = "exec-test-support")]
                test_pre_pivot_hook: None,
                container_options_error: None,
                options_generation: None,
                pasta_target: None,
                pasta_logs: Arc::new(crate::pasta_attach::PastaLogBuffer::new()),
                pasta: None,
                #[cfg(feature = "net-plugin")]
                net_attachment: Default::default(),
                #[cfg(feature = "net-plugin")]
                peer_audit: fandhe_container_core::plugin_backend::PeerAuditTarget::Unavailable,
                pasta_prepare_attempted: false,
                netns_baseline: None,
                etc_created: None,
                cdi: None,
                cdi_hook: None,
                cdi_hook_dir: None,
                recorder: Arc::new(OpRecorder::new()),
                pre_pivot_report: Arc::new(PrePivotReport::new(Arc::new(OpRecorder::new()))),
                #[cfg(feature = "exec-test-support")]
                test_cdi: None,
            }
        }

        /// 試験専用: init の pivot 前の段で `hook` を呼ぶ launcher を作らせる（実機の `supervisor_bin_real` が、外部の子を
        /// 起動したまま launch の期限が切れる起動を作る。REPAIR-5）。
        #[cfg(feature = "exec-test-support")]
        #[doc(hidden)]
        #[must_use]
        pub fn with_pre_pivot_hook_for_test(
            mut self,
            hook: Arc<dyn fandhe_container_core::oci_runtime::PrePivotHook>,
        ) -> Self {
            self.test_pre_pivot_hook = Some(hook);
            self
        }

        /// 試験専用: 手順 5 の CDI の名前の解決（spec の置き場所は root 所有が前提）を `plan` で代える。以降は本番の経路のまま。
        #[cfg(feature = "exec-test-support")]
        #[doc(hidden)]
        #[must_use]
        pub fn with_cdi_plan_for_test(mut self, plan: crate::cdi_start::CdiStartPlan) -> Self {
            self.test_cdi = Some(plan);
            self
        }

        /// pasta 構成の結線に使うコンテナ ID と状態ルート(ストアの検査済みの `host_state_root()` を優先したもの)を渡す
        /// (rootless のユーザー定義名のときだけ使う。無いままユーザー定義名を選ぶと手順 4 が拒否する。NET-9・#1940)。
        #[must_use]
        pub fn with_pasta_target(mut self, id: ContainerId, state_root: PathBuf) -> Self {
            self.pasta_target = Some((id, state_root));
            self
        }

        /// 手順 2c が `pasta_verify` を積む遅延バッファ(`flush_deferred_logs` が出すものと同じ。#1940)。
        pub fn pasta_log_buffer(&self) -> Arc<crate::pasta_attach::PastaLogBuffer> {
            Arc::clone(&self.pasta_logs)
        }

        /// 起動オプション文書の読み込みに失敗したことを覚えさせる。手順 4 が cgroup の連鎖より前にそのエラーで止める
        /// (手順 3 の中断起動の回復〔CORE-2〕は従来どおり先に走る。SUP-12・SEC-1・#2713)。
        #[must_use]
        pub fn with_container_options_error(mut self, error: TraitError) -> Self {
            self.container_options_error = Some(error);
            self
        }

        /// 手順 2c で文書を照合した作成世代を覚えさせる(手順 3 で観測した記録の世代と照合する。SEC-1・#2713)。
        #[must_use]
        pub fn with_options_generation(mut self, recorded: Option<String>) -> Self {
            self.options_generation = Some(recorded);
            self
        }

        /// CRI ログの書き先（`--cri-log-path`）を設定する（CRI-2・SUP-4・#2671）。
        ///
        /// `open_log_sink` が手順 6 で開く。特権ランチャー経由（effective / permitted の capability あり）では
        /// `Unimplemented` で拒否する（`CAP_DAC_OVERRIDE` で任意のパスへ追記できてしまうため。
        /// [`crate::logs::cri::deny_elevated_capabilities`]）。
        #[must_use]
        pub fn with_cri_log_path(mut self, path: Option<ContainerLogPath>) -> Self {
            self.cri_log_path = path;
            self
        }

        /// argv の `--stdin` を設定する（SUP-7・SUP-3・CRI-6・#4074）。
        ///
        /// 指定があれば `build_launcher` が launcher の起動オプションを `LaunchStdinMode::Pipe` にし（restart の再 launch も
        /// 同じ launcher を使うので毎回新しい pipe になる）、入口が書き込み端の到達を確かめて世代ごとに保持する。tty の
        /// コンテナには指定しない（core が launch の fork 前に `InvalidArgument` で拒否する。`start_contract` のモジュール doc）。
        #[must_use]
        pub fn with_stdin_option(
            mut self,
            option: Option<crate::start_contract::StdinOption>,
        ) -> Self {
            self.stdin = option;
            self
        }

        /// argv の `--pod-shm` を設定する（CRI-2・CORE-3・SEC-1・SEC-5・#4822）。
        ///
        /// 指定があれば `build_launcher` が launcher の起動オプションへ `with_pod_shm` を足す（restart の再 launch も同じ launcher を
        /// 使うので毎回同じ指定が効く）。特権ランチャー経由（effective / permitted の capability あり）では `Unimplemented` で拒否する
        /// （`deny_pod_shm_with_elevated_capabilities`。`CAP_SYS_ADMIN` 等を持つ supervisor が argv の指す mount namespace へ
        /// 入る経路を作らない）。本番の指定元（plugin-cri）は S3（#4823）。
        #[must_use]
        pub fn with_pod_shm(
            mut self,
            source: Option<fandhe_container_core::oci_runtime::PodShmSource>,
        ) -> Self {
            self.pod_shm = source;
            self
        }

        /// argv の `--pid-target` を設定する（CRI-2・CORE-3・SEC-1・SEC-5・#4819）。
        ///
        /// 指定があれば `build_launcher` が対象の pid ns を fork の前に解決して固定し、launcher の起動オプションへ足す（restart の
        /// 再 launch も同じ launcher を使い、再解決はしない。対象の終了は launch の前に拒否される）。特権ランチャー経由
        /// （effective / permitted の capability あり）では `Unimplemented` で拒否する（`deny_pid_target_with_elevated_capabilities`）。
        /// 本番の指定元（plugin-cri）は #4820。
        #[must_use]
        pub fn with_pid_target(mut self, target: Option<ContainerId>) -> Self {
            self.pid_target = target;
            self
        }

        /// 起動オプション（`--ipc`・`--shm-size`・`--tmpfs`・secrets / configs）を設定する（SUP-12・CORE-5・#2625）。
        ///
        /// 手順 4 が矛盾（`--ipc=host` と `--shm-size` 等。ファイルは読まない）を cgroup の連鎖より前に拒否し、手順 7 の
        /// `build_launcher` が [`ContainerOptions::launch_options`] を本番 launcher へ渡す。restart の再 launch も同じ
        /// launcher を使うので同じ指定が効く。ホストの secrets のファイルは手順 7 で一度だけ読み、launcher が保持する
        /// （内容は core が封印 memfd に置くため、範囲写像の経路で holder が継承するメモリに載らない。#2628）。
        /// CLI からの受け渡しは状態ルート配下の 0600 の文書(`run_main` が手順 2c で読む。#2713)。
        #[must_use]
        pub fn with_container_options(mut self, options: ContainerOptions) -> Self {
            // host モードの基準は、単一スレッドの入口(本関数の呼び出し元)で自分の netns を取る(D8)。
            self.netns_baseline = matches!(
                options.network().selection(),
                Some(crate::container_options::network::NetworkSelection::Host)
            )
            .then(fandhe_container_net::network_mode::host::current_thread_netns)
            .and_then(Result::ok);
            self.container_options = options;
            self
        }

        /// 監査の網羅を満たせない環境への方針を設定する（`--audit-policy`。start と restart の再 launch が同じ launcher を
        /// 使うので同じ方針が効く。SEC-4・#2027）。
        #[must_use]
        pub fn with_audit_policy(mut self, policy: AuditCoveragePolicy) -> Self {
            self.audit_policy = policy;
            self
        }

        /// 回収点の `exit_signal` 監査（SIGSYS 終了の補助記録。#2004）の記録先を設定する（SEC-4・ESC-06・#2236）。
        ///
        /// 回収点は監視スレッドなど複数スレッドから呼ばれ、`FileAuditSink` の fork 隔離が使えない（rootless では代替経路も
        /// 失敗する）。入口が単一スレッドの間に作った `ControlAuditRelay` を渡す。launch の時点の記録（監査網羅の縮退・
        /// pre-pivot の違反）は単一スレッドなので `build_audit_sink` の `FileAuditSink` のままにする（relay は閉じた表の理由つきの
        /// `Mount` 以外の理由つきの層を運べない）。start の検証（bind・sysfs）の拒否は作業スレッドで出るため
        /// [`Self::with_rejection_audit_sink`] で別に渡す。
        #[must_use]
        pub fn with_exit_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
            self.exit_audit = Some(sink);
            self
        }

        /// start の検証（`claim_start` の bind mount の元・sysfs）の拒否の記録先を設定する（SEC-4・#2481）。
        ///
        /// この検証は作業スレッド `supervisor-start` で走り、入口スレッドが待つ間のため複数スレッドになる。
        /// `FileAuditSink` は主経路を試せず、rootless では代替経路（`CAP_AUDIT_WRITE` 要）も失敗して拒否が残らない。
        /// 入口が単一スレッドの間に作った `ControlAuditRelay`（理由なしの `Mount` を運べる）を渡す。記録の失敗は
        /// 固定語彙の構造化ログへ残す（`ObservedRejectionSink`）。回復用の launcher（launch も検証もしない）には渡さない。
        #[must_use]
        pub fn with_rejection_audit_sink(mut self, sink: Arc<dyn AuditSink>) -> Self {
            self.rejection_audit = Some(Arc::new(ObservedRejectionSink {
                inner: sink,
                logs: Arc::clone(&self.pasta_logs),
            }));
            self
        }

        /// plugin-net の拒否の記録先を設定する（SEC-4）。中継は入口が単一スレッドの間に作ったものを渡す。
        #[cfg(feature = "net-plugin")]
        #[must_use]
        pub fn with_peer_audit(
            mut self,
            audit: fandhe_container_core::plugin_backend::PeerAuditTarget,
        ) -> Self {
            self.peer_audit = audit;
            self
        }

        /// seccomp の通知に応答するハブを持たせる。持たせると start の launcher が ERRNO 側を `UserNotif` にし、
        /// 入口が listener をハブへ渡す（SEC-4・REPAIR-5・#2025）。持たせなければ従来の ERRNO 版のまま。
        #[must_use]
        pub fn with_seccomp_hub(mut self, hub: Arc<SeccompNotifyHub>) -> Self {
            self.seccomp = Some(hub);
            self
        }

        /// 決めた権限モデル（範囲写像なら入力元つき）を設定した launcher 構築器（構築の箇所をここ 1 つにする。
        /// start と restart の再 launch が同じ設定を使う。SUP-3・CORE-6）。
        ///
        /// `with_mapping` が偽のときは範囲写像の入力元（subuid / subgid・helper）を渡さず、権限モデルも
        /// `RootlessSingleId` にする。残存確認だけの launcher（`recover_interrupted`）は namespace も写像も作らず、
        /// helper（`newuidmap` / `newgidmap`）の検証に依存させない（前の supervisor の死後に uidmap が壊れても、
        /// 記録済みの cgroup 経由の後始末が止まらないように。CORE-2・CORE-6）。
        fn launcher_builder(
            &self,
            with_mapping: bool,
        ) -> Result<ProductionLauncherBuilder, TraitError> {
            // 範囲写像なしのときは資格情報の検証だけで決める。subuid / subgid・passwd の検証結果
            // （`self.privilege`）には依存しない。
            let (privilege, subordinate) = if with_mapping {
                let decided = self.privilege.clone()?;
                (decided.privilege, decided.subordinate)
            } else {
                (self.recovery_privilege.clone()?, None)
            };
            let builder = ProductionLauncher::builder()
                .privilege(privilege)
                .audit_coverage_policy(self.audit_policy);
            // start と restart の再 launch の launcher だけが端末つき起動（`process.terminal: true`）を受ける。master は
            // 捕捉（`LogCapture`）が必ず読む（捕捉のハブは本番では常に `Some`）。残存確認だけの launcher は launch しない
            // ので opt-in しない。cri の bundle の拒否は #4078 で解除済み（D8。CRI-6・SEC-1・CORE-5・#4074）。
            let builder = if with_mapping {
                builder.with_terminal_support()
            } else {
                builder
            };
            // 応答者（ハブ）がいるときの start の launcher だけが USER_NOTIF にする。残存確認の launcher は launch しない
            // が、同じく応答者がいない構成は ERRNO のまま（応答者のいない USER_NOTIF は拒否対象の syscall を止める）。
            let builder = if with_mapping && self.seccomp.is_some() {
                builder.seccomp_errno_delivery(
                    fandhe_container_core::seccomp::ErrnoDelivery::UserNotif,
                )
            } else {
                builder
            };
            Ok(match subordinate {
                Some(source) => builder.subordinate_ids(source),
                None => builder,
            })
        }

        /// ユーザー定義名の `--network` か(rootless の pasta 構成。rootful の bridge は含めない。NET-9)。
        fn selects_named_network(&self) -> bool {
            let network = self.container_options.network();
            matches!(
                network.selection(),
                Some(crate::container_options::network::NetworkSelection::Named(
                    _
                ))
            ) && !network.is_bridge()
        }

        /// 手順 4: pasta 構成の前提を副作用なしで確かめる(固定文言。パス・入力値を含めない。NET-9・ERR-1)。
        ///
        /// - ユーザー定義名なのに再検証済みの pasta が無い: `FailedPrecondition`(12.4。黙って `none` や host へ落とさない)
        /// - ユーザー定義名なのに結線先(コンテナ ID・状態ルート)が無い: `Internal`
        /// - pasta の記録があるのにユーザー定義名でない: `InvalidArgument`(取り違えを黙って無視しない)
        fn check_pasta_wiring(&self) -> Result<(), TraitError> {
            let named = self.selects_named_network();
            let has_pasta = self.container_options.pasta_binary().is_some();
            if named && !has_pasta {
                return Err(TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "pasta path is not configured",
                ));
            }
            if !named && has_pasta {
                return Err(TraitError::new(
                    ErrorCode::InvalidArgument,
                    "a pasta record requires a user-defined network",
                ));
            }
            if named && self.pasta_target.is_none() {
                return Err(TraitError::new(
                    ErrorCode::Internal,
                    "the pasta wiring target is not set",
                ));
            }
            Ok(())
        }

        /// ユーザー定義名のときだけ、holder と pasta を結線する一式を作る(手順 7。状態ルートの fd を開く)。
        fn pasta_wiring(&self) -> Result<Option<crate::pasta_attach::PastaWiring>, TraitError> {
            if !self.selects_named_network() {
                return Ok(None);
            }
            self.check_pasta_wiring()?;
            let (Some(binary), Some((container, root))) = (
                self.container_options.pasta_binary(),
                self.pasta_target.as_ref(),
            ) else {
                return Err(TraitError::new(
                    ErrorCode::Internal,
                    "the pasta wiring was built before its prerequisites",
                ));
            };
            let config = crate::pasta_attach::PastaAttachConfig {
                binary: binary.clone(),
                forwards: self.container_options.network().publish().clone(),
                state_root: open_state_root_bounded(root)?,
                state_root_path: root.clone(),
                container: container.clone(),
                ready_timeout: crate::pasta_attach::READY_TIMEOUT_DEFAULT,
            };
            // 置き場所(`@pasta/<id>/`)はここでは作らない。起動権の予約を握った後の手順 4b(`prepare_network`)で、
            // コンテナ単位のロックの下に期限つきで作る。予約より前に作ると、その間に delete・再作成された新インスタンスの
            // 置き場所を旧い start が再利用して壊す(CORE-2・NET-9)。
            crate::pasta_attach::PastaWiring::production(config, Arc::clone(&self.pasta_logs))
                .map(Some)
        }

        /// 範囲写像（`newuidmap`・`newgidmap`）を使うか。権限モデルを決められなかったときは `false`（起動は後で拒否される）。
        fn uses_subordinate_ids(&self) -> bool {
            matches!(&self.privilege, Ok(p) if p.subordinate.is_some())
        }

        /// cgroup の退避で自プロセスと一緒に移す同伴プロセス（入口が fork した監査 helper）の PID を宣言する。
        #[must_use]
        pub fn with_companions(mut self, pids: Vec<u32>) -> Self {
            self.companions = pids;
            self
        }

        /// cgroup の準備を `DelegatedCgroup::detect_pre_evacuated` で行う（自プロセスが `<scope>/fc-runtime` にいる
        /// ゲスト向けモード。`enter_guest_container_scope` と対。MAC-4・CORE-3）。
        #[must_use]
        pub fn with_pre_evacuated(mut self, yes: bool) -> Self {
            self.pre_evacuated = yes;
            self
        }
    }

    /// `--stdin` の指定を core の起動オプションへ反映する（指定があれば `Pipe`、無ければそのまま）。
    ///
    /// `open` と `once` のどちらでも init の fd 0 は pipe にする（両者の差は attach の入口の責務。kind 9 のサーバ。C6 #4075）。tty のコンテナとの
    /// 併用は core が拒否する（`start_contract` のモジュール doc。tty の入力は master が担う）。SUP-7・CRI-6・#4074。
    fn apply_stdin_option(
        options: fandhe_container_core::oci_runtime::LaunchOptions,
        stdin: Option<crate::start_contract::StdinOption>,
    ) -> fandhe_container_core::oci_runtime::LaunchOptions {
        match stdin {
            Some(_) => {
                options.with_stdin(fandhe_container_core::oci_runtime::LaunchStdinMode::Pipe)
            }
            None => options,
        }
    }

    /// `--pod-shm` を起動オプションへ反映する（指定が無ければそのまま。純関数）。core の `with_pod_shm` が既定の `/dev/shm` の
    /// 定義との整合（`--ipc=host`・`--shm-size`・`--tmpfs /dev/shm` との併用の拒否）を再検証する（CRI-2・SEC-1・#4822）。
    fn apply_pod_shm(
        options: fandhe_container_core::oci_runtime::LaunchOptions,
        pod_shm: Option<fandhe_container_core::oci_runtime::PodShmSource>,
    ) -> Result<fandhe_container_core::oci_runtime::LaunchOptions, TraitError> {
        match pod_shm {
            Some(source) => options.with_pod_shm(source),
            None => Ok(options),
        }
    }

    /// `--pod-shm` を、effective / permitted の capability を持つ supervisor（特権ランチャー経由）では `Unimplemented` で拒否する
    /// （純関数。`/proc/self/status` の内容を受ける。読めない・壊れている場合も fail-closed。CRI-2・SEC-1・SUP-14・#4822）。
    fn deny_pod_shm_with_elevated_capabilities(status: &str) -> Result<(), TraitError> {
        crate::logs::cri::deny_elevated_capabilities(status).map_err(|e| {
            TraitError::new(
                e.code(),
                "pod shm is not supported with elevated capabilities",
            )
        })
    }

    /// `--guest-cgroup` を、effective / permitted の capability を持つ supervisor では `Unimplemented` で拒否する（MAC-4・SUP-14）。
    fn deny_guest_cgroup_with_elevated_capabilities(status: &str) -> Result<(), TraitError> {
        crate::logs::cri::deny_elevated_capabilities(status).map_err(|e| {
            TraitError::new(
                e.code(),
                "guest cgroup mode is not supported with elevated capabilities",
            )
        })
    }

    impl ProductionStartDeps {
        /// 手順 5 の CDI の名前の解決。計画を `cdi` に持ち、計測は起動の記録器へ入れる（失敗の分も計測行に出る。REPAIR-4・#5561）。
        fn resolve_cdi(&mut self, id: &ContainerId, bundle: &Path) -> Result<(), TraitError> {
            self.cdi = crate::cdi_start::CdiStartPlan::resolve_for_start(
                &self.container_options,
                bundle,
                self.rejection_audit.as_ref().map(|s| (id, s.as_ref())),
                &self.recorder,
            )?;
            #[cfg(feature = "exec-test-support")]
            if let Some(plan) = self.test_cdi.take() {
                self.cdi = Some(plan);
            }
            Ok(())
        }
    }

    /// CDI の要求を起動オプションへ載せる。申告は launcher の権限モデルに合わせる（GPU-2・SEC-5）。
    ///
    /// rootless の写像は launcher の単一 ID の経路と同じく自分の egid から作る。範囲写像の launcher とは中身が違うが、CDI のノードは
    /// 申告の種別だけを使う（core の `LaunchOptions::with_cdi_device_nodes` の契約。#5562）。rootful でノードを要求すると
    /// `apply_to_launch_options` が `Unimplemented` で拒否する。
    ///
    /// `hook_opened` は手順 5 が hook の処理を開いたか（launcher へ渡す値そのものの有無）。計画に hook があるのに開いていなければ、
    /// 申告が何であっても起動を拒否する（手順 5 と判定が食い違っても、hook を落として起動しない。fail-closed）。
    fn apply_cdi(
        cdi: &crate::cdi_start::CdiStartPlan,
        options: fandhe_container_core::oci_runtime::LaunchOptions,
        privilege: &IsolationPrivilege,
        hook_opened: bool,
    ) -> Result<fandhe_container_core::oci_runtime::LaunchOptions, TraitError> {
        use fandhe_container_core::exec::DevptsGidSource;
        if matches!(privilege, IsolationPrivilege::RootfulHostRoot) {
            return cdi.apply_to_launch_options(options, DevptsGidSource::Rootful);
        }
        if !cdi.hooks().is_empty() && !hook_opened {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "CDI hooks were not prepared for this launch",
            ));
        }
        let egid = crate::privilege::parse_proc_status(&read_self_status()?)
            .map_err(|_| {
                TraitError::new(
                    ErrorCode::FailedPrecondition,
                    "process status is unreadable",
                )
            })?
            .gid
            .effective;
        let map = fandhe_container_core::rootless::single_id_mapping(egid).map_err(|_| {
            TraitError::new(
                ErrorCode::FailedPrecondition,
                "failed to build the gid mapping",
            )
        })?;
        cdi.apply_to_launch_options(options, DevptsGidSource::Rootless(&map))
    }

    /// 対象の launch pidfd の受け取りに使う時間の上限（接続・Hello・要求・応答。`start` の結果期限の準備枠に収まる値。#4819）。
    const PID_TARGET_OBTAIN_BUDGET: Duration = Duration::from_secs(2);

    /// `--pid-target` を、effective / permitted の capability を持つ supervisor（特権ランチャー経由）では `Unimplemented` で拒否する
    /// （純関数。`/proc/self/status` の内容を受ける。読めない・壊れている場合も fail-closed。CRI-2・SEC-1・SUP-14・#4819）。
    fn deny_pid_target_with_elevated_capabilities(status: &str) -> Result<(), TraitError> {
        crate::logs::cri::deny_elevated_capabilities(status).map_err(|e| {
            TraitError::new(
                e.code(),
                "a pid namespace target is not supported with elevated capabilities",
            )
        })
    }

    /// 対象コンテナの pid namespace を解決して固定する（状態ストアの記録と、対象の supervisor の制御チャネルの launch pidfd。
    /// 記録の pid から `pidfd_open` へは縮退しない。CRI-2・CORE-3・SEC-1・SEC-5・#4819）。
    ///
    /// 受け取った接続は pidfd の複製を取ってすぐ閉じる（exec 子 cgroup の通知はしない。対象の supervisor の ExecGuard の枠を
    /// 長く占有しない）。失敗の文言は core の固定の語彙（ID・パス・pid を含めない）。
    ///
    /// 分離違反（pidfd の不一致・cgroup 所属の不一致等）は `audit` へ層 `exec_target` で 1 件記録してから固定文言で拒否する
    /// （違反を伴わない失敗は記録しない。SEC-4）。
    fn resolve_pid_target(
        store: &dyn StateStore,
        source: &dyn crate::control::ExecPidfdSource,
        audit: &dyn AuditSink,
        target: &ContainerId,
    ) -> Result<fandhe_container_core::oci_runtime::PinnedPidTarget, TraitError> {
        fandhe_container_core::oci_runtime::PinnedPidTarget::resolve(store, target, audit, |pid| {
            let handover = source.obtain(target, pid, Instant::now() + PID_TARGET_OBTAIN_BUDGET)?;
            handover.pidfd().try_clone_to_owned().map_err(|_| {
                TraitError::new(ErrorCode::Internal, "failed to duplicate the launch pidfd")
            })
        })
    }

    #[cfg(feature = "net-plugin")]
    impl ProductionStartDeps {
        /// 検証済みの `plugin` で、コンテナを `network` へつなぐ（[`StartDeps::attach_network`] の後半）。
        ///
        /// launch の前なので、知らせは直接出さずに遅延バッファへ積む（CORE-1・REPAIR-4・REPAIR-5）。
        fn attach_verified(
            &mut self,
            plugin: fandhe_container_core::plugin_trust::HashVerifiedPluginFile,
            network: crate::net_plugin_start::BridgeNetwork,
            id: &ContainerId,
            until: Instant,
        ) -> Result<NetnsJoinTarget, TraitError> {
            use crate::net_plugin_start::LeftBehind;
            use fandhe_container_core::state_store::{FileStateStore, StateRoot};
            let logs = &self.pasta_logs;
            let store = FileStateStore::open(StateRoot::resolve(Some(self.root.clone()))?)?;
            let client = crate::net_plugin_rpc::NetPluginClient::new_with_notice(
                plugin,
                &store,
                self.peer_audit.clone(),
                Arc::clone(&self.recorder),
                &mut |failure| logs.push(failure.to_json_line()),
            )?;
            self.net_attachment
                .attach(client, &store, network, id, until, |whose, code| {
                    logs.push(match whose {
                        LeftBehind::ThisContainer => network_left_line(code),
                        LeftBehind::Orphan => network_orphan_line(code),
                        LeftBehind::Network => network_delete_failed_line(code),
                    });
                })
        }
    }

    impl StartDeps for ProductionStartDeps {
        fn use_recorder(&mut self, recorder: &Arc<OpRecorder>) {
            self.recorder = Arc::clone(recorder);
            self.pre_pivot_report = Arc::new(PrePivotReport::new(Arc::clone(recorder)));
        }

        fn seccomp_hub(&self) -> Option<Arc<SeccompNotifyHub>> {
            self.seccomp.clone()
        }

        fn stdin_option(&self) -> Option<crate::start_contract::StdinOption> {
            self.stdin
        }

        /// 本番の core launcher は `Threads: 1` を要求するため、再 launch の直前に stderr の専用スレッドを止める（#2043）。
        fn single_thread_relaunch(&self) -> bool {
            true
        }

        /// 権限モデルが決められること、Landlock ABI が 6 以上であることを確かめる（副作用なし）。launcher は同じ条件を
        /// fork の前に拒否するが、cgroup の連鎖（取り消せないスコープの追記）の前に止めるためここで前倒しする（CORE-5）。
        /// `ProductionLauncherBuilder::build` は child subreaper 化の副作用を持つため、ここでは呼ばない。
        fn expected_options_generation(&self) -> Option<Option<String>> {
            self.options_generation.clone()
        }

        fn flush_deferred_logs(&self) {
            self.pasta_logs.flush();
        }

        fn check_launcher_available(&self) -> Result<(), TraitError> {
            // 起動オプション文書が読めない・壊れているときは、cgroup にも launch にも触れずに止める(SUP-12・#2713)。
            if let Some(e) = &self.container_options_error {
                return Err(e.clone());
            }
            self.privilege.clone()?;
            // pod の共有 `/dev/shm`（`--pod-shm`）は、ambient capability つき（特権ランチャー経由）で argv の指す mount namespace
            // へ入る経路を作らないため、副作用（cgroup の連鎖）の前に拒否する（fail-closed。CRI-2・SEC-1・SUP-14・#4822）。
            if self.pod_shm.is_some() {
                deny_pod_shm_with_elevated_capabilities(&read_self_status()?)?;
            }
            // pid の TARGET（`--pid-target`）も同じ理由で、cgroup の連鎖の前に拒否する（#4819）。
            if self.pid_target.is_some() {
                deny_pid_target_with_elevated_capabilities(&read_self_status()?)?;
            }
            // pasta 構成の前提は cgroup の連鎖の前に確かめる(再検証済みのバイナリが無いまま、またはユーザー定義名の
            // 無いまま pasta を走らせない。固定文言。NET-9・12.4・#1940)。
            self.check_pasta_wiring()?;
            // 起動オプションの矛盾は cgroup の連鎖の前に拒否する（ファイルは読まない純粋な検証。手順 7 が変換の本体）。
            self.container_options.implicit_dev_mounts()?;
            // 確実な層（seccomp の ERRNO 側の USER_NOTIF）の応答者が無い構成は起動しない（fail-closed。SEC-4・#2027）。
            if self.seccomp.is_none() {
                return Err(seccomp_audit_unavailable());
            }
            let support = detect_landlock_abi().map_err(|e| {
                TraitError::new(
                    e.code,
                    "Landlock ABI 6 or newer is required to start a container",
                )
            })?;
            // 厳格モードの縮退は cgroup の連鎖（取り消せないスコープの追記）の前に拒否する。launcher も fork の前に同じ判定を
            // 持つ（観測の時点がずれる場合の多重防御。SEC-4・#2027）。
            precheck_audit_coverage(
                &KernelAuditProbe::read_host(),
                support.audit_mode().into(),
                self.audit_policy,
            )
        }

        fn prepare_cgroup(
            &mut self,
            store: &dyn StateStore,
            observed: &StateRecord,
        ) -> Result<Option<StateRevision>, TraitError> {
            let privilege = self.privilege.clone()?.privilege;
            // 再開の段の文言は固定語彙（パスを含まない）のため、利用者の次の操作が分かるようそのまま渡す。
            let to_trait = |e: fandhe_container_core::cgroups::CgroupError| match e.step {
                CgroupStep::ResumeScope => TraitError::new(e.code, e.message),
                _ => TraitError::new(e.code, "failed to prepare the container cgroup"),
            };
            let detected = if self.pre_evacuated {
                DelegatedCgroup::detect_pre_evacuated()
            } else {
                DelegatedCgroup::detect()
            };
            let delegated = detected
                .map_err(to_trait)?
                .with_companions(&self.companions);
            // 手順 5 の時点の config から `linux.resources` を読み、cgroup v2 の型の計画にする（#2019）。
            // 範囲外の値は create でも拒否済みだが、書き換えに備えここでも同じ変換で検証する。mkdir の前に
            // 失敗させるので後始末は要らない。
            // destination の拒否（create 後の書き換え = TOCTOU）は、本番で最初に拒否される点なので監査へ記録する
            // （#2594・SEC-4・OCI-4）。
            let resources = resource_limits_for_start(
                observed.bundle(),
                observed.status().id(),
                self.rejection_audit.as_ref(),
            )?;
            // CDI は mkdir の前に解決する（未知の名前・未対応の edits・記録との食い違いで止まっても後始末が要らない）。
            self.resolve_cdi(observed.status().id(), observed.bundle())?;
            // hook の実行ファイルの検査も user namespace に入る前のここで行い、検査した fd を launch まで持つ（#5573）。
            // rootful は開かずに進める。開いていない計画は `apply_cdi` が拒否する（hook を落として起動しない）。
            let opened = match &self.cdi {
                Some(cdi) if !matches!(privilege, IsolationPrivilege::RootfulHostRoot) => cdi
                    .open_pre_pivot_hook(
                        observed.status().id(),
                        store.host_state_root().unwrap_or(&self.root),
                        self.rejection_audit
                            .as_ref()
                            .map(|s| (observed.status().id(), s.as_ref())),
                        &self.pre_pivot_report,
                    )?,
                _ => None,
            };
            (self.cdi_hook, self.cdi_hook_dir) = opened.unzip();
            let mut plan = CgroupLimitPlan::for_privilege(privilege);
            if let Some(cdi) = &self.cdi {
                plan = cdi.apply_to_cgroup_plan(plan);
            }
            if let Some(limits) = &resources {
                let resource_plan = ResourceLimitPlan::try_from(limits).map_err(|e| {
                    TraitError::new(
                        e.code,
                        "linux.resources has a value outside the cgroup v2 range",
                    )
                })?;
                plan = plan.with_resources(resource_plan);
            }
            let recorded = if observed.cgroup().is_some() {
                delegated.resume_recorded_scope(store, observed)
            } else {
                delegated.record_scope(store, observed)
            };
            let prepared = recorded.and_then(|r| r.create_cgroup()).map_err(to_trait)?;
            // mkdir の後の段（制限・参加フック）の失敗は core が巻き戻さないため、作った cgroup を消してから返す
            // （削除は有限回の再試行。削除の失敗もエラーに含める。CORE-3）。
            let name = prepared.cgroup().name().clone();
            let start_cgroup = match prepared
                .apply_limits(&self.recorder, &plan)
                .and_then(|l| l.into_join())
            {
                Ok(c) => c,
                Err(e) => {
                    return Err(match remove_named_bounded(&delegated, &name) {
                        Ok(()) => TraitError::new(e.code, "failed to prepare the container cgroup"),
                        Err(code) => TraitError::new(
                            e.code,
                            format!(
                                "failed to prepare the container cgroup; removing it also failed: {}",
                                code.as_str()
                            ),
                        ),
                    });
                }
            };
            let instance = start_cgroup.record().cgroup().map(|c| c.instance());
            // 参加フックは起動のたびに `ContainerCgroup::join_hook` で作り直す（launcher の `cgroup_join_source`。
            // `CgroupJoin` は Clone でなく、restart の再 launch でも使うため）。ここで取り出した最初のフックは使わない。
            let (cgroup, _first_join, _record, _report) = start_cgroup.into_parts();
            self.cgroup = Some(HeldCgroup {
                delegated,
                cgroup: Arc::new(cgroup),
                applied_resources: resources,
            });
            Ok(instance)
        }

        fn build_audit_sink(&mut self) -> Result<(), TraitError> {
            let sink = crate::exec::default_audit_sink(Some(self.root.clone()))?;
            self.audit = Some(Arc::new(sink));
            Ok(())
        }

        /// `--root` 配下の `@container-logs/`（0700。[`crate::logs::container_log_dir`]）に `<id>.log`（既定 1MiB × 3 世代）を
        /// 置く。`logs` コマンド（CLI）が同じ定義で読む（#1543・SUP-7）。
        fn open_log_sink(
            &mut self,
            id: &ContainerId,
        ) -> Result<Option<Arc<dyn LogSink>>, TraitError> {
            use std::os::unix::fs::DirBuilderExt as _;
            let dir = crate::logs::container_log_dir(&self.root);
            match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(_) => {
                    return Err(TraitError::new(
                        ErrorCode::Internal,
                        "failed to create the log directory",
                    ));
                }
            }
            let config = crate::logs::container_log_rotation_config();
            // 起動時の残存ログ掃除が同じ ID のロックを短く保持している窓を覆うため、有界で試し直す（#2760）。
            let sink = crate::logs::open_container_log_sink_waiting(
                &dir,
                id,
                config,
                crate::logs::CONTAINER_LOG_OPEN_LOCK_WAIT,
            )?;
            // 出力先ごとに列と書き手を挟む（FS が止まっても捕捉は止まらない。SUP-7・#4946）。
            // 書き手は最初の追記（start の後）で作られ、start の単一スレッドの区間には居ない。
            use crate::logs::QueuedLogSink;
            let sink: Arc<dyn LogSink> =
                Arc::new(QueuedLogSink::new(Arc::new(sink), "container_logs"));
            let Some(cri_path) = &self.cri_log_path else {
                return Ok(Some(sink));
            };
            // 権限の確認は CRI ログを開く直前に行う（ambient capability つきで利用者指定のパスを開かない。fail-closed）。
            crate::logs::cri::deny_elevated_capabilities(&read_self_status()?)?;
            let cri_sink = crate::logs::cri::CriFileSink::open(cri_path)?;
            let cri_sink: Arc<dyn LogSink> =
                Arc::new(QueuedLogSink::new(Arc::new(cri_sink), "cri_log"));
            Ok(Some(Arc::new(crate::logs::cri::TeeLogSink::new(
                sink, cri_sink,
            ))))
        }

        /// 権限モデル・監査 sink・cgroup の参加フックの源を渡して `ProductionLauncher` を作る
        /// （core の launcher が必須値の欠落を `InvalidArgument` で拒否する）。呼び出しプロセスは child subreaper に
        /// なる。launch の単一スレッド要求は入口が満たす（モジュール doc「手順 8 を入口スレッドで行う理由」）。
        fn build_launcher(&mut self) -> Result<Arc<dyn ProcessLauncher>, TraitError> {
            let (Some(held), Some(audit)) = (self.cgroup.as_ref(), self.audit.as_ref()) else {
                return Err(TraitError::new(
                    ErrorCode::Internal,
                    "the launcher was built before its prerequisites",
                ));
            };
            let source = Arc::clone(&held.cgroup);
            let builder = self.launcher_builder(true)?.audit_sink(Arc::clone(audit));
            #[cfg(feature = "exec-test-support")]
            let builder = match &self.test_pre_pivot_hook {
                Some(hook) => builder.pre_pivot_hook(Arc::clone(hook)),
                None => builder,
            };
            let builder = match &self.exit_audit {
                Some(sink) => builder.exit_audit_sink(Arc::clone(sink)),
                None => builder,
            };
            let builder = match &self.rejection_audit {
                Some(sink) => builder.rejection_audit_sink(Arc::clone(sink)),
                None => builder,
            };
            // 起動オプションの変換（secrets のファイル読み取りを含む）は fork 前の単一スレッドのこの手順で行う。失敗は
            // 手順 5〜7 の他の失敗と同じ経路で後始末される（SUP-12・#2625）。
            let launch_options =
                apply_stdin_option(self.container_options.launch_options()?, self.stdin);
            // pod の共有 `/dev/shm`（`--pod-shm`）の権限は `check_launcher_available`（cgroup の連鎖の前）で確かめ済みだが、
            // 将来 build_launcher だけを呼ぶ経路ができても通らないよう、ここでも同じ検査を行う（多重防御。#4822）。
            if self.pod_shm.is_some() {
                deny_pod_shm_with_elevated_capabilities(&read_self_status()?)?;
            }
            let launch_options = apply_pod_shm(launch_options, self.pod_shm.clone())?;
            // pid の TARGET: 対象の状態記録と launch pidfd から pid ns を fork の前に解決して固定する。失敗は手順 5〜7 の他の失敗と
            // 同じ経路（cgroup の後始末）で処理される（#4819）。restart の再 launch は同じ launcher・同じ固定を使い、再解決しない。
            let launch_options = match &self.pid_target {
                Some(target) => {
                    deny_pid_target_with_elevated_capabilities(&read_self_status()?)?;
                    let store = crate::state::open_default_store(Some(self.root.clone()))?;
                    let source = crate::control::production_exec_pidfd_source(store.as_ref());
                    // この手順は start の作業スレッド（複数スレッド）で走るため、`FileAuditSink` の直接書きは
                    // `isolation_unavailable` で落ちる。pod の join・pasta の再検証と同じく、単一スレッドの時点で構築した
                    // 中継（`rejection_audit`。`ObservedRejectionSink` 包み済み）経由で届ける。中継が無い構成（試験）では
                    // 従来の sink へ縮退し、記録の失敗でも拒否は変わらない（fail-closed。SEC-4・#4819）。
                    let fallback: Arc<dyn AuditSink> = Arc::new(ObservedRejectionSink {
                        inner: Arc::clone(audit),
                        logs: Arc::clone(&self.pasta_logs),
                    });
                    let audit = self.rejection_audit.as_ref().unwrap_or(&fallback);
                    launch_options.with_pid_target(resolve_pid_target(
                        store.as_ref(),
                        source.as_ref(),
                        audit.as_ref(),
                        target,
                    )?)
                }
                None => launch_options,
            };
            // CDI のノードの bind と env。tmpfs・注入との重なりを core が検査するため、それらを決めた後に載せる（#2774）。
            let launch_options = match &self.cdi {
                Some(cdi) => apply_cdi(
                    cdi,
                    launch_options,
                    &self.privilege.clone()?.privilege,
                    self.cdi_hook.is_some(),
                )?,
                None => launch_options,
            };
            // rootless のユーザー定義名(Attachable)のときだけ、exec 前の同期点で holder と pasta を結線する(#1940)。
            let wiring = self.pasta_wiring()?;
            // 手順 4b / 後始末(`prepare_network` / `release_network`)が同じ結線を使えるよう控える。
            self.pasta = wiring.clone();
            let builder = match &wiring {
                Some(w) => builder.netns_attach_hook(w.hook()),
                None => builder,
            };
            let builder = match &self.cdi_hook {
                Some(hook) => {
                    let builder = builder.pre_pivot_hook(Arc::clone(hook));
                    builder.pre_pivot_report(Arc::clone(&self.pre_pivot_report))
                }
                None => builder,
            };
            let launcher = builder
                .launch_options(launch_options)
                .cgroup_join_source(move || source.join_hook())
                .applied_resource_limits(held.applied_resources.clone())
                .build()?;
            let launcher: Arc<dyn ProcessLauncher> = Arc::new(launcher);
            Ok(match wiring {
                Some(w) => w.wrap(launcher),
                None => launcher,
            })
        }

        /// 参加フックの源を持たない `ProductionLauncher` で `recover_interrupted_start` を呼ぶ(launch はしないので
        /// 参加フックは要らない。記録済みの配置で残存を確かめる)。構築は child subreaper 化の副作用を持つが、
        /// 続く手順 7 の launcher の構築も同じ設定にする。
        fn recover_interrupted(
            &mut self,
            store: &dyn StateStore,
            id: &ContainerId,
            timeouts: &StartTimeouts,
        ) -> Result<NoProcessEvidence, TraitError> {
            let audit = crate::exec::default_audit_sink(Some(self.root.clone()))?;
            let launcher: Arc<dyn ProcessLauncher> = Arc::new(
                self.launcher_builder(false)?
                    .audit_sink(Arc::new(audit))
                    .build()?,
            );
            let recovered = recover_interrupted_start_reported(store, &launcher, id, timeouts)?;
            // 回復結果(根拠の内訳)は遅延バッファへ積み、報告の後に出す(単一スレッドの区間では直接出さない。
            // 符号化できなくても回復の成否は変えない。#2245・REPAIR-4)。
            if let Some(line) = recovery_log_line(&recovered) {
                self.pasta_logs.push(line);
            }
            Ok(recovered.evidence())
        }

        fn prepare_network(&mut self, id: &ContainerId) -> Result<(), TraitError> {
            use crate::container_options::network::NetworkSelection;
            // pasta 構成: 起動権の予約を握った今、コンテナ単位のロックの下で置き場所を作る(期限つき。取れなければ
            // 触れずに失敗する。失敗しても `release_network` が自分の分だけ回収する)。
            if let Some(w) = &self.pasta {
                self.pasta_prepare_attempted = true;
                w.prepare(Instant::now() + PASTA_PREPARE_BUDGET)?;
            }
            let network = self.container_options.network();
            // 文書に network が無い(従来のコンテナ・plugin-cri)なら何もしない。
            let Some(selection) = network.selection() else {
                return Ok(());
            };
            if matches!(selection, NetworkSelection::Host) {
                // 作業スレッドが start の入口の netns と同じであることを確かめる(多重防御。fail-closed)。
                let baseline = self.netns_baseline.ok_or_else(|| {
                    TraitError::new(
                        ErrorCode::FailedPrecondition,
                        "the host network namespace baseline is unavailable",
                    )
                })?;
                fandhe_container_net::network_mode::host::HostNetns::detect(baseline)
                    .map_err(|e| crate::container_options::network::net_error_to_trait(&e))?;
            }
            let selection =
                crate::container_options::etc_files::prepare_etc_files(&self.root, id, network)?;
            if !selection.is_empty() {
                self.etc_created = Some(id.clone());
            }
            Ok(())
        }

        fn release_network(&mut self) -> Result<(), TraitError> {
            // pasta の置き場所は、起動権の予約を握っている間に(コンテナ単位のロックの下で)回収する。
            let pasta = match (
                &self.pasta,
                std::mem::take(&mut self.pasta_prepare_attempted),
            ) {
                (Some(w), true) => w.discard(),
                _ => Ok(()),
            };
            let etc = match self.etc_created.take() {
                Some(id) => crate::container_options::etc_files::discard_etc_files(&self.root, &id),
                None => Ok(()),
            };
            pasta.and(etc)
        }

        #[cfg(feature = "net-plugin")]
        fn network_attach_mode(&self) -> NetworkAttachMode {
            if self.container_options.network().is_bridge() {
                NetworkAttachMode::Plugin
            } else {
                NetworkAttachMode::None
            }
        }

        #[cfg(feature = "net-plugin")]
        fn attach_network(
            &mut self,
            id: &ContainerId,
            until: Instant,
        ) -> Result<NetnsJoinTarget, TraitError> {
            use crate::container_options::network::NetworkSelection;
            let audit = self.rejection_audit.as_ref().or(self.audit.as_ref());
            let (Some(NetworkSelection::Named(name)), Some(audit)) =
                (self.container_options.network().selection(), audit)
            else {
                return Err(TraitError::new(
                    ErrorCode::Internal,
                    "the network was attached before its prerequisites",
                ));
            };
            let options = self.container_options.network();
            let network = bridge_network(&self.root, name, options, id, &self.pasta_logs, until)?;
            let plugin =
                crate::net_plugin_launch::verify_net_plugin(audit.as_ref(), &self.recorder)?;
            self.attach_verified(plugin, network, id, until)
        }

        #[cfg(feature = "net-plugin")]
        fn detach_network(&mut self) -> Result<(), TraitError> {
            self.net_attachment.detach(tell_network_deleted)
        }

        #[cfg(feature = "net-plugin")]
        fn hand_over_network(&mut self) -> DetachNetwork {
            let mut held = std::mem::take(&mut self.net_attachment);
            Box::new(move || held.detach(tell_network_deleted))
        }

        fn network_log_mode(&self) -> Option<&'static str> {
            matches!(
                self.container_options.network().selection(),
                Some(crate::container_options::network::NetworkSelection::Host)
            )
            .then_some("host")
        }

        fn release_cgroup(&mut self) -> Result<(), TraitError> {
            if let Some(held) = self.cgroup.as_ref() {
                held.delegated.remove_child(&held.cgroup).map_err(|e| {
                    TraitError::new(e.code, "failed to remove the container cgroup")
                })?;
            }
            // cgroup が消えた後は hook の子も居ない。この start が作った場所だけを消す（予約の解放の後でも、同じ ID の別の
            // start の場所には触れない）。消せなければ delete が消すため、後始末の成否には含めない。
            if let Some(Err(e)) = self.cdi_hook_dir.take().map(|dir| dir.remove()) {
                let code = crate::cdi_start::apply_error(e).code();
                log_event("cdi_hook_dir_release_failed", Some(code));
            }
            Ok(())
        }
    }
    /// 準備途中の cgroup の削除の試行回数と間隔（全体で数百 ms。有限）。
    const CGROUP_REMOVE_ATTEMPTS: u32 = 5;
    const CGROUP_REMOVE_RETRY_INTERVAL: Duration = Duration::from_millis(50);

    /// 名前で開き直したコンテナ用 cgroup を、有限回の再試行で消す（既に無ければ成功）。失敗はそのコード。
    fn remove_named_bounded(
        delegated: &DelegatedCgroup,
        name: &fandhe_container_core::cgroups::CgroupName,
    ) -> Result<(), ErrorCode> {
        let mut last = ErrorCode::Internal;
        for attempt in 1..=CGROUP_REMOVE_ATTEMPTS {
            let result = match delegated.open_child(name) {
                Ok(None) => return Ok(()),
                Ok(Some(child)) => delegated.remove_child(&child),
                Err(e) => Err(e),
            };
            match result {
                Ok(()) => return Ok(()),
                Err(e) => last = e.code,
            }
            if attempt < CGROUP_REMOVE_ATTEMPTS {
                std::thread::sleep(CGROUP_REMOVE_RETRY_INTERVAL);
            }
        }
        log_event("cgroup_remove_failed", Some(last));
        Err(last)
    }

    /// 結果チャネル（stdout）を複製して取り、FIFO であることを確かめる（std の安全な API のみ）。
    fn open_result_channel() -> Result<File, TraitError> {
        let fd = std::io::stdout()
            .as_fd()
            .try_clone_to_owned()
            .map_err(|_| {
                TraitError::new(ErrorCode::InvalidArgument, "result channel is unavailable")
            })?;
        let file = File::from(fd);
        let is_fifo = file
            .metadata()
            .map(|m| m.file_type().is_fifo())
            .unwrap_or(false);
        if !is_fifo {
            return Err(TraitError::new(
                ErrorCode::InvalidArgument,
                "stdout must be a pipe for the result channel",
            ));
        }
        Ok(file)
    }

    impl BoundedWriter<File> {
        /// 結果チャネル（検査済みの FIFO）を包む。スレッドを作れなければ [`write_report_without_waiting`] で書く。
        fn for_result_channel(fifo: File, deadline: Duration) -> Self {
            Self {
                without_thread: Some(write_report_without_waiting),
                ..Self::new(fifo, deadline)
            }
        }
    }

    // `MAX_REPORT_LEN` 以下の報告は、1 回の書き込みで全部届くか、1 バイトも届かないかのどちらか（SUP-1・#5734）。
    const _: () = assert!(crate::start_contract::MAX_REPORT_LEN <= crate::sys::PIPE_BUF);

    /// 報告 1 行を、`O_NONBLOCK` で開き直した FIFO へ呼び出し元のスレッドで書く（REPAIR-4・REPAIR-5・ERR-1・#5734）。
    ///
    /// - `MAX_REPORT_LEN` を超える `data` は、途中で切れ得るため書かずに `InvalidInput` を返す
    /// - 待たない: 満杯なら `WouldBlock`、読み手がいなければ `BrokenPipe` を返し、再試行しない
    /// - 開き直せない（`/proc` が無い・権限が無い）ときは、何も書かずスレッドの生成の失敗を返す
    /// - 共有の記述のフラグは変えない。開き直した記述は `O_CLOEXEC`（std の既定）で、どの経路でも戻る前に閉じる
    /// - plugin-cri の `reopen_pipe_nonblocking` と同じ形
    fn write_report_without_waiting(fifo: &File, data: &[u8]) -> std::io::Result<()> {
        use std::os::fd::AsRawFd as _;
        use std::os::unix::fs::OpenOptionsExt as _;

        if data.len() > crate::start_contract::MAX_REPORT_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "start report exceeds the length limit",
            ));
        }
        let mut own = File::options()
            .write(true)
            .custom_flags(crate::container_options::env::O_NONBLOCK)
            .open(format!("/proc/self/fd/{}", fifo.as_raw_fd()))
            .map_err(|_| write_thread_unavailable())?;
        if own.write(data)? == data.len() {
            Ok(())
        } else {
            Err(std::io::ErrorKind::WriteZero.into())
        }
    }

    /// `/proc/self/task` のスレッド数が 1 か（`oci_runtime::start` の前提）。
    fn is_single_threaded() -> bool {
        std::fs::read_dir("/proc/self/task")
            .map(|d| d.take(2).count() == 1)
            .unwrap_or(false)
    }

    /// 手順 2b: `id` のレコードがあるときだけ supervisor ログ（`<root>/@supervisor-logs/<id>.log`）を開き、
    /// `stderr_sink` の書き先へ差し込む（#2067・REPAIR-4）。
    ///
    /// レコードが無い（`NotFound`）場合は何もせず先へ進む（詳細なエラーは手順 3 が報告する。打ち間違えた ID のために
    /// `delete` で消せないログを作らない）。レコードの取得が `Timeout` 等で失敗したら保存先を確定できないため
    /// 失敗として返す。開くのに失敗したら呼び出し側が fail-closed で報告する（ログ喪失を黙って
    /// 許さない。同じ ID の supervisor が生存中なら `FailedPrecondition`）。
    ///
    /// 状態ストアの取得とログのディレクトリ走査・ローテーション・`sync_dir` は保存先の I/O が止まりうるため、
    /// 作業スレッドで行い `until` まで待つ（REPAIR-5）。成功時は作業スレッドを `join` で終了させてから返すため、
    /// 後続の `oci_runtime::start` の単一スレッド要求を満たす。期限超過時は `Timeout` を返す（作業スレッドは
    /// 残るが、呼び出し側は launch せず失敗を報告して終わる）。
    fn prepare_supervisor_log(
        store: &Arc<dyn StateStore>,
        root: &std::path::Path,
        id: &ContainerId,
        until: Option<Instant>,
    ) -> Result<(), TraitError> {
        let (store, root, id) = (Arc::clone(store), root.to_path_buf(), id.clone());
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::Builder::new()
            .name("fandhe-suplog".into())
            .spawn(move || {
                let _ = tx.send(open_supervisor_log(&store, &root, &id));
            })
            .map_err(|_| {
                TraitError::new(
                    ErrorCode::Internal,
                    "failed to spawn the log prepare worker",
                )
            })?;
        let until = until.map(|d| d.checked_sub(REPORT_RESERVE).unwrap_or(d));
        let limit = write_limit(LOG_PREPARE_DEADLINE, until, Instant::now());
        match rx.recv_timeout(limit) {
            Ok(result) => {
                // 送信は作業スレッドの最後の処理。join で OS スレッドの終了まで確認する（単一スレッドの回復）。
                let _ = handle.join();
                result
            }
            Err(_) => Err(TraitError::new(
                ErrorCode::Timeout,
                "supervisor log preparation timed out",
            )),
        }
    }

    /// 手順 2c: 起動オプション文書を読んで検証済みの [`ContainerOptions`] にする(#2713)。文書が無ければ `Ok(None)`。
    ///
    /// ストアの `host_state_root()`(検査済み。CLI の create が文書を書いた場所と同じ)を優先する。読み取りは状態ルートの
    /// I/O が止まりうるため作業スレッドで行い `until` まで待つ(REPAIR-5)。成功時は `join` でスレッドの終了まで確認してから
    /// 返す。期限超過は `Timeout`(作業スレッドは残るが、呼び出し側は手順 4 で止まり launch しない)。
    ///
    /// 戻り値の 2 つ目は、文書を照合した状態記録の作成世代(記録が無い・世代なしは `None`)。呼び出し側が deps に覚えさせ、
    /// 手順 3 の観測と照合する(SEC-1)。
    fn prepare_container_options_with_generation(
        store: &Arc<dyn StateStore>,
        root: &std::path::Path,
        id: &ContainerId,
        until: Option<Instant>,
        logs: &Arc<crate::pasta_attach::PastaLogBuffer>,
    ) -> OptionsPrepared {
        let (root, id) = (supervisor_log_root(store, root).to_path_buf(), id.clone());
        let store = Arc::clone(store);
        let worker_logs = Arc::clone(logs);
        let worker_id = id.clone();
        run_options_worker(
            move || {
                read_generation_checked_document(&store, &root, &worker_id).and_then(
                    |(doc, rec)| {
                        doc.map(|d| {
                            options_with_verified_pasta(&d, &worker_id, &worker_logs, &root)
                        })
                        .transpose()
                        .map(|o| (o, rec))
                    },
                )
            },
            until,
            logs,
            &id,
        )
    }

    /// 手順 2c の期限超過で報告する固定の message。コードは `TIMEOUT` に固定し、残りの期限の配分で `INTERNAL` と
    /// 揺らさない(SEC-4・REPAIR-4・REPAIR-5・#3509)。
    const OPTIONS_PREPARE_TIMEOUT_MESSAGE: &str = "container options preparation timed out";

    /// 2c の作業スレッドの結果(文書から作った options と照合した世代)。
    type OptionsOutcome = Result<(Option<ContainerOptions>, Option<String>), TraitError>;

    /// 2c の作業スレッド `fandhe-supopt` を起動し、`until`(報告の予約を引いた値)まで待つ(試験で本体を差し替えられる)。
    ///
    /// 期限超過では `pasta_verify`(`result:"timeout"`)を遅延バッファへ 1 度だけ積み(報告の後に flush が出す)、
    /// 未回収の作業スレッドを [`UnjoinedOptionsWorker`] で返す。ここで新しく待たないので報告の期限は延びない(REPAIR-5・#3431)。
    fn run_options_worker<F>(
        work: F,
        until: Option<Instant>,
        logs: &Arc<crate::pasta_attach::PastaLogBuffer>,
        id: &ContainerId,
    ) -> OptionsPrepared
    where
        F: FnOnce() -> OptionsOutcome + Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = match std::thread::Builder::new()
            .name("fandhe-supopt".into())
            .spawn(move || {
                let _ = tx.send(work());
            }) {
            Ok(h) => h,
            Err(_) => {
                return OptionsPrepared {
                    result: Err(TraitError::new(
                        ErrorCode::Internal,
                        "failed to spawn the container options worker",
                    )),
                    unjoined: None,
                };
            }
        };
        let until = until.map(|d| d.checked_sub(REPORT_RESERVE).unwrap_or(d));
        let limit = write_limit(LOG_PREPARE_DEADLINE, until, Instant::now());
        match rx.recv_timeout(limit) {
            Ok(result) => {
                let _ = handle.join();
                OptionsPrepared {
                    result,
                    unjoined: None,
                }
            }
            Err(_) => {
                // 作業スレッドを join できない。報告後に有界で回収できるよう rx と handle を残す。
                crate::pasta_attach::log_pasta_verify_timeout(
                    logs,
                    id.as_str(),
                    limit,
                    logs.verify_started(),
                );
                OptionsPrepared {
                    result: Err(TraitError::new(
                        ErrorCode::Timeout,
                        OPTIONS_PREPARE_TIMEOUT_MESSAGE,
                    )),
                    unjoined: Some(UnjoinedOptionsWorker { rx, handle }),
                }
            }
        }
    }

    /// 手順 2c の結果(世代つき)と、期限超過で回収できなかった作業スレッド。
    struct OptionsPrepared {
        result: OptionsOutcome,
        unjoined: Option<UnjoinedOptionsWorker>,
    }

    /// 期限超過で join できなかった 2c の作業スレッド。`run_main_inner` が報告の後に [`Self::drain`] で有界に回収する。
    struct UnjoinedOptionsWorker {
        rx: std::sync::mpsc::Receiver<OptionsOutcome>,
        handle: std::thread::JoinHandle<()>,
    }

    /// 報告の後に作業スレッドを待つ上限(再検証の `--version` の期限 2 秒に余裕 1 秒。REPAIR-5・#3431)。
    #[doc(hidden)]
    pub const LATE_DRAIN_BUDGET: Duration = Duration::from_secs(3);

    impl UnjoinedOptionsWorker {
        /// `budget` まで結果を待つ。届けば join して `true`(結果の値は捨てる。start は拒否済みで、改ざんの印と
        /// 遅延ログは作業スレッドが `PastaLogBuffer` へ置き済み)。届かなければ `false`(残りの行・印は出せず、
        /// 期限超過の行が終端の記録になる)。
        fn drain(self, budget: Duration) -> bool {
            match self.rx.recv_timeout(budget) {
                Ok(_) => {
                    let _ = self.handle.join();
                    true
                }
                Err(_) => false,
            }
        }
    }

    /// 文書を検証済みの [`ContainerOptions`] にし、`pasta` の記録があれば起動時に再検証する(NET-9・PLUG-11・12.4・#1940)。
    ///
    /// 再検証(パスの辿り直し → 識別の照合 → `--version`)は作業スレッドの中で行い、期限は 2c の待ちに含まれる。
    /// 通ったバイナリだけを options に持たせる(exec に使えるのはこれだけ)。失敗は固定文言のまま返し、手順 4 が
    /// cgroup に触れる前に止める。結果は `pasta_verify` として遅延バッファへ積む(改ざんの疑いの印は `PastaLogBuffer::set_tamper` に置き、監査への配送は入口の `record_pasta_tamper` が行う。#3330 で実装済み)。
    fn options_with_verified_pasta(
        doc: &crate::container_options::document::ContainerOptionsDocument,
        id: &ContainerId,
        logs: &crate::pasta_attach::PastaLogBuffer,
        state_root: &std::path::Path,
    ) -> Result<ContainerOptions, TraitError> {
        let options = doc.to_container_options()?;
        // ユーザー定義名の定義が create 後に消えていないかを、pasta の再検証(子プロセスの起動)より前に確かめる
        // (NET-6・NET-9・D10・#3329)。
        if let Some(crate::container_options::network::NetworkSelection::Named(name)) =
            options.network().selection()
        {
            use crate::container_options::network_definition;
            let lock_timeout = NETWORK_DEFINITION_LOCK_TIMEOUT;
            let read = read_named_definition(state_root, name, id, logs, lock_timeout);
            match read.and_then(|d| network_definition::require_pasta(&d)) {
                Ok(()) => {}
                // rootful の bridge（NET-1・D12）。pasta の記録がある文書は、feature が無いときと同じく拒否する。
                #[cfg(feature = "net-plugin")]
                Err(network_definition::DefinitionCheck::NotPasta) if doc.pasta().is_none() => {
                    return bridge_options(options, &read_self_status()?);
                }
                Err(e) => return Err(map_definition_check(e)),
            }
        }
        let started = Instant::now();
        if doc.pasta().is_some() {
            // 期限超過の行の `stage` を決める印(#3431)。
            logs.mark_verify_started();
        }
        match crate::container_options::pasta::reverify_recorded_pasta(doc) {
            Ok(None) => Ok(options),
            Ok(Some(binary)) => {
                crate::pasta_attach::log_pasta_verify(
                    logs,
                    id.as_str(),
                    Ok(binary.version().as_yyyymmdd()),
                    started.elapsed(),
                );
                Ok(options.with_pasta_binary(binary))
            }
            Err(e) => {
                let te = e.trait_error();
                if let Some(rejection) = e.tamper_rejection() {
                    logs.set_tamper(rejection);
                }
                crate::pasta_attach::log_pasta_verify(
                    logs,
                    id.as_str(),
                    Err((te.code(), e.tamper_suspected())),
                    started.elapsed(),
                );
                Err(te)
            }
        }
    }

    /// 定義が bridge の起動を、plugin-net への接続の対象にする（NET-1・SEC-1・D12）。`status` は `/proc/self/status` の本文。
    ///
    /// - エラー: 接続に要る capability が足りないときと、`status` を読み解けないときは `FailedPrecondition`（接続へ進まない）。
    ///   足りないときの文言は、定義の見直しでは直らないと分かるように定義の不一致と分ける。足りない capability の名前は
    ///   載せない（ERR-1・#6128）
    #[cfg(feature = "net-plugin")]
    fn bridge_options(
        options: ContainerOptions,
        status: &str,
    ) -> Result<ContainerOptions, TraitError> {
        if !crate::net_plugin_rpc::holds_net_plugin_capabilities(status)? {
            return Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "supervisor lacks the privileges to connect the container network",
            ));
        }
        let network = options.network().clone().with_bridge()?;
        Ok(options.with_network(network))
    }

    /// 定義の照合の共有ロックの待ちの上限。2c の予算(5 秒 − 報告の予約 1 秒)に、pasta の `--version`(2 秒)と
    /// 合わせて収める(REPAIR-5)。
    const NETWORK_DEFINITION_LOCK_TIMEOUT: Duration = Duration::from_secs(1);

    /// 定義の照合の失敗を start の失敗へ写す。コンテナの記録はあるので、定義の消失は `FailedPrecondition`
    /// (`NotFound` だとコンテナの不在と区別できない)。入力値を含めない固定文言。改ざんではないため SEC-4 の
    /// 監査には記録しない。
    fn map_definition_check(
        c: crate::container_options::network_definition::DefinitionCheck,
    ) -> TraitError {
        use crate::container_options::network_definition::DefinitionCheck as D;
        match c {
            D::Missing => TraitError::new(
                ErrorCode::FailedPrecondition,
                "network definition no longer exists",
            ),
            D::NotPasta => TraitError::new(
                ErrorCode::FailedPrecondition,
                "network definition does not match the container",
            ),
            D::Store(e) => crate::net_error::net_error_to_trait_keeping_code(&e),
        }
    }

    /// 接続先のサブネットを定義ストアから読み、`options` の公開するポートと組にする（NET-1・NET-3・D12）。plugin が作成の
    /// ときに同じ定義と照合する。
    ///
    /// - `until`: 接続の期限。ロックの待ちは、作成と接続に要る分（[`NETWORK_REQUEST_RESERVE`]）を引いた残りまで（REPAIR-5）
    /// - エラー: 定義が消えたか bridge でなければ `FailedPrecondition`、公開できない `-p` は `InvalidArgument`。何も作らない
    #[cfg(feature = "net-plugin")]
    fn bridge_network(
        state_root: &std::path::Path,
        name: &fandhe_container_net::network::NetworkName,
        options: &crate::container_options::network::NetworkOptions,
        id: &ContainerId,
        logs: &crate::pasta_attach::PastaLogBuffer,
        until: Instant,
    ) -> Result<crate::net_plugin_start::BridgeNetwork, TraitError> {
        use crate::container_options::network_definition::DefinitionCheck;
        use fandhe_container_core::traits::{IpCidr, NetworkName};
        use fandhe_container_net::network_store::InstallMode;
        let lock_timeout = until
            .saturating_duration_since(Instant::now())
            .saturating_sub(NETWORK_REQUEST_RESERVE);
        let def = read_named_definition(state_root, name, id, logs, lock_timeout)
            .map_err(map_definition_check)?;
        let InstallMode::Bridge { subnet } = def.install() else {
            return Err(map_definition_check(DefinitionCheck::NotPasta));
        };
        Ok(crate::net_plugin_start::BridgeNetwork {
            name: NetworkName::new(name.as_str())?,
            subnet: IpCidr::new(subnet.addr(), subnet.prefix_len())?,
            publish: options.port_publishes()?,
        })
    }

    /// 接続の期限のうち、作成（始めるのに要る 3 秒）と接続（9 秒）のために残す長さ（D15）。
    #[cfg(feature = "net-plugin")]
    const NETWORK_REQUEST_RESERVE: Duration = Duration::from_secs(12);

    /// 文書の `network <名前>` の定義を読み直す(読み取りのみ。`PastaAttachHook` には入れない)。
    fn read_named_definition(
        state_root: &std::path::Path,
        name: &fandhe_container_net::network::NetworkName,
        id: &ContainerId,
        logs: &crate::pasta_attach::PastaLogBuffer,
        lock_timeout: Duration,
    ) -> Result<
        fandhe_container_net::network_store::NetworkDefinition,
        crate::container_options::network_definition::DefinitionCheck,
    > {
        // 定義ストアの open / get の成否と所要時間を、照合の後に遅延ログへ積む(REPAIR-4)。
        let collector = Arc::new(crate::pasta_attach::CollectNetOps::default());
        let result = crate::container_options::network_definition::read_definition(
            state_root,
            name,
            lock_timeout,
            Some(Arc::clone(&collector) as Arc<dyn fandhe_container_net::instrument::NetOpRecorder>),
        );
        crate::pasta_attach::log_network_store_ops(logs, id.as_str(), &collector.take());
        result
    }

    /// 起動オプション文書を読み、状態記録の作成世代と照合する(作業スレッドで実行する。#2713・SEC-1)。
    ///
    /// 記録が無い(`NotFound`)ときは文書を採用しない(後続の手順が記録の不在を報告する)。ほかの取得失敗はそのまま返す。
    fn read_generation_checked_document(
        store: &Arc<dyn StateStore>,
        root: &std::path::Path,
        id: &ContainerId,
    ) -> Result<
        (
            Option<crate::container_options::document::ContainerOptionsDocument>,
            Option<String>,
        ),
        TraitError,
    > {
        use crate::container_options::store as options;
        let doc = options::read(root, id)?;
        let recorded = match store.get(&GetStateRequest::new(id.clone())) {
            Ok(record) => record
                .annotations()
                .get(options::GENERATION_ANNOTATION)
                .map(str::to_owned),
            Err(e) if e.code() == ErrorCode::NotFound => return Ok((None, None)),
            Err(e) => return Err(e),
        };
        let selected = options::select_document(doc, recorded.as_deref())?;
        Ok((selected, recorded))
    }

    /// [`prepare_supervisor_log`] の本体（作業スレッドで実行する）。
    fn open_supervisor_log(
        store: &Arc<dyn StateStore>,
        root: &std::path::Path,
        id: &ContainerId,
    ) -> Result<(), TraitError> {
        if !record_exists(store.as_ref(), id)? {
            return Ok(());
        }
        // ストアが受理した（親 symlink 解決済みの）状態ルートの下に置く。生の `--root` だと、ストアは受理するのに
        // RotatingFileSink が root 所有でない symlink を拒否して fail-closed になる。ストアが示せなければ引数を使う。
        let log_root = supervisor_log_root(store, root);
        let writer = crate::supervisor_log::open(log_root, id)?;
        crate::stderr_sink::install_stderr_writer(Box::new(writer))
    }

    /// `id` のレコードがあるか。`NotFound` だけを「なし」とし、`Timeout`（`@lock` 待ち）等の取得失敗は
    /// 保存先を確定できないのでそのまま返す（ログが null の stderr へ流れるのを防ぐ fail-closed。#2067・REPAIR-4）。
    fn record_exists(store: &dyn StateStore, id: &ContainerId) -> Result<bool, TraitError> {
        match store.get(&GetStateRequest::new(id.clone())) {
            Ok(_) => Ok(true),
            Err(e) if e.code() == ErrorCode::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// supervisor ログを置く状態ルート。ストアの `host_state_root()`（検査済み）を優先し、無ければ引数の root。
    fn supervisor_log_root<'a>(
        store: &'a Arc<dyn StateStore>,
        root: &'a std::path::Path,
    ) -> &'a std::path::Path {
        store.host_state_root().unwrap_or(root)
    }

    /// 確実な層の記録先を作れないときの拒否（固定文言。元のエラーの詳細は載せない。SEC-4・#2027）。
    fn seccomp_audit_unavailable() -> TraitError {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "the seccomp audit record path is unavailable",
        )
    }

    /// 確実な層（seccomp の ERRNO 側 43 件を USER_NOTIF で記録する経路）の記録先が作れたかを判定する（純関数）。
    /// 作れなければ `FailedPrecondition` で起動を拒否する（fail-closed。記録先なしで続行しない。SEC-4・#2027）。
    pub(crate) fn require_seccomp_audit_sink(
        sink: Result<Arc<dyn AuditSink>, ErrorCode>,
    ) -> Result<Arc<dyn AuditSink>, TraitError> {
        sink.map_err(|_| seccomp_audit_unavailable())
    }

    /// 手順 4 の前倒し判定（純関数）。カーネル監査頼みの層が縮退していて、方針が厳格なら拒否する（SEC-4・#2027）。
    pub(crate) fn precheck_audit_coverage(
        probe: &KernelAuditProbe,
        landlock: fandhe_container_core::launch_isolation::RecordedLandlockAudit,
        policy: AuditCoveragePolicy,
    ) -> Result<(), TraitError> {
        assess(probe, landlock).enforce(policy)
    }

    /// supervisor の bin の入口（`src/main.rs` から呼ぶ）。`args` はプログラム名を除いた argv。
    ///
    /// 終了の前に、それまでの stderr のログが書かれるのを期限つきで待つ（読み手が止まっていても期限で終わる）。
    pub fn run_main<I: IntoIterator<Item = OsString>>(args: I) -> ExitCode {
        let code = run_main_inner(args);
        let _ = crate::stderr_sink::flush_stderr(STDERR_DEADLINE);
        code
    }

    /// 2c の結果から deps を作った後の共通経路: 改ざんの印の配送(2c が戻った場合)→ `run_start_until` →
    /// 拒否時の報告後の始末(`finish_after_refused_start`)。本番の入口 `run_main_inner` と、試験用の継ぎ目
    /// `run_start_after_options_worker_for_test` の両方がここだけを通る(順序と上限を 1 か所で保つ。
    /// SEC-4・NET-9・REPAIR-5・REPAIR-3・#3431・#3473)。
    #[allow(
        clippy::too_many_arguments,
        reason = "本番の入口と試験用の継ぎ目で共有する手順で、各引数は別の所有者の資源のため束ねない"
    )]
    fn start_after_options(
        unjoined_options: Option<UnjoinedOptionsWorker>,
        deps: Box<dyn StartDeps + Send>,
        audit: Option<&Arc<dyn AuditSink>>,
        id: &ContainerId,
        pasta_logs: &Arc<crate::pasta_attach::PastaLogBuffer>,
        store: &Arc<dyn StateStore>,
        req: &StartRequest,
        timeouts: &StartTimeouts,
        deadline: Option<Instant>,
        out: &mut dyn Write,
    ) -> Result<Running, NonZeroU8> {
        // 2c の再検証が改ざんの疑いで拒否していたら監査へ配送する(作業スレッドは join 済みで単一スレッド。SEC-4・#3330)。
        // 2c が期限超過で作業スレッドが残るときは、ここでは取り出さない(report の前に残り期限や REPORT_RESERVE を
        // 配送待ちで食わず、report 後の回収側 `finish_after_refused_start` が印を取り出す。SEC-4・REPAIR-5・#3431)。
        if let Some(w) = unjoined_options {
            // 2c の期限超過は手順 3 以降へ進まず、残りの期限の配分に依らず `TIMEOUT` を 1 行報告して止まる
            // (2b の期限超過と同じ形。未回収の作業スレッドを残したまま回復の launcher を組まない。
            // 手順 3 の中断起動の回復は次の start が行う。計測行は 2b と揃えて出さない: `start_metrics` の区間は
            // 手順 3〜8 で、手順 3 より前の失敗は混ぜない。2c の期限超過の記録は `pasta_verify`(timeout)の構造化ログと
            // 報告行が担う。入口全体の件数は呼び出し側の計測が担い、別の操作名は足さない（#3572）。SEC-4・REPAIR-4・REPAIR-5・NET-9・#3509)。
            let err = op_err(TraitError::new(
                ErrorCode::Timeout,
                OPTIONS_PREPARE_TIMEOUT_MESSAGE,
            ));
            report(out, &StartReport::failed(&err));
            deps.flush_deferred_logs();
            drop(deps);
            finish_after_refused_start(Some(w), audit, id, pasta_logs, LATE_DRAIN_BUDGET);
            return Err(err.exit_code());
        }
        record_pasta_tamper(audit, id, pasta_logs, deadline);
        match run_start_until(
            deps,
            store,
            &Arc::new(OpRecorder::new()),
            req,
            timeouts,
            deadline,
            out,
        ) {
            Ok(r) => Ok(r),
            Err(code) => {
                // deps が戻らない終わり方（作業スレッドの起動失敗・戻らない作業スレッド）の後ろ盾。
                // 取り出しで空になるため、ほかの経路で出し済みなら何も出さない（#3359・SEC-4）。
                // 2c の期限超過は上で短絡済み(#3509)。ここへ来るのは作業スレッドが残っていない経路だけ。
                finish_after_refused_start(None, audit, id, pasta_logs, LATE_DRAIN_BUDGET);
                Err(code)
            }
        }
    }

    /// 試験専用の継ぎ目: 2c の作業スレッドの本体 `work` と deps の組み立て `deps_for` だけを差し替え、期限超過の
    /// 待ち・報告・報告後の回収・改ざんの印の監査配送・遅延ログの flush は本番と同じ `start_after_options` を通す。
    /// `deps_for` には 2c の失敗(期限超過なら `Timeout`)が渡る。本番の入口には使わない(SEC-4・NET-9・REPAIR-5・#3473)。
    #[cfg(feature = "exec-test-support")]
    #[doc(hidden)]
    #[allow(
        clippy::too_many_arguments,
        reason = "本番の入口と同じ資源を試験から差し替えるため束ねない"
    )]
    pub fn run_start_after_options_worker_for_test<W, D>(
        work: W,
        deps_for: D,
        logs: &Arc<crate::pasta_attach::PastaLogBuffer>,
        audit: Option<&Arc<dyn AuditSink>>,
        store: &Arc<dyn StateStore>,
        req: &StartRequest,
        timeouts: &StartTimeouts,
        deadline: Option<Instant>,
        out: &mut dyn Write,
    ) -> Result<Running, NonZeroU8>
    where
        W: FnOnce() -> Result<(), TraitError> + Send + 'static,
        D: FnOnce(Option<TraitError>) -> Box<dyn StartDeps + Send>,
    {
        let OptionsPrepared { result, unjoined } = run_options_worker(
            move || work().map(|()| (None, None)),
            deadline,
            logs,
            req.id(),
        );
        let deps = deps_for(result.err());
        start_after_options(
            unjoined,
            deps,
            audit,
            req.id(),
            logs,
            store,
            req,
            timeouts,
            deadline,
            out,
        )
    }

    fn run_main_inner<I: IntoIterator<Item = OsString>>(args: I) -> ExitCode {
        // 0a: 継承 fd（fd 3 以降）を閉じる（特権ランチャーと同じ処理。SEC-1・SUP-14・#2070）。CLI の直接起動は
        // CLOEXEC の無い親由来の fd を閉じないため、ここで契約上の fd 0〜2 だけにする。結果チャネルの複製
        // （F_DUPFD_CLOEXEC で 3 以上の fd を作る）より前でなければ結果チャネルを壊すため、最初の文に置く。
        // 失敗しても結果チャネルは試み、開けたら INTERNAL を報告して起動へ進まない（fail-closed）。
        let close_result = crate::sys::close_fds_from(crate::start_contract::FIRST_INHERITED_FD);
        // 0a の続き: fd 0〜2 が閉じていれば結果チャネルを信用できないため、使わず stderr（開いていれば）の JSON だけで終わる
        // （SEC-1・SUP-14・#2132）。Rust std は Linux で `main` の前に閉じた fd 0〜2 を `/dev/null` で埋めるので、実 bin では
        // 通常ここへ届かない（std の初期化を通らない入口からの呼び出しへの backstop）。埋められた fd 1 は
        // `open_result_channel` の FIFO 検査が拒否する。
        if let Err(e) = check_stdio_open(crate::sys::fd_is_open) {
            let err = op_err(e);
            let mut line = Vec::new();
            if err.write_json_line(&mut line).is_ok() {
                let _ = crate::stderr_sink::stderr().emit_and_wait(line, STDERR_DEADLINE);
            }
            return ExitCode::from(err.exit_code().get());
        }
        // 0: 結果チャネル。不正なら報告できないので stderr に固定スキーマの JSON を出して終わる。
        let mut out = match open_result_channel() {
            Ok(f) => BoundedWriter::for_result_channel(f, REPORT_WRITE_DEADLINE),
            Err(e) => {
                let err = op_err(e);
                let mut line = Vec::new();
                if err.write_json_line(&mut line).is_ok() {
                    // 期限つき（stderr の読み手が止まっていても終了できる。REPAIR-5）。
                    let _ = crate::stderr_sink::stderr().emit_and_wait(line, STDERR_DEADLINE);
                }
                return ExitCode::from(err.exit_code().get());
            }
        };
        let fail = |out: &mut BoundedWriter<File>, err: OciRuntimeError| -> ExitCode {
            if write_report(out, &StartReport::failed(&err)).is_err() {
                log_event("report_failed", None);
            }
            ExitCode::from(err.exit_code().get())
        };
        if let Err(e) = close_result {
            return fail(
                &mut out,
                op_err(TraitError::new(
                    ErrorCode::Internal,
                    format!("closing inherited fds failed: {}", e.kind()),
                )),
            );
        }
        // 0b: execve は dumpable を 1 に戻す。特権ランチャー経由（ambient capability・AT_SECURE なし）で昇格した
        // supervisor を同一 uid の親が ptrace して capability を奪えないよう、入口で改めて 0 にする（SUP-14・#1719）。
        if let Err(e) = crate::sys::set_dumpable(false) {
            return fail(
                &mut out,
                op_err(TraitError::new(
                    ErrorCode::Internal,
                    format!("PR_SET_DUMPABLE failed: {}", e.kind()),
                )),
            );
        }
        // 1
        let args = match StartArgs::parse(args) {
            Ok(a) => a,
            Err(e) => return fail(&mut out, op_err(e)),
        };
        // 2
        if !is_single_threaded() {
            return fail(
                &mut out,
                op_err(TraitError::new(
                    ErrorCode::Internal,
                    "supervisor must start single-threaded",
                )),
            );
        }
        // plugin-net にだけ渡す capability を、最初の子やスレッドを作る前に継承から外す（SEC-1・#5837）。
        if let Err(e) = crate::privilege::withhold_net_plugin_capability_from_children() {
            return fail(&mut out, op_err(e.into()));
        }
        // 2a: ゲスト向けモードはコンテナごとのスコープ `containers/fc-<id>` の退避リーフへ自分を移す（MAC-4・CORE-3）。
        // 監査の helper を fork する前に移り、helper も同じスコープで生まれて cgroup の準備の同伴になる。
        // 特権ランチャー経由（capability あり）では受けない（ゲストに launcher は無い）。
        if args.guest_cgroup
            && let Err(e) = read_self_status()
                .and_then(|s| deny_guest_cgroup_with_elevated_capabilities(&s))
                .and_then(|()| {
                    fandhe_container_core::cgroups::enter_guest_container_scope(&args.id)
                        .map_err(|e| TraitError::new(e.code, e.message))
                })
        {
            return fail(&mut out, op_err(e));
        }
        let timeouts = StartTimeouts::default();
        let store = match crate::state::open_default_store(Some(args.root.clone())) {
            Ok(s) => s,
            Err(e) => return fail(&mut out, op_err(e)),
        };
        let req = StartRequest::new(args.id.clone());
        // 結果の期限の起点は記録経路の確認(`probe`)の前に置く。`probe` は最大 `AUDIT_PROBE_ALLOWANCE` ほど待ち得るが、
        // その分は `result_deadline` に見込み済みで、CLI の受信期限(同じ起点 + 猶予)にも含まれる(SEC-4・REPAIR-5・#2027)。
        let deadline =
            Instant::now().checked_add(crate::start_contract::result_deadline(&timeouts));
        out.limit_until(deadline);
        // 権限モデルはここで 1 回だけ決める。範囲写像でない（決められなかった場合も含む）なら、`newuidmap`・`newgidmap` のために
        // bounding に残っている 2 つを、監査の helper を作る前に落とす（SEC-1・SEC-5・#6172）。
        let deps = ProductionStartDeps::new(args.root.clone());
        if !deps.uses_subordinate_ids()
            && let Err(e) = crate::privilege::drop_id_map_helper_capabilities()
        {
            return fail(&mut out, op_err(e.into()));
        }
        // 制御チャネルの認証境界の拒否の記録先（SEC-4）。制御チャネルのサーバスレッドは監視スレッドと並行して動くため、
        // 複数スレッドでは `FileAuditSink` の隔離（fork）が使えない。そこで監査専用の helper プロセスを fork し、以後の
        // 記録はそこへ渡して期限付きで永続化する（`ControlAuditRelay`）。`spawn` は単一スレッドのときだけ成功するので、
        // `run_start_until` が `stderr_sink` の常駐スレッドを作る前のここで作る（launch の単一スレッド要求にも触れない。
        // helper は fork 子で親にスレッドを増やさない）。失敗の記録は常駐スレッドを作れる launch の後まで保留する。
        // helper は停止シグナル(SIGTERM・SIGINT)を無視する構築口で作る(#3415)。supervisor 本体はハンドラを持たず停止
        // シグナルで即座に死ぬため、守れるのは到着時に helper が書いている途中の 1 件だけ(`audit_relay` の doc)。
        // 起動前に helper へ保存先を開かせ期限つきで確かめ、開けなければ記録経路なしとして起動を拒否する(SEC-4・#2027)。
        let relay = crate::audit_relay::open_control_audit_relay(Some(args.root.clone()));
        let relay_error = relay.as_ref().err().cloned();
        let relay = relay.map(Arc::new);
        #[cfg(feature = "net-plugin")]
        let peer_audit = {
            use fandhe_container_core::plugin_backend::PeerAuditTarget;
            relay.as_ref().map_or(PeerAuditTarget::Unavailable, |r| {
                PeerAuditTarget::Relay(Arc::clone(r))
            })
        };
        // helper は fork 時点で委譲 cgroup に属するため、cgroup の準備（自プロセスの退避）へ同伴プロセスとして宣言し、
        // 一緒に退避リーフへ移す（宣言しないと「他のプロセスがいる」として起動が拒否される。CORE-3・SUP-1）。
        let companions: Vec<u32> = relay.as_ref().map(|r| vec![r.pid()]).unwrap_or_default();
        // 以後の記録の通り道（relay）を共有できる形にする。記録先を作れなかった（確認用の記録も通らなかった）場合も
        // ここでは返さない: 手順 3 の中断起動の回復(`recover_interrupted`。CORE-2)を先に通すため、ハブなしの deps で
        // 進める。ハブが無いと手順 4 の `check_launcher_available` が確実な層を満たせないとして拒否するので、cgroup にも
        // launch にも触れる前に止まる(fail-closed。新規の launch は監査経路が必須のまま。SEC-4・#2027)。
        let audit: Option<Arc<dyn fandhe_container_core::audit_log::AuditSink>> =
            require_seccomp_audit_sink(
                relay
                    .map(|relay| relay as Arc<dyn fandhe_container_core::audit_log::AuditSink>)
                    .map_err(|e| e.code()),
            )
            .ok();
        // seccomp の通知への応答ハブ（SEC-4・REPAIR-5・#2025）。スレッドは attach まで作らないので、launch の単一スレッド要求に
        // 触れない。
        let deps = deps
            .with_companions(companions)
            .with_pre_evacuated(args.guest_cgroup)
            .with_audit_policy(args.audit_policy)
            .with_cri_log_path(args.cri_log_path.clone())
            .with_stdin_option(args.stdin)
            .with_pod_shm(args.pod_shm.clone())
            .with_pid_target(args.pid_target.clone());
        #[cfg(feature = "net-plugin")]
        let deps = deps.with_peer_audit(peer_audit);
        // pasta 構成の結線先(コンテナ ID と、ストアの検査済みの状態ルート)。ユーザー定義名のときだけ使われる(#1940)。
        let deps = deps.with_pasta_target(
            args.id.clone(),
            supervisor_log_root(&store, &args.root).to_path_buf(),
        );
        let pasta_logs = deps.pasta_log_buffer();
        // 報告は固定文言なので、記録経路を用意できなかった原因は遅延ログに残す(報告の後の flush が出す。REPAIR-4)。
        if let Some(e) = &relay_error {
            pasta_logs.push_audit_relay_unavailable(e);
        }
        let deps = Box::new(match &audit {
            // relay は launcher の回収点（複数スレッド）の `exit_signal` 監査の記録先にも渡す（#2236）。
            // start の検証（bind・sysfs）の拒否も作業スレッド（複数スレッド）で出るため relay へ渡す（#2481）。
            Some(audit) => deps
                .with_exit_audit_sink(Arc::clone(audit))
                .with_rejection_audit_sink(Arc::clone(audit))
                .with_seccomp_hub(Arc::new(SeccompNotifyHub::new(
                    Arc::clone(audit),
                    args.id.clone(),
                    crate::seccomp_notify::NotifyConfig::default(),
                ))),
            None => deps,
        });
        // 2b: supervisor の構造化ログの保存先を開き、stderr の出口の書き先を差し替える（#2067・REPAIR-4）。
        // 期限つきの作業スレッドで行い、終了を確認してから先へ進む。開けなければ fail-closed で、手順 3 より前に止まる。
        if let Err(e) = prepare_supervisor_log(&store, &args.root, &args.id, deadline) {
            return fail(&mut out, op_err(e));
        }
        // 2c: 起動オプション文書(CLI の create が書いた ulimit・env・ipc・shm-size・tmpfs。#2713)を読む。2b と同じく期限つきの
        // 作業スレッドで行い終了を確認してから進む(launch の単一スレッド要求を守る)。無ければ既定値。読めない・壊れている
        // ときは deps が覚えて手順 4 で止める(手順 3 の回復は従来どおり先に走る。期限超過は除く: 手順 3 へ進まず TIMEOUT。#3509)。
        let OptionsPrepared {
            result: options_result,
            unjoined: unjoined_options,
        } = prepare_container_options_with_generation(
            &store,
            &args.root,
            &args.id,
            deadline,
            &pasta_logs,
        );
        // healthcheck の定義があるときだけ周期実行の配線を組む(無ければ `None`: 何も起動せず `health` も書かない。
        // SUP-4・#2953)。組めないとき(文書の検証済みの定義では通常起きない)は、オプション文書の読み込み失敗と同じく
        // 手順 4 で起動前に止める(fail-closed)。
        let mut health_wiring: Option<HealthWiring> = None;
        let deps = match options_result {
            // 照合した世代を覚えさせ、手順 3 の観測と突き合わせる(2c の後の削除・再作成を拒否する。SEC-1)。
            Ok((Some(options), recorded)) => {
                match build_health_wiring(&options, &args.root, &args.id) {
                    Ok(wiring) => {
                        health_wiring = wiring;
                        Box::new(
                            deps.with_container_options(options)
                                .with_options_generation(recorded),
                        )
                    }
                    Err(e) => Box::new(deps.with_container_options_error(e)),
                }
            }
            Ok((None, recorded)) => Box::new(deps.with_options_generation(recorded)),
            Err(e) => Box::new(deps.with_container_options_error(e)),
        };
        let running = match start_after_options(
            unjoined_options,
            deps,
            audit.as_ref(),
            &args.id,
            &pasta_logs,
            &store,
            &req,
            &timeouts,
            deadline,
            &mut out,
        ) {
            Ok(r) => r,
            Err(code) => return ExitCode::from(code.get()),
        };
        // 報告は 1 行だけ書く契約。複製は閉じるが、fd 1 自体は std の stdout が持つため pipe は開いたまま
        // （CLI は EOF ではなく 1 行の受信で完了とみなす。fd を閉じるには unsafe が要るため行わない）。
        drop(out);
        // 制御チャネル（CLI からのシグナル送信を受ける UDS。SUP-1・SEC-1・#2058）。launch（手順 8。単一スレッド要求）と
        // 報告の後に作るのでスレッドの制約に触れない。作成に失敗したら install が停止を要求し、既存の停止経路が
        // コンテナを終了させて Stopped を記録する（停止できないコンテナを残さない）。
        let stop = StopToken::new();
        // 記録先が無い構成は手順 4 で拒否済み(起動していない)ので、ここへ届くときは `Some`。
        // exec 子 cgroup の回収役（pidfd を渡した CLI が消えたとき、その exec の子孫ごと cgroup を回収する。SUP-6・#2626）。
        let exec_reclaimer: Arc<dyn crate::control::ExecCgroupReclaimer> = Arc::new(
            crate::control::StoreExecReclaimer::new(Arc::clone(&store), args.id.clone()),
        );
        let (running, control) = crate::control::install_with_exec_reclaimer(
            &args.root,
            &args.id,
            running,
            &stop,
            audit,
            Some(exec_reclaimer),
            args.stdin,
        );
        // 起動時の孤児の走査（D3・SUP-8）。監視権の記録の後に別スレッドで回る。結果は `scan_orphans` が 1 行 1 JSON で出す。
        let (scan_store, scan_root, own) = (Arc::clone(&store), args.root.clone(), args.id.clone());
        let scan_id = args.id.clone();
        crate::init::arm_startup_scan(
            args.id.clone(),
            Box::new(move || {
                let deadline = Instant::now() + crate::init::SCAN_BUDGET;
                let _ = crate::init::scan_orphans(scan_store.as_ref(), &scan_root, &own, deadline);
            }),
        );
        let code = run_supervised_with_health(
            store,
            args.id,
            running,
            args.restart,
            &timeouts,
            &stop,
            health_wiring,
        );
        // 走査のスレッドを待ってから終える（期限切れ・panic は `join_startup_scan` が報告する）。
        let _ = crate::init::join_startup_scan(&scan_id, crate::init::STARTUP_SCAN_JOIN_LIMIT);
        // 制御チャネルの作成に失敗していたら、回収に成功しても非 0 で終える（SUP-1）。
        let code = control.exit_code(code);
        // サーバスレッドを止めてからソケットを消す（RAII）。
        drop(control);
        ExitCode::from(code)
    }

    /// 起動オプションの healthcheck 定義から周期実行の配線を組む(定義が無ければ `None`。SUP-4・TASK-161・#2953)。
    ///
    /// 本番の probe は exec 専用 helper で実行する `ExecHealthProbeFactory`(#2441)。`root` は helper が状態を開く場所で、
    /// supervisor の引数の状態ルートをそのまま使う(記録された pid を宛先に使わない: pidfd は起動ハンドルから複製する。SEC-1)。
    fn build_health_wiring(
        options: &ContainerOptions,
        root: &Path,
        id: &ContainerId,
    ) -> Result<Option<HealthWiring>, TraitError> {
        let Some(definition) = options.healthcheck() else {
            return Ok(None);
        };
        let factory = Arc::new(crate::healthcheck::ExecHealthProbeFactory::new(
            definition.clone(),
            root.to_path_buf(),
            id.clone(),
        ));
        HealthWiring::new(definition, factory).map(Some)
    }

    /// pasta 構成の準備段階(状態ルートの open と `@pasta/<id>/` の作成)の予算。
    const PASTA_PREPARE_BUDGET: Duration = Duration::from_secs(5);

    /// 状態ルートを作業スレッドで開く(止まった I/O で無期限に塞がらない。REPAIR-5)。
    fn open_state_root_bounded(root: &std::path::Path) -> Result<std::os::fd::OwnedFd, TraitError> {
        let root = root.to_path_buf();
        match crate::supervisor_log::run_bounded_classified(
            move || crate::pasta_attach::open_state_root(&root),
            PASTA_PREPARE_BUDGET,
        ) {
            Ok(r) => r,
            Err(_) => Err(TraitError::new(
                ErrorCode::Timeout,
                "opening the state root timed out",
            )),
        }
    }

    /// 改ざんの疑いの監査配送の予算(起動の期限の残りと小さい方。REPAIR-5)。
    #[doc(hidden)]
    pub const TAMPER_AUDIT_BUDGET: Duration = Duration::from_secs(3);

    /// 拒否の報告を書いた後の始末: 未回収の 2c 作業スレッドを `budget` まで待ち、届けば遅れて置かれた改ざんの印を
    /// 監査へ配送し、最後に遅延ログを flush する(SEC-4・NET-9・REPAIR-5・#3431)。
    ///
    /// 報告の後に呼ぶので報告の期限は延びない。launch しない経路のため単一スレッド要求にも触れない。
    fn finish_after_refused_start(
        unjoined: Option<UnjoinedOptionsWorker>,
        audit: Option<&Arc<dyn AuditSink>>,
        id: &ContainerId,
        logs: &crate::pasta_attach::PastaLogBuffer,
        budget: Duration,
    ) {
        if let Some(w) = unjoined {
            // 回収できなくても、期限超過より前に置かれていた印は拾う(取り出しは空なら何もしない)。
            let _ = w.drain(budget);
            record_pasta_tamper(audit, id, logs, None);
        }
        logs.flush();
    }

    /// 手順 2c の pasta 再検証が置いた改ざんの疑いを、入口が構築済みの監査 relay 経由で `@audit.log` へ 1 件配送する
    /// (SEC-4・PLUG-11・#3330)。
    ///
    /// relay は入口で作って確認済みの別プロセスの記録者で、配送は `record_until` の期限つき(起動の期限の残りと
    /// [`TAMPER_AUDIT_BUDGET`] の小さい方)。ここで状態ルートを開き直したり fork したりしないので、配送全体が有界になる
    /// (作業スレッドが残っていても影響しない)。relay が無い・記録できなければ `pasta_audit_unavailable` を構造化ログへ積む
    /// (起動の拒否は 2c の結果のままで覆らない)。疑いが無ければ何もしない。
    fn record_pasta_tamper(
        audit: Option<&Arc<dyn AuditSink>>,
        id: &ContainerId,
        logs: &crate::pasta_attach::PastaLogBuffer,
        start_deadline: Option<Instant>,
    ) {
        use fandhe_container_core::audit_log::{AuditRecord, AuditTimestamp, current_pid};
        let Some(rejection) = logs.take_tamper() else {
            return;
        };
        let Some(sink) = audit else {
            crate::pasta_attach::log_pasta_audit_unavailable(
                logs,
                id.as_str(),
                ErrorCode::NotFound,
            );
            return;
        };
        let budget_end = Instant::now() + TAMPER_AUDIT_BUDGET;
        let until = start_deadline.map_or(budget_end, |d| d.min(budget_end));
        let (Ok(ts), Ok(pid)) = (AuditTimestamp::now(), current_pid()) else {
            crate::pasta_attach::log_pasta_audit_unavailable(
                logs,
                id.as_str(),
                ErrorCode::Internal,
            );
            return;
        };
        let record =
            AuditRecord::new(ts, pid, rejection.audit_event()).with_container_id(id.clone());
        if let Err(e) = sink.record_until(&record, until) {
            crate::pasta_attach::log_pasta_audit_unavailable_with(
                logs,
                id.as_str(),
                e.code(),
                e.detail(),
            );
        }
    }

    /// 手順 5 で `config.json` を読み直し、`linux.resources` を取り出す（#2019）。`rejection_audit` があれば
    /// `mounts[].destination` の拒否を mount 層の監査へ記録する（#2594・SEC-4・OCI-4）。
    ///
    /// 本番では `check_launcher_available`（手順 4）が relay の無い構成を先に拒否するため `None` には到達しないが、
    /// `None` のときも従来どおり同じ検証をする。返すエラーは記録の有無・成否で変わらない（fail-closed）。
    /// 手順 8 の `build_spec` も同じ記録先を使うが、手順 5 で拒否されれば手順 8 には進まないので 1 回の start で高々 1 件。
    fn resource_limits_for_start(
        bundle: &std::path::Path,
        id: &fandhe_container_core::traits::ContainerId,
        rejection_audit: Option<&Arc<dyn AuditSink>>,
    ) -> Result<Option<LinuxResourceLimits>, TraitError> {
        match rejection_audit {
            Some(sink) => load_resource_limits_audited(bundle, id, sink.as_ref()),
            None => load_resource_limits(bundle),
        }
    }

    #[cfg(test)]
    mod tests {
        /// 試験用の薄い入口(世代を捨てる)。本番部分の `#[cfg(test)]` 分割に依存する照合試験があるため、
        /// 本番側ではなく tests モジュールに置く。
        fn prepare_container_options(
            store: &Arc<dyn StateStore>,
            root: &std::path::Path,
            id: &ContainerId,
            until: Option<Instant>,
        ) -> Result<Option<ContainerOptions>, TraitError> {
            let logs = Arc::new(crate::pasta_attach::PastaLogBuffer::new());
            prepare_container_options_with_generation(store, root, id, until, &logs)
                .result
                .map(|(o, _)| o)
        }

        use std::io::Read as _;
        use std::os::fd::AsRawFd as _;

        use super::*;

        /// SUP-7・CRI-6・#4074: `--stdin` の指定があれば `open` / `once` のどちらでも `Pipe`、無ければ従来の `Null`。
        #[test]
        fn sup7_cri6_4074_apply_stdin_option_maps_to_pipe() {
            use crate::start_contract::StdinOption;
            use fandhe_container_core::oci_runtime::{LaunchOptions, LaunchStdinMode};
            let base = LaunchOptions::try_default().expect("default options");
            assert_eq!(base.stdin(), LaunchStdinMode::Null);
            assert_eq!(
                apply_stdin_option(base.clone(), None).stdin(),
                LaunchStdinMode::Null
            );
            for option in [StdinOption::Open, StdinOption::Once] {
                assert_eq!(
                    apply_stdin_option(base.clone(), Some(option)).stdin(),
                    LaunchStdinMode::Pipe
                );
            }
        }

        /// CRI-2・CORE-3・SEC-1・#4822: `--pod-shm` は起動オプションへ反映され（未指定は変わらない）、既定の `/dev/shm` と矛盾する
        /// 起動オプション（`--ipc=host`）との併用は core の検査で固定文言の `InvalidArgument` になる。
        #[test]
        fn cri2_4822_apply_pod_shm_maps_to_launch_options() {
            use fandhe_container_core::injected_files::InjectedFileSet;
            use fandhe_container_core::oci_runtime::{LaunchIpcMode, LaunchOptions, PodShmSource};
            use fandhe_container_core::tmpfs::TmpfsMountSet;
            let source =
                PodShmSource::new(PathBuf::from("/proc/1234/ns/mnt"), 48, 2).expect("source");
            let base = LaunchOptions::try_default().expect("default options");
            assert_eq!(base.pod_shm(), None);
            assert_eq!(apply_pod_shm(base.clone(), None).expect("none"), base);
            let with = apply_pod_shm(base, Some(source.clone())).expect("pod shm");
            assert_eq!(with.pod_shm(), Some(&source));
            let host = LaunchOptions::new(
                TmpfsMountSet::new(),
                InjectedFileSet::new(),
                LaunchIpcMode::Host,
            )
            .expect("host ipc");
            let e = apply_pod_shm(host, Some(source)).expect_err("conflict");
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                e.message(),
                "a pod shared /dev/shm cannot be combined with --ipc=host"
            );
        }

        /// CRI-2・SEC-1・SUP-14・#4822: 特権ランチャー経由（effective / permitted の capability あり）の `--pod-shm` は
        /// `Unimplemented`（固定文言）で拒否し、読めない・壊れた status も拒否する。capability が空なら通す。
        #[test]
        fn cri2_4822_pod_shm_is_refused_with_elevated_capabilities() {
            assert!(
                deny_pod_shm_with_elevated_capabilities(
                    "Name:\tx\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"
                )
                .is_ok()
            );
            for bad in [
                "CapPrm:\t0000000000000000\nCapEff:\t0000000000000002\n",
                "CapPrm:\t0000000000000002\nCapEff:\t0000000000000000\n",
                "CapPrm:\t0000000000000000\n",
                "",
            ] {
                let e = deny_pod_shm_with_elevated_capabilities(bad).expect_err(bad);
                assert_eq!(e.code(), ErrorCode::Unimplemented, "{bad:?}");
                assert_eq!(
                    e.message(),
                    "pod shm is not supported with elevated capabilities"
                );
            }
        }

        /// CRI-2・SEC-1・SUP-14・#4819: 特権ランチャー経由の `--pid-target` は `Unimplemented`（固定文言）で拒否する。
        #[test]
        fn cri2_4819_pid_target_is_refused_with_elevated_capabilities() {
            assert!(
                deny_pid_target_with_elevated_capabilities(
                    "Name:\tx\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"
                )
                .is_ok()
            );
            for bad in [
                "CapPrm:\t0000000000000000\nCapEff:\t0000000000000002\n",
                "CapPrm:\t0000000000000002\nCapEff:\t0000000000000000\n",
                "CapPrm:\t0000000000000000\n",
                "",
            ] {
                let e = deny_pid_target_with_elevated_capabilities(bad).expect_err(bad);
                assert_eq!(e.code(), ErrorCode::Unimplemented, "{bad:?}");
                assert_eq!(
                    e.message(),
                    "a pid namespace target is not supported with elevated capabilities"
                );
            }
        }

        /// MAC-4・SUP-14: 特権ランチャー経由の `--guest-cgroup` は `Unimplemented`（固定文言）で拒否する。
        #[test]
        fn mac4_4659_guest_cgroup_is_refused_with_elevated_capabilities() {
            assert!(
                deny_guest_cgroup_with_elevated_capabilities(
                    "Name:\tx\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n"
                )
                .is_ok()
            );
            for bad in [
                "CapPrm:\t0000000000000000\nCapEff:\t0000000000000002\n",
                "CapPrm:\t0000000000000002\nCapEff:\t0000000000000000\n",
                "",
            ] {
                let e = deny_guest_cgroup_with_elevated_capabilities(bad).expect_err(bad);
                assert_eq!(e.code(), ErrorCode::Unimplemented, "{bad:?}");
                assert_eq!(
                    e.message(),
                    "guest cgroup mode is not supported with elevated capabilities"
                );
            }
        }

        /// 稼働中（pid・cgroup の配置・launch の分離の記録つき）の 1 件だけを返す `get` 専用のストア。
        struct RunningOnly(StateRecord);
        impl StateStore for RunningOnly {
            fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
                Err(TraitError::new(ErrorCode::Internal, "unused"))
            }
            fn update(&self, _: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
                Err(TraitError::new(ErrorCode::Internal, "unused"))
            }
            fn get(&self, _: &GetStateRequest) -> Result<StateRecord, TraitError> {
                Ok(self.0.clone())
            }
            fn list(&self, _: &ListStateRequest) -> Result<StateList, TraitError> {
                Err(TraitError::new(ErrorCode::Internal, "unused"))
            }
            fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
                Err(TraitError::new(ErrorCode::Internal, "unused"))
            }
        }

        /// CRI-2・CORE-3・SEC-1・REPAIR-5・#4819: 対象の supervisor が居ない（`supervisor.sock` が無い）と、本番の
        /// `ControlExecHandover` の失敗はすべて `Unavailable`・固定文言になる（記録の pid からの `pidfd_open` へ縮退しない。
        /// pid・ID・パスを含めない）。
        #[test]
        fn cri2_4819_resolve_pid_target_without_supervisor_is_unavailable() {
            use fandhe_container_core::launch_isolation::{
                LaunchIsolationRecord, RecordedLandlock, RecordedRule, RecordedTarget, RootIdentity,
            };
            use fandhe_container_core::traits::{CgroupPlacement, CgroupScope};
            let mut child = std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .expect("spawn");
            let id = ContainerId::new("target1").expect("id");
            let record = StateRecord::new(
                ContainerStatus::running(id.clone(), std::num::NonZeroU32::new(child.id())),
                std::env::temp_dir().join("b"),
                StateRevision::from_raw(1),
            )
            .expect("record")
            .with_cgroup(CgroupPlacement::new(
                CgroupScope::new("/fc").expect("scope"),
                StateRevision::from_raw(1),
            ))
            .with_launch_isolation(LaunchIsolationRecord::from_parts(
                RootIdentity::new(44, 1),
                RecordedLandlock::new(0xFFFF, vec![RecordedRule::new(RecordedTarget::Root, 0x7)])
                    .expect("landlock"),
            ));
            let scratch = crate::scratch_root::ScratchDir::new(
                "fc-4819-nosup",
                std::time::Duration::from_secs(10),
            );
            let source = crate::control::ControlExecHandover::new(scratch.path().to_path_buf());
            struct Null;
            impl AuditSink for Null {
                fn record(&self, _: &AuditRecord) -> Result<(), TraitError> {
                    Ok(())
                }
            }
            let audit = Null;
            let e = resolve_pid_target(&RunningOnly(record), &source, &audit, &id)
                .expect_err("no supervisor");
            assert_eq!(e.code(), ErrorCode::Unavailable);
            assert_eq!(
                e.message(),
                "the launch pidfd of the pid namespace target is unavailable"
            );
            let _ = child.kill();
            let _ = child.wait();
        }

        /// 2c の期限超過を作る: `work` が合図まで戻らない状態で `until` を短く取って呼ぶ。
        fn timed_out_worker(
            stage_verify: bool,
            late: impl FnOnce(&crate::pasta_attach::PastaLogBuffer) + Send + 'static,
        ) -> (
            Arc<crate::pasta_attach::PastaLogBuffer>,
            OptionsPrepared,
            std::sync::mpsc::Sender<()>,
            Duration,
        ) {
            let logs = Arc::new(crate::pasta_attach::PastaLogBuffer::new());
            let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
            let wl = Arc::clone(&logs);
            let id = ContainerId::new("web1").expect("id");
            let until = Instant::now() + REPORT_RESERVE + Duration::from_millis(300);
            let started = Instant::now();
            let prepared = run_options_worker(
                move || {
                    if stage_verify {
                        wl.mark_verify_started();
                    }
                    let _ = go_rx.recv_timeout(Duration::from_secs(30));
                    late(&wl);
                    Ok((None, None))
                },
                Some(until),
                &logs,
                &id,
            );
            (logs, prepared, go_tx, started.elapsed())
        }

        /// SEC-4・NET-9・REPAIR-5・#3431: 2c の期限超過は固定の `pasta_verify`(timeout)を 1 行だけ積み、待ちは期限を超えない。
        #[test]
        fn sec4_3431_options_timeout_pushes_one_timeout_line() {
            let (logs, prepared, go, elapsed) = timed_out_worker(true, |_| {});
            let err = prepared.result.expect_err("timeout");
            assert_eq!(err.code(), ErrorCode::Timeout);
            assert_eq!(err.message(), "container options preparation timed out");
            assert!(elapsed < Duration::from_secs(2), "elapsed {elapsed:?}");
            assert!(prepared.unjoined.is_some());
            let lines = logs.take();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(
                lines[0].starts_with(
                    "{\"component\":\"supervisor\",\"event\":\"pasta_verify\",\"container\":\"web1\",\"elapsed_ms\":"
                ),
                "{lines:?}"
            );
            assert!(
                lines[0].ends_with(",\"result\":\"timeout\",\"stage\":\"verify\"}\n"),
                "{lines:?}"
            );
            let _ = go.send(());
            assert!(
                prepared
                    .unjoined
                    .expect("unjoined")
                    .drain(Duration::from_secs(5))
            );
        }

        /// #3431: 再検証に入る前に止まれば `stage` は `document`。
        #[test]
        fn sec4_3431_options_timeout_before_verify_is_document_stage() {
            let (logs, prepared, go, _) = timed_out_worker(false, |_| {});
            let lines = logs.take();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].ends_with(",\"result\":\"timeout\",\"stage\":\"document\"}\n"));
            let _ = go.send(());
            assert!(
                prepared
                    .unjoined
                    .expect("unjoined")
                    .drain(Duration::from_secs(5))
            );
        }

        /// SEC-4・#3431: 期限超過の後に作業スレッドが置いた拒否行と改ざんの印は、報告後の有界の回収で拾える。
        #[test]
        fn sec4_3431_late_worker_result_is_drained() {
            let (logs, prepared, go, _) = timed_out_worker(true, |l| {
                l.set_tamper(
                    fandhe_container_core::audit_log::PastaVerifyRejection::PermissionDenied,
                );
                crate::pasta_attach::log_pasta_verify(
                    l,
                    "web1",
                    Err((ErrorCode::PermissionDenied, true)),
                    Duration::from_millis(1),
                );
            });
            assert_eq!(logs.take().len(), 1);
            let _ = go.send(());
            assert!(
                prepared
                    .unjoined
                    .expect("unjoined")
                    .drain(Duration::from_secs(5))
            );
            let lines = logs.take();
            assert_eq!(
                lines,
                vec![
                    "{\"component\":\"supervisor\",\"event\":\"pasta_verify\",\"container\":\"web1\",\"elapsed_ms\":1,\"result\":\"rejected\",\"code\":\"PERMISSION_DENIED\",\"tamper_suspected\":\"true\"}\n".to_owned()
                ]
            );
            let id = ContainerId::new("web1").expect("id");
            record_pasta_tamper(None, &id, &logs, None);
            let lines = logs.take();
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert!(lines[0].contains("\"event\":\"pasta_audit_unavailable\""));
            assert!(lines[0].contains("\"code\":\"NOT_FOUND\""));
            assert!(logs.take_tamper().is_none());
        }

        /// SEC-4・REPAIR-4・#4702: sink の記録の失敗に副原因（fork の `EAGAIN`）があれば、`pasta_audit_unavailable`
        /// の 1 行に `code` と並んで `primary` が出る（sink のエラーから行への配線の回帰）。副原因が無ければ従来の行。
        #[test]
        fn sec4_4702_pasta_tamper_audit_failure_logs_primary() {
            use fandhe_container_core::audit_log::PastaVerifyRejection;
            use fandhe_container_core::traits::ErrorDetail;
            struct DetailSink(Option<ErrorDetail>);
            impl AuditSink for DetailSink {
                fn record(&self, _: &AuditRecord) -> Result<(), TraitError> {
                    let e = TraitError::new(ErrorCode::Internal, "fake");
                    Err(match self.0 {
                        Some(d) => e.with_detail(d),
                        None => e,
                    })
                }
            }
            let id = ContainerId::new("web1").expect("id");
            for (detail, tail) in [
                (
                    Some(ErrorDetail::IsolationForkAgain),
                    ",\"primary\":\"isolation_fork_again\"",
                ),
                (None, ""),
            ] {
                let logs = crate::pasta_attach::PastaLogBuffer::new();
                logs.set_tamper(PastaVerifyRejection::PermissionDenied);
                let sink: Arc<dyn AuditSink> = Arc::new(DetailSink(detail));
                record_pasta_tamper(Some(&sink), &id, &logs, None);
                assert_eq!(
                    logs.take(),
                    vec![format!(
                        "{{\"component\":\"supervisor\",\"event\":\"pasta_audit_unavailable\",\"container\":\"web1\",\"code\":\"INTERNAL\"{tail}}}\n"
                    )]
                );
                assert!(logs.take_tamper().is_none());
            }
        }

        /// SEC-4・NET-9・REPAIR-5・#3431: 入口の報告後の始末。2c を期限超過させ、遅れて置かれた改ざんの印が
        /// 監査 sink へ 1 件届き、遅延ログ(期限超過の行・遅れた拒否の行)が flush で空になる。
        #[test]
        fn sec4_3431_finish_after_refused_start_delivers_late_tamper_to_audit() {
            use fandhe_container_core::audit_log::PastaVerifyRejection;
            let (logs, prepared, go, _) = timed_out_worker(true, |l| {
                l.set_tamper(PastaVerifyRejection::PermissionDenied);
                crate::pasta_attach::log_pasta_verify(
                    l,
                    "web1",
                    Err((ErrorCode::PermissionDenied, true)),
                    Duration::from_millis(1),
                );
            });
            // 報告の時点(回収前)では改ざんの印はまだ無く、期限超過の行が積まれているだけ。
            assert!(logs.take_tamper().is_none());
            assert!(prepared.result.is_err());
            let sink = Arc::new(CollectSink(Mutex::new(Vec::new())));
            let dynsink: Arc<dyn AuditSink> = sink.clone();
            let id = ContainerId::new("web1").expect("id");
            let _ = go.send(());
            finish_after_refused_start(
                prepared.unjoined,
                Some(&dynsink),
                &id,
                &logs,
                Duration::from_secs(5),
            );
            let recs = sink.0.lock().unwrap();
            assert_eq!(recs.len(), 1, "{recs:?}");
            assert_eq!(recs[0].container_id(), Some(&id));
            assert!(logs.take().is_empty(), "flushed");
            assert!(logs.take_tamper().is_none());
        }

        /// SEC-4・REPAIR-5・#3431: 期限超過より前に置かれた改ざんの印は、回収できなくても報告後の始末で配送される
        /// (報告前に取り出さない経路の回帰)。
        #[test]
        fn sec4_3431_finish_delivers_tamper_placed_before_timeout_even_if_undrained() {
            use fandhe_container_core::audit_log::PastaVerifyRejection;
            let (logs, prepared, go, _) = timed_out_worker(true, |_| {});
            logs.set_tamper(PastaVerifyRejection::PermissionDenied);
            let sink = Arc::new(CollectSink(Mutex::new(Vec::new())));
            let dynsink: Arc<dyn AuditSink> = sink.clone();
            let id = ContainerId::new("web1").expect("id");
            finish_after_refused_start(
                prepared.unjoined,
                Some(&dynsink),
                &id,
                &logs,
                Duration::from_millis(200),
            );
            assert_eq!(sink.0.lock().unwrap().len(), 1);
            assert!(logs.take().is_empty(), "flushed");
            let _ = go.send(());
        }

        /// #3431: 回収できなければ(戻らない作業スレッド)監査へは何も送らず、遅延ログだけ flush する。
        #[test]
        fn sec4_3431_finish_after_refused_start_unreachable_worker_sends_nothing() {
            let (logs, prepared, go, _) = timed_out_worker(true, |_| {});
            let sink = Arc::new(CollectSink(Mutex::new(Vec::new())));
            let dynsink: Arc<dyn AuditSink> = sink.clone();
            let id = ContainerId::new("web1").expect("id");
            let t = Instant::now();
            finish_after_refused_start(
                prepared.unjoined,
                Some(&dynsink),
                &id,
                &logs,
                Duration::from_millis(200),
            );
            assert!(t.elapsed() < Duration::from_secs(2));
            assert!(sink.0.lock().unwrap().is_empty());
            assert!(logs.take().is_empty(), "flushed");
            let _ = go.send(());
        }

        /// REPAIR-5・#3431: 戻らない作業スレッドの回収は予算で打ち切り、行を増やさない。
        #[test]
        fn sec4_3431_drain_is_bounded() {
            let (logs, prepared, go, _) = timed_out_worker(true, |_| {});
            let _ = logs.take();
            let t = Instant::now();
            // 合図前なので届かない。
            assert!(
                !prepared
                    .unjoined
                    .expect("unjoined")
                    .drain(Duration::from_millis(200))
            );
            assert!(t.elapsed() < Duration::from_secs(2));
            assert!(logs.take().is_empty());
            let _ = go.send(());
        }

        /// 一時ディレクトリに passwd / subuid / subgid を置き、`resolve_launch_privilege` を呼ぶ。
        fn resolve_with(
            tag: &str,
            passwd: Option<&str>,
            subuid: Option<&str>,
            subgid: Option<&str>,
            uids: &str,
        ) -> Result<LaunchPrivilege, TraitError> {
            // pid だけの名前を先に消さず、排他作成の `ScratchDir`（drop で消える）を使う（#3434・REPAIR-12）。
            let scratch = crate::scratch_root::ScratchDir::new(
                &format!("fc-idm-{tag}"),
                std::time::Duration::from_secs(10),
            );
            let dir = scratch.path().to_path_buf();
            let put = |name: &str, body: Option<&str>| {
                let p = dir.join(name);
                if let Some(b) = body {
                    std::fs::write(&p, b).unwrap();
                }
                p
            };
            let (pw, su, sg) = (
                put("passwd", passwd),
                put("subuid", subuid),
                put("subgid", subgid),
            );
            let r =
                resolve_launch_privilege(&status(uids, "1000\t1000\t1000\t1000"), &pw, &su, &sg);
            drop(scratch);
            r
        }

        const ALICE: &str = "alice:x:1000:1000::/home/alice:/bin/sh\n";
        const UIDS: &str = "1000\t1000\t1000\t1000";

        /// CORE-6・SEC-5・#2243: 名前で書かれた両ファイルの行があれば範囲写像（入力元つき）。
        #[test]
        fn core6_subordinate_selected_by_name_rows() {
            let r = resolve_with(
                "sub",
                Some(ALICE),
                Some("alice:100000:65536\n"),
                Some("alice:100000:65536\n"),
                UIDS,
            )
            .unwrap();
            assert_eq!(r.privilege, IsolationPrivilege::RootlessSubordinateIds);
            assert!(r.subordinate.is_some());
        }

        /// CORE-6: passwd が無くても数値 uid の行なら範囲写像になる。
        #[test]
        fn core6_subordinate_selected_by_numeric_rows_without_passwd() {
            let r = resolve_with(
                "num",
                None,
                Some("1000:100000:65536\n"),
                Some("1000:100000:65536\n"),
                UIDS,
            )
            .unwrap();
            assert_eq!(r.privilege, IsolationPrivilege::RootlessSubordinateIds);
        }

        /// CORE-6: 設定の無いホストは従来どおり 1 対 1（入力元なし）。
        #[test]
        fn core6_single_when_no_configuration() {
            for subuid in [None, Some("bob:100000:65536\n")] {
                let r = resolve_with("single", Some(ALICE), subuid, None, UIDS).unwrap();
                assert_eq!(r.privilege, IsolationPrivilege::RootlessSingleId);
                assert!(r.subordinate.is_none());
            }
        }

        /// SEC-5: 片側だけ・解析不正・名前の規則違反は fail-closed（Single へ縮退しない）。
        #[test]
        fn sec5_partial_malformed_and_bad_name_are_rejected() {
            let e = resolve_with(
                "part",
                Some(ALICE),
                Some("alice:100000:65536\n"),
                None,
                UIDS,
            )
            .err()
            .unwrap();
            assert_eq!(e.code(), ErrorCode::FailedPrecondition);
            assert_eq!(e.message(), "subordinate id configuration is incomplete");
            let e = resolve_with("bad", Some(ALICE), Some("alice:x:y\n"), None, UIDS)
                .err()
                .unwrap();
            assert_eq!(e.message(), "subordinate id configuration is unreadable");
            let e = resolve_with(
                "name",
                Some("a b:x:1000:1000::/h:/bin/sh\n"),
                None,
                None,
                UIDS,
            )
            .err()
            .unwrap();
            assert_eq!(
                e.message(),
                "the owner name is not usable for subordinate ids"
            );
        }

        struct OkSink;
        impl AuditSink for OkSink {
            fn record(
                &self,
                _: &fandhe_container_core::audit_log::AuditRecord,
            ) -> Result<(), TraitError> {
                Ok(())
            }
        }

        /// 記録を溜める試験用 sink。
        struct CollectSink(Mutex<Vec<AuditRecord>>);
        impl AuditSink for CollectSink {
            fn record(&self, r: &AuditRecord) -> Result<(), TraitError> {
                self.0.lock().unwrap().push(r.clone());
                Ok(())
            }
        }

        /// 結果チャネルの形の pipe と、それを包んだ書き手。
        fn result_channel() -> (std::io::PipeReader, File, BoundedWriter<File>) {
            let (reader, writer) = std::io::pipe().unwrap();
            let shared = File::from(std::os::fd::OwnedFd::from(writer));
            let out = BoundedWriter::for_result_channel(
                shared.try_clone().unwrap(),
                REPORT_WRITE_DEADLINE,
            );
            (reader, shared, out)
        }

        /// ERR-1・SUP-1・SEC-1（#5734・#3453・#2070）: スレッドなしの書き込みは報告を 1 回だけ届け、共有の記述の
        /// フラグを変えず、書き手を閉じれば読み手が EOF を見る（開き直した fd を残さない）。
        #[test]
        fn sup1_5734_report_without_thread_leaves_no_trace_on_the_channel() {
            let (mut reader, shared, out) = result_channel();
            let info = format!("/proc/self/fdinfo/{}", shared.as_raw_fd());
            let before = std::fs::read_to_string(&info).unwrap();
            out.write_without_thread(b"FCSUP1 ERR INTERNAL 1 x\n")
                .unwrap();
            assert_eq!(std::fs::read_to_string(&info).unwrap(), before);
            drop((out, shared));
            let mut got = String::new();
            reader.read_to_string(&mut got).unwrap();
            assert_eq!(got, "FCSUP1 ERR INTERNAL 1 x\n");
        }

        /// REPAIR-5（#5734）: 満杯の結果チャネルには 1 バイトも書かず、待たずに `WouldBlock` を返す。
        #[test]
        fn repair5_5734_report_without_thread_never_waits_on_a_full_pipe() {
            let (mut reader, shared, out) = result_channel();
            let mut filled = 0;
            // 長い塊が入らなくなっても残る隙間を、1 バイトずつで埋める。
            for len in [crate::start_contract::MAX_REPORT_LEN, 1] {
                while write_report_without_waiting(&shared, &vec![b'x'; len]).is_ok() {
                    filled += len;
                }
            }
            let err = out.write_without_thread(b"FCSUP1 OK 1\n").unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);
            drop((out, shared));
            let mut got = Vec::new();
            reader.read_to_end(&mut got).unwrap();
            assert_eq!(got, vec![b'x'; filled]);
        }

        /// SUP-1・ERR-1（#5742）: 上限を超えた報告は 1 バイトも書かずに拒否し、上限ちょうどの報告は全部届く。
        #[test]
        fn sup1_5742_report_without_thread_rejects_an_oversized_report() {
            let (mut reader, shared, out) = result_channel();
            let max = crate::start_contract::MAX_REPORT_LEN;
            let err = out.write_without_thread(&vec![b'x'; max + 1]).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert_eq!(err.to_string(), "start report exceeds the length limit");
            out.write_without_thread(&vec![b'y'; max]).unwrap();
            drop((out, shared));
            let mut got = Vec::new();
            reader.read_to_end(&mut got).unwrap();
            assert_eq!(got, vec![b'y'; max]);
        }

        /// REPAIR-5・SUP-1（#5734・#5742）: 前の書き込みが書き手を持ったままなら、待たず、書かずに失敗を返す（二重に届けない）。
        #[test]
        fn repair5_5734_report_without_thread_skips_a_busy_writer() {
            let (mut reader, shared, out) = result_channel();
            let busy = Arc::clone(&out.inner);
            let held = busy.lock().unwrap();
            let err = out.write_without_thread(b"FCSUP1 OK 1\n").unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::ResourceBusy);
            assert_eq!(err.to_string(), "the previous write is still in progress");
            drop(held);
            drop((busy, out, shared));
            let mut got = Vec::new();
            reader.read_to_end(&mut got).unwrap();
            assert_eq!(got, b"");
        }

        /// ERR-1・REPAIR-5（#5734）: 読み手がいなければ `BrokenPipe`。開き直せない書き手（ここでは socket）には
        /// ほかの方法で書かず、従来と同じ失敗を返す。
        #[test]
        fn err1_5734_report_without_thread_fails_without_a_usable_channel() {
            let (reader, _shared, out) = result_channel();
            drop(reader);
            let err = out.write_without_thread(b"FCSUP1 OK 1\n").unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::BrokenPipe);

            let (mut peer, socket) = std::os::unix::net::UnixStream::pair().unwrap();
            let socket = File::from(std::os::fd::OwnedFd::from(socket));
            let out = BoundedWriter::for_result_channel(socket, REPORT_WRITE_DEADLINE);
            let err = out.write_without_thread(b"FCSUP1 OK 1\n").unwrap_err();
            assert_eq!(err.to_string(), "failed to spawn the write thread");
            drop(out);
            let mut got = Vec::new();
            peer.read_to_end(&mut got).unwrap();
            assert_eq!(got, b"");
        }

        /// SEC-4・OCI-4（#2594）: 手順 5 の読み直しで destination（遡り・`/`・相対 `..`）が拒否されたら、
        /// mount 層・`path` なし・コンテナ ID つきで 1 件記録する。sink が無くても code・message は同じ。
        #[test]
        fn sec4_2594_step5_destination_rejection_is_audited() {
            use fandhe_container_core::audit_log::AuditEvent;
            use fandhe_container_core::traits::ContainerId;
            for (i, dest) in ["/../..", "/", "run/../../.."].into_iter().enumerate() {
                // 排他作成の `ScratchDir` の子を bundle にする（#3434・REPAIR-12）。
                let scratch = crate::scratch_root::ScratchDir::new(
                    &format!("fc-2594-{i}"),
                    std::time::Duration::from_secs(10),
                );
                let dir = scratch.path().join("bundle");
                std::fs::create_dir_all(dir.join("rootfs")).unwrap();
                let cfg = format!(
                    r#"{{"ociVersion":"1.2.0","root":{{"path":"rootfs"}},"process":{{"user":{{"uid":0,"gid":0}},"args":["/bin/true"],"cwd":"/"}},"mounts":[{{"destination":"{dest}","type":"bind","source":"/srv/x","options":["bind","rw"]}}]}}"#
                );
                std::fs::write(dir.join("config.json"), cfg).unwrap();
                let id = ContainerId::new("c2594").unwrap();
                let sink = Arc::new(CollectSink(Mutex::new(Vec::new())));
                let dynsink: Arc<dyn AuditSink> = sink.clone();
                let err = resource_limits_for_start(&dir, &id, Some(&dynsink)).unwrap_err();
                let plain = resource_limits_for_start(&dir, &id, None).unwrap_err();
                drop(scratch);
                assert_eq!(err.code(), ErrorCode::InvalidArgument, "{dest}");
                assert_eq!(err.code(), plain.code());
                assert_eq!(err.message(), plain.message());
                let recs = sink.0.lock().unwrap();
                assert_eq!(recs.len(), 1, "{dest}");
                assert_eq!(recs[0].container_id(), Some(&id));
                assert!(matches!(
                    recs[0].event(),
                    AuditEvent::Mount {
                        path: None,
                        reason: None
                    }
                ));
            }
        }

        /// SEC-4・#2594: 本番の `prepare_cgroup` は手順 5 の読み直しを `rejection_audit` つきで呼ぶ。実際の
        /// `prepare_cgroup` は委譲 cgroup が要り CI で回せないため、結線はソースで固定する。
        #[test]
        fn sec4_2594_prepare_cgroup_passes_rejection_audit_to_the_reload() {
            let src = include_str!("start_entry.rs");
            let production = src.split("#[cfg(test)]").next().unwrap_or(src);
            let prepare = production
                .find("fn prepare_cgroup(")
                .expect("prepare_cgroup");
            let call = production[prepare..]
                .find("resource_limits_for_start(")
                .map(|p| p + prepare)
                .expect("prepare_cgroup reloads the limits through the audited helper");
            assert!(production[call..].contains("self.rejection_audit.as_ref()"));
            assert!(!production[prepare..].contains("load_resource_limits(observed"));
        }

        /// SEC-4・#4819: pid の TARGET の解決は作業スレッドで走るため、監査は中継（`rejection_audit`）を渡す。
        #[test]
        fn sec4_4819_build_launcher_passes_rejection_audit_to_pid_target_resolve() {
            let src = include_str!("start_entry.rs");
            let production = src.split("#[cfg(test)]").next().unwrap_or(src);
            // 先頭の `fn build_launcher(` は trait の宣言のため、本体（`-> ... {`）で引く。
            let build = production
                .find("fn build_launcher(&mut self) -> Result<Arc<dyn ProcessLauncher>, TraitError> {")
                .expect("build_launcher");
            let call = production[build..]
                .find("resolve_pid_target(")
                .map(|p| p + build)
                .expect("build_launcher resolves the pid target");
            let before = &production[build..call];
            assert!(before.contains("self.rejection_audit.as_ref()"));
            let end = production[call..]
                .find(")?)")
                .map(|p| p + call)
                .expect("call end");
            assert!(production[call..end].contains("audit.as_ref(),"));
        }

        /// GPU-2・GPU-4・#2774・#5573: CDI は cgroup を作る前に解決して計画へ載せ（hook も開き）、起動オプションへは tmpfs・注入・pid の
        /// TARGET を決めた後に載せる。実際の `prepare_cgroup` は委譲 cgroup が要り CI で回せないため、順はソースで固定する。
        #[test]
        fn gpu2_2774_start_wires_cdi_before_cgroup_and_after_launch_mounts() {
            let src = include_str!("start_entry.rs");
            let production = src.split("#[cfg(test)]").next().unwrap_or(src);
            let at = |from: usize, needle: &str| {
                production[from..]
                    .find(needle)
                    .map(|p| p + from)
                    .unwrap_or_else(|| panic!("{needle}"))
            };
            let prepare = at(0, "fn prepare_cgroup(");
            let resolve = at(prepare, "self.resolve_cdi(");
            let apply = at(prepare, "apply_to_cgroup_plan(plan)");
            assert!(resolve < apply);
            assert!(apply < at(prepare, "record_scope(store, observed)"));
            assert!(apply < at(prepare, ".apply_limits(&self.recorder, &plan)"));
            let build = at(
                0,
                "fn build_launcher(&mut self) -> Result<Arc<dyn ProcessLauncher>, TraitError> {",
            );
            let cdi = at(build, "Some(cdi) => apply_cdi(");
            // 拒否の判定は、launcher へ渡すのと同じ値から導く（#5581）。
            assert!(at(cdi, "self.cdi_hook.is_some(),") < at(cdi, "None => launch_options"));
            assert!(at(build, "apply_pod_shm(launch_options") < cdi);
            assert!(at(build, "resolve_pid_target(") < cdi);
            assert!(cdi < at(build, ".launch_options(launch_options)"));
            // hook は解決の後・cgroup の前に開き、launcher へ渡す（落とすと hook を走らせずに起動する。#5573）。
            let hook = at(prepare, ".open_pre_pivot_hook(");
            assert!(resolve < hook && hook < at(prepare, "record_scope(store, observed)"));
            let inject = at(build, "builder.pre_pivot_hook(Arc::clone(hook))");
            assert!(inject < at(build, ".launch_options(launch_options)"));
            // 作業ディレクトリは cgroup（hook の子が残りうる）を消せた後に消す（#5581）。
            let remove_cgroup = at(0, "held.delegated.remove_child(&held.cgroup)");
            assert!(remove_cgroup < at(0, "self.cdi_hook_dir.take()"));
        }

        /// REPAIR-4・GPU-2・#5561: 手順 5 の CDI の解決が失敗しても、その計測は `use_recorder` で受けた起動の記録器に残り、計測行に
        /// 出る。行に CDI の名前は出ない。cgroup の制限の適用の計測は委譲 cgroup が要るため `supervisor_bin_real` が照合する。
        #[test]
        fn repair4_gpu2_5561_failed_cdi_resolution_reaches_the_start_metrics() {
            let bundle = crate::test_root::test_root("sup", "cdimetrics");
            std::fs::create_dir(bundle.join("rootfs")).unwrap();
            let config = r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"}}"#;
            std::fs::write(bundle.join("config.json"), config).unwrap();
            let options = ContainerOptions::new().with_cdi(
                vec!["example.com/fc-absent=0".to_owned()],
                crate::container_options::CdiEnv::new(vec![]),
            );
            let mut deps =
                ProductionStartDeps::new(bundle.to_path_buf()).with_container_options(options);
            let recorder = Arc::new(OpRecorder::new());
            deps.use_recorder(&recorder);
            deps.resolve_cdi(&ContainerId::new("c").unwrap(), &bundle)
                .unwrap_err();
            let line = start_metrics_line(&recorder);
            assert!(
                line.contains(r#"{"op":"supervisor.cdi_plan","success":0,"failure":1,"#),
                "{line}"
            );
            assert!(!line.contains("fc-absent"), "{line}");
        }

        /// GPU-2・SEC-5・#2774: rootful の申告でノードを載せる要求は固定文言の `Unimplemented`（`mknod` の配線は無い）。
        #[test]
        fn gpu2_sec5_2774_start_cdi_rootful_nodes_are_refused() {
            use fandhe_container_core::oci_runtime::LaunchOptions;
            use fandhe_container_gpu::cdi_edits::aggregate_container_edits;
            use fandhe_container_gpu::cdi_spec::parse_cdi_spec;
            let spec = parse_cdi_spec(
                "cdiVersion: \"0.7.0\"\nkind: example.com/gpu\ndevices:\n  - name: \"0\"\n    containerEdits:\n      deviceNodes:\n        - {path: /dev/gpu0, type: c, major: 195, minor: 0}\n",
            )
            .unwrap();
            let edits = aggregate_container_edits(&spec, &["0"]).unwrap();
            let plan = crate::cdi_start::CdiStartPlan::from_edits(&edits).unwrap();
            let e = apply_cdi(
                &plan,
                LaunchOptions::try_default().unwrap(),
                &IsolationPrivilege::RootfulHostRoot,
                false,
            )
            .unwrap_err();
            assert_eq!(e.code(), ErrorCode::Unimplemented);
            assert_eq!(
                e.message(),
                "CDI device nodes are supported only for rootless starts"
            );
        }

        /// GPU-2・SEC-5・#5581: hook を持つ計画は、開いた hook が launcher へ渡り申告が rootless のときだけ通る。ほかの組は起動の前に
        /// 固定文言で断る（hook を落として起動する組は無い）。hook の無い計画は、開いた hook が無くても通る。
        #[test]
        fn gpu2_sec5_5581_start_never_drops_cdi_hooks() {
            use fandhe_container_core::oci_runtime::LaunchOptions;
            use fandhe_container_gpu::cdi_edits::aggregate_container_edits;
            use fandhe_container_gpu::cdi_spec::parse_cdi_spec;
            let apply = |edits: &str, privilege: &IsolationPrivilege, opened: bool| {
                let spec = parse_cdi_spec(&format!(
                    "cdiVersion: \"0.7.0\"\nkind: example.com/gpu\ndevices:\n  - name: \"0\"\n    containerEdits:\n      {edits}\n"
                ))
                .unwrap();
                let plan = crate::cdi_start::CdiStartPlan::from_edits(
                    &aggregate_container_edits(&spec, &["0"]).unwrap(),
                )
                .unwrap();
                apply_cdi(
                    &plan,
                    LaunchOptions::try_default().unwrap(),
                    privilege,
                    opened,
                )
                .map(drop)
                .map_err(|e| (e.code(), e.message().to_owned()))
            };
            let refused = |code, message: &str| Err((code, message.to_owned()));
            let rootful = IsolationPrivilege::RootfulHostRoot;
            let rootful_refused = refused(
                ErrorCode::Unimplemented,
                "CDI hooks are not run for a rootful launch",
            );
            let hooks = "hooks: [{hookName: createContainer, path: /usr/bin/true, args: [t]}]";
            for rootless in [
                IsolationPrivilege::RootlessSingleId,
                IsolationPrivilege::RootlessSubordinateIds,
            ] {
                assert_eq!(apply(hooks, &rootless, true), Ok(()));
                assert_eq!(
                    apply(hooks, &rootless, false),
                    refused(
                        ErrorCode::FailedPrecondition,
                        "CDI hooks were not prepared for this launch"
                    )
                );
                assert_eq!(apply("env: [A=1]", &rootless, false), Ok(()));
            }
            assert_eq!(apply(hooks, &rootful, true), rootful_refused);
            assert_eq!(apply(hooks, &rootful, false), rootful_refused);
            assert_eq!(apply("env: [A=1]", &rootful, false), Ok(()));
        }

        /// GPU-2・SEC-1・#5581: cgroup を作る前に失敗した start の後始末は、自分が作った hook の作業ディレクトリだけを消す。
        /// 同じ ID の別の start の場所と、別のコンテナの場所は残る。
        #[test]
        fn gpu2_sec1_5581_release_removes_only_the_own_hook_dir() {
            use fandhe_container_gpu::cdi_apply::hooks::open_hook_work_dir;
            let scratch = crate::test_root::test_root("sup", "hookdir");
            let base = open_hook_work_dir(&scratch).unwrap();
            let (own, peer) = (
                base.create_owned("a").unwrap(),
                base.create_owned("a").unwrap(),
            );
            let other = base.create_owned("b").unwrap();
            let mut deps = ProductionStartDeps::new(scratch.to_path_buf());
            deps.cdi_hook_dir = Some(Arc::new(own));
            let count = |id: &str| std::fs::read_dir(scratch.join(id)).map_or(0, Iterator::count);
            assert_eq!((count("a"), count("b")), (2, 1));
            assert!(release_logged(&mut deps));
            assert_eq!((count("a"), count("b")), (1, 1));
            peer.remove().unwrap();
            assert!(!scratch.join("a").exists());
            assert_eq!(count("b"), 1);
            other.remove().unwrap();
        }

        /// GPU-2・SEC-1・CORE-3・#5598: cgroup の削除が失敗したら hook の場所に触れず（hook の子が居るかもしれない）、
        /// 消せた後にだけ消す。cgroup のルートは環境変数で偽ツリーへ差し替えるため、この試験だけを子で再実行する。
        #[test]
        fn gpu2_core3_5598_release_keeps_the_hook_dir_until_the_cgroup_is_gone() {
            use fandhe_container_gpu::cdi_apply::hooks::open_hook_work_dir;
            const NAME: &str =
                "gpu2_core3_5598_release_keeps_the_hook_dir_until_the_cgroup_is_gone";
            const ROOT_ENV: &str = "FANDHE_CONTAINER_TEST_CGROUP_ROOT";
            let Some(root) = std::env::var_os(ROOT_ENV) else {
                let scratch = crate::test_root::test_root("sup", "hookcg");
                let path = module_path!().split_once("::").unwrap().1;
                let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
                cmd.args(["--exact", &format!("{path}::{NAME}"), "--test-threads=1"])
                    .env(ROOT_ENV, scratch.as_os_str())
                    .env("FANDHE_CONTAINER_TEST_CGROUP_SELF", "/test.scope");
                // 期限を超えたら子をグループごと止めて回収し、`Err` で試験を失敗にする（REPAIR-5）。
                let out = crate::reap::output_within(&mut cmd, Duration::from_secs(30)).unwrap();
                let text = String::from_utf8_lossy(&out.stdout);
                assert!(
                    out.status.success() && text.contains("1 passed"),
                    "{text} {}",
                    String::from_utf8_lossy(&out.stderr)
                );
                return;
            };
            let root = std::path::PathBuf::from(root);
            let scope = root.join("test.scope");
            std::fs::create_dir(&scope).unwrap();
            for (file, body) in [
                ("cgroup.procs", ""),
                ("cgroup.subtree_control", ""),
                ("cgroup.controllers", ""),
                ("cgroup.type", "domain\n"),
            ] {
                std::fs::write(scope.join(file), body).unwrap();
            }
            let name =
                fandhe_container_core::cgroups::CgroupName::new(&ContainerId::new("a").unwrap())
                    .unwrap();
            let child = scope.join(name.as_str());
            std::fs::create_dir(&child).unwrap();
            // 普通のディレクトリは、ファイルがあれば `rmdir` が失敗する。
            std::fs::write(child.join("busy"), "").unwrap();
            let delegated = DelegatedCgroup::detect().unwrap();
            let cgroup = Arc::new(delegated.open_child(&name).unwrap().unwrap());

            let work = root.join("hooks");
            std::fs::create_dir(&work).unwrap();
            std::fs::set_permissions(&work, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .unwrap();
            let own = open_hook_work_dir(&work).unwrap().create_owned("a");
            let mut deps = ProductionStartDeps::new(root.clone());
            deps.cdi_hook_dir = Some(Arc::new(own.unwrap()));
            deps.cgroup = Some(HeldCgroup {
                delegated,
                cgroup,
                applied_resources: None,
            });
            let leaves = || std::fs::read_dir(work.join("a")).map_or(0, Iterator::count);

            let err = deps.release_cgroup().unwrap_err();
            assert_eq!(err.message(), "failed to remove the container cgroup");
            assert!(child.exists());
            assert_eq!(leaves(), 1);

            std::fs::remove_file(child.join("busy")).unwrap();
            assert_eq!(deps.release_cgroup(), Ok(()));
            assert!(!child.exists());
            assert!(!work.join("a").exists());
        }

        /// GPU-2・REPAIR-5・#5598: 後始末の期限は、内側の待ちの上限の合計に hook の作業ディレクトリの削除の上限を含む。
        #[test]
        fn gpu2_repair5_5598_after_failure_limit_covers_the_hook_dir_removal() {
            let t = StartTimeouts::default();
            let step = t.terminate() + t.confirm() + LAUNCHER_REPLY_GRACE * 2;
            let without_hooks = crate::start_contract::result_deadline(&t)
                + step * 3
                + crate::pid_share::KILL_ALL_LIMIT;
            assert_eq!(
                after_failure_limit(&t) - without_hooks,
                fandhe_container_gpu::cdi_apply::hooks::CDI_HOOK_DIR_REMOVE_LIMIT
            );
        }

        /// SEC-4・#2027: 確実な層の記録先を作れなければ `FailedPrecondition` の固定文言で起動を拒否し、作れていれば
        /// 同じ sink をそのまま返す。
        #[test]
        fn sec4_2027_seccomp_audit_sink_unavailable_refuses_start() {
            let err = require_seccomp_audit_sink(Err(ErrorCode::PermissionDenied))
                .err()
                .expect("refused");
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                err.message(),
                "the seccomp audit record path is unavailable"
            );
            let sink: Arc<dyn AuditSink> = Arc::new(OkSink);
            let got = require_seccomp_audit_sink(Ok(Arc::clone(&sink))).expect("kept");
            assert!(Arc::ptr_eq(&sink, &got));
        }

        /// SUP-12・SEC-1(#2713): 起動オプション文書の読み込みエラーは手順 4 がそのまま返して止める(既定値で続けない)。
        #[test]
        fn sup12_2713_options_error_stops_at_step_4() {
            let deps = ProductionStartDeps::new(std::env::temp_dir()).with_container_options_error(
                TraitError::new(ErrorCode::InvalidArgument, "options document is too large"),
            );
            let err = deps.check_launcher_available().unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            assert_eq!(err.message(), "options document is too large");
        }

        /// NET-9・12.4(#1940): ユーザー定義名の network は、再検証済みの pasta が無ければ手順 4 の前提確認で拒否し、
        /// 指定が無い・`none`・`host` の起動は pasta に触れない(既定は従来のまま)。
        #[test]
        fn net9_1940_named_network_requires_a_verified_pasta() {
            use crate::container_options::network::NetworkOptions;
            let with = |network: Option<&str>| {
                let n = NetworkOptions::parse(network, &[], &[], &[]).expect("network");
                ProductionStartDeps::new(std::env::temp_dir())
                    .with_container_options(ContainerOptions::new().with_network(n))
            };
            let err = with(Some("web")).check_pasta_wiring().unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(err.message(), "pasta path is not configured");
            for network in [None, Some("none"), Some("host")] {
                assert!(with(network).check_pasta_wiring().is_ok(), "{network:?}");
                assert!(with(network).pasta_wiring().expect("wiring").is_none());
            }
        }

        /// REPAIR-4(#1940): 単一スレッドの区間で積んだ pasta のログは `flush_deferred_logs` で空になる。
        #[test]
        fn repair4_1940_flush_deferred_logs_drains_the_buffer() {
            let deps = ProductionStartDeps::new(std::env::temp_dir());
            let buffer = deps.pasta_log_buffer();
            buffer.push("{}\n".to_owned());
            deps.flush_deferred_logs();
            assert!(buffer.take().is_empty());
        }

        /// SEC-4(#3359): 放棄・期限超過の後始末 `abandoned_cleanup` も遅延バッファを空にする。
        #[test]
        fn sec4_3359_abandoned_cleanup_drains_pasta_logs() {
            run_3359_abandoned_cleanup();
        }

        /// `sec4_3359_*` と `repair12_3434_*` が共有する本体。状態ルートは排他作成の `ScratchDir` の子（#3434）。
        fn run_3359_abandoned_cleanup() {
            // pid だけの名前を先に消さず、排他作成の `ScratchDir` の子（0700）を状態ルートにする（#3434・REPAIR-12）。
            let scratch =
                crate::scratch_root::ScratchDir::new("fc3359", std::time::Duration::from_secs(10));
            let dir = scratch.path().join("root");
            std::fs::create_dir(&dir).expect("dir");
            let deps = ProductionStartDeps::new(dir.clone());
            let buffer = deps.pasta_log_buffer();
            buffer.push("{}\n".to_owned());
            std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("chmod");
            let store: Arc<dyn StateStore> = Arc::new(
                fandhe_container_core::state_store::FileStateStore::open(
                    fandhe_container_core::state_store::StateRoot::from_override(dir.clone())
                        .expect("root"),
                )
                .expect("store"),
            );
            let id = ContainerId::new("c3359").expect("id");
            let outcome = PrepareOutcome::Failed {
                error: OciRuntimeError::new(LifecycleOp::Start, ErrorCode::Internal, "x"),
                cleanup: Cleanup::Nothing,
            };
            abandoned_cleanup(
                Box::new(deps),
                &store,
                &id,
                &StartTimeouts::default(),
                NetworkAttachMode::None,
                outcome,
            );
            assert!(buffer.take().is_empty());
        }

        /// REPAIR-12・#3434: 旧方式の pid だけの名前（`fc3359-<pid>`）の残骸（FIFO を含む）が残っていても、
        /// 後始末の試験は残骸と衝突せず、残骸に触れない。残骸は排他作成できた場合だけ自分で消す。
        #[cfg(unix)]
        #[test]
        fn repair12_3434_abandoned_cleanup_ignores_legacy_pid_residue() {
            use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
            fn snap(p: &std::path::Path) -> Option<(u64, u64, bool)> {
                let m = std::fs::symlink_metadata(p).ok()?;
                Some((m.dev(), m.ino(), m.file_type().is_fifo()))
            }
            struct Cleanup(std::path::PathBuf, bool);
            impl Drop for Cleanup {
                fn drop(&mut self) {
                    if self.1 {
                        let _ = std::fs::remove_dir_all(&self.0);
                    }
                }
            }
            let legacy = std::env::temp_dir().join(format!("fc3359-{}", std::process::id()));
            let created = std::fs::create_dir(&legacy).is_ok();
            let _cleanup = Cleanup(legacy.clone(), created);
            if created {
                // 期限つきで実行し、超過したら kill して期限つきで回収する（REPAIR-5）。
                let mut child = std::process::Command::new("mkfifo")
                    .arg(legacy.join("@lock"))
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                    .expect("spawn mkfifo");
                let deadline = Instant::now() + Duration::from_secs(10);
                loop {
                    if let Some(status) = child.try_wait().expect("try_wait mkfifo") {
                        assert!(status.success(), "mkfifo failed: {status:?}");
                        break;
                    }
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let reap = Instant::now() + Duration::from_secs(5);
                        while child.try_wait().ok().flatten().is_none() && Instant::now() < reap {
                            std::thread::sleep(Duration::from_millis(10));
                        }
                        panic!("mkfifo did not finish within 10s");
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                std::fs::write(legacy.join("file"), b"x").expect("write residue");
            }
            // 既存の残骸を使う場合は処理前の状態を記録し、不変性を比較する。
            let before = snap(&legacy.join("@lock"));
            run_3359_abandoned_cleanup();
            let now = snap(&legacy.join("@lock"));
            if created {
                assert!(matches!(now, Some((_, _, true))), "{now:?}");
            } else {
                assert_eq!(now, before);
            }
        }

        /// SUP-12(#2713): 文書が無ければ `None`、あれば検証済みのオプション、壊れていればエラー(手順 2c の本体)。
        #[cfg(target_os = "linux")]
        #[test]
        fn sup12_2713_prepare_container_options_reads_document() {
            use crate::container_options::document::ContainerOptionsDocument;
            use crate::container_options::store;
            // 排他作成の `ScratchDir` の子を状態ルートにする（#3434・REPAIR-12）。
            let scratch = crate::scratch_root::ScratchDir::new(
                "fcopt-prep",
                std::time::Duration::from_secs(10),
            );
            let root = scratch.path().join("root");
            std::fs::create_dir(&root).expect("root");
            std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("chmod");
            let store_dyn: Arc<dyn StateStore> = Arc::new(
                fandhe_container_core::state_store::FileStateStore::open(
                    fandhe_container_core::state_store::StateRoot::from_override(root.clone())
                        .expect("root"),
                )
                .expect("store"),
            );
            let id = ContainerId::new("c1").expect("id");
            let until = Some(Instant::now() + Duration::from_secs(30));
            // 記録が無いときは文書を採用しない。
            assert!(
                prepare_container_options(&store_dyn, &root, &id, until)
                    .expect("none")
                    .is_none()
            );
            let bundle = root.join("bundle");
            std::fs::create_dir_all(&bundle).expect("bundle");
            let create_record = |generation: Option<&str>| {
                let mut req = fandhe_container_core::traits::CreateStateRequest::new(
                    fandhe_container_core::traits::ContainerStatus::created(id.clone(), None),
                    bundle.clone(),
                )
                .expect("req");
                if let Some(g) = generation {
                    req = req.with_annotations(
                        fandhe_container_core::traits::Annotations::new([(
                            store::GENERATION_ANNOTATION.to_owned(),
                            g.to_owned(),
                        )])
                        .expect("annotations"),
                    );
                }
                store_dyn.create(&req).expect("create")
            };
            let doc = ContainerOptionsDocument::new(
                vec!["nofile=1024:2048".into()],
                vec!["A=1".into()],
                None,
                None,
                vec![],
            )
            .expect("doc")
            .with_generation("gen-1".into())
            .expect("gen");
            store::write_new(&root, &id, &doc).expect("write");
            // 世代の無い記録(plugin-cri 経由・別の世代)では、残っていた文書を採用しない。
            let rec = create_record(None);
            assert!(
                prepare_container_options(&store_dyn, &root, &id, until)
                    .expect("stale is ignored")
                    .is_none()
            );
            store_dyn
                .delete(&fandhe_container_core::traits::DeleteStateRequest::new(
                    id.clone(),
                    rec.revision(),
                ))
                .expect("delete");
            // 世代が違う記録は、削除と作成の競合の疑いとして拒否する(旧文書で新記録を黙って既定値にしない)。
            let rec = create_record(Some("gen-2"));
            let err = prepare_container_options(&store_dyn, &root, &id, until).unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            store_dyn
                .delete(&fandhe_container_core::traits::DeleteStateRequest::new(
                    id.clone(),
                    rec.revision(),
                ))
                .expect("delete");
            // 世代が一致すれば採用する。
            create_record(Some("gen-1"));
            let got = prepare_container_options(&store_dyn, &root, &id, until)
                .expect("read")
                .expect("some");
            assert_eq!(got.env().to_env_strings(), vec!["A=1"]);
            assert_eq!(got.rlimits().len(), 1);
            // 記録は世代を持つのに文書が無ければ、黙って既定値にせず拒否する。
            store::remove(&root, &id).expect("remove");
            let err = prepare_container_options(&store_dyn, &root, &id, until).unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            // 壊れた文書は拒否する。
            let path = store::options_path(&root, &id);
            std::fs::write(&path, b"junk").expect("corrupt");
            std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
                .expect("chmod");
            let err = prepare_container_options(&store_dyn, &root, &id, until).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument);
            let _ = std::fs::remove_dir_all(&root);
        }

        /// NET-6・NET-9・CLI-1(#3329): 手順 2c は、ユーザー定義名の定義が消えていれば pasta の再検証より前に拒否する。
        /// none / host の文書と文書なしは、定義ストアを開かない(何も作らない)。
        #[cfg(target_os = "linux")]
        #[test]
        fn net6_3329_options_recheck_named_definition_before_pasta_verify() {
            use crate::container_options::document::ContainerOptionsDocument;
            use fandhe_container_net::network_store::{NetworkDefinition, NetworkStore};
            let scratch = crate::scratch_root::ScratchDir::new(
                "fcopt-3329",
                std::time::Duration::from_secs(10),
            );
            let root = scratch.path().join("root");
            std::fs::create_dir(&root).expect("root");
            std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("chmod");
            let id = ContainerId::new("c1").expect("id");
            let logs = crate::pasta_attach::PastaLogBuffer::new();
            let named = ContainerOptionsDocument::default()
                .with_network(Some("web".into()), vec![], vec![])
                .expect("doc");
            // 定義が無い: 固定文言の FailedPrecondition。ストアも作らない。
            let err = options_with_verified_pasta(&named, &id, &logs, &root).unwrap_err();
            assert_eq!(
                (err.code(), err.message()),
                (
                    ErrorCode::FailedPrecondition,
                    "network definition no longer exists"
                )
            );
            assert!(!root.join("@networks").exists());
            // none / host は照合しない。
            for mode in ["none", "host"] {
                let d = ContainerOptionsDocument::default()
                    .with_network(Some(mode.into()), vec![], vec![])
                    .expect("doc");
                options_with_verified_pasta(&d, &id, &logs, &root).expect(mode);
            }
            assert!(!root.join("@networks").exists());
            // 定義がある(pasta)と通る(pasta の記録は無いので再検証は呼ばれない)。
            let store = NetworkStore::open(&root).expect("open");
            store
                .create(&NetworkDefinition::pasta("web").expect("def"))
                .expect("create");
            let _ = logs.take();
            options_with_verified_pasta(&named, &id, &logs, &root).expect("present");
            // 定義ストアの open / get の成否と所要時間が遅延ログに積まれる(REPAIR-4)。
            let lines = logs.take().join("");
            assert!(lines.contains("\"event\":\"network_store_op\""), "{lines}");
            assert!(lines.contains("\"op\":\"network.store.get\""), "{lines}");
            assert!(lines.contains("\"result\":\"ok\""), "{lines}");
            // 消されると再び拒否する。
            store
                .remove(&fandhe_container_net::network::NetworkName::new("web").expect("n"))
                .expect("rm");
            let err = options_with_verified_pasta(&named, &id, &logs, &root).unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        }

        /// NET-1・SEC-1・REPAIR-4: 接続へ進むのは、要る capability を 2 つとも permitted と effective に持つ起動だけ。関係の無い
        /// capability だけの起動と、`/proc/self/status` を読み解けない起動は、それぞれの理由で断る。
        #[cfg(feature = "net-plugin")]
        #[test]
        fn net1_6108_bridge_needs_both_capabilities_and_a_readable_status() {
            use crate::container_options::document::ContainerOptionsDocument;
            let options = ContainerOptionsDocument::default()
                .with_network(Some("web".into()), vec![], vec![])
                .expect("doc")
                .to_container_options()
                .expect("options");
            let status = |prm: u64, eff: u64| {
                format!(
                    "Name:\tx\nUid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\nGroups:\t\nNoNewPrivs:\t0\n\
                     CapInh:\t0000000000000000\nCapPrm:\t{prm:016x}\nCapEff:\t{eff:016x}\n\
                     CapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\n"
                )
            };
            // CAP_NET_ADMIN（12）と CAP_SYS_ADMIN（21）。
            let (net, sys, dac) = (1u64 << 12, 1u64 << 21, 1u64 << 1);
            let both = net | sys;
            let refused = "supervisor lacks the privileges to connect the container network";
            let readable = status(both, both);
            for (text, want) in [
                (readable.clone(), Ok(true)),
                (status(both | dac, both | dac), Ok(true)),
                (status(0, 0), Err(refused)),
                (status(dac, dac), Err(refused)),
                (status(net, net), Err(refused)),
                (status(sys, sys), Err(refused)),
                (status(both, net), Err(refused)),
                (String::new(), Err("missing field CapInh")),
                (
                    readable.replace("CapEff:", "CapXxx:"),
                    Err("missing field CapEff"),
                ),
                (
                    readable.replace("CapPrm:\t0", "CapPrm:\tz"),
                    Err("field CapPrm is not a 64-bit hexadecimal mask"),
                ),
            ] {
                let got = bridge_options(options.clone(), &text).map(|o| o.network().is_bridge());
                let got = got.map_err(|e| (e.code(), e.message().to_owned()));
                let want = want.map_err(|m| (ErrorCode::FailedPrecondition, m.to_owned()));
                assert_eq!(got, want, "{text}");
            }
            // `-p`（#5838）: 公開できるものは接続へ進み、できないものはここ（起動・接続の前）で断る。権限の不足が先。
            let address = "host address must be an explicit unicast non-loopback address";
            for (publish, text, want) in [
                ("192.0.2.10:8080:80", &readable, Ok(1)),
                (
                    "8080:80",
                    &readable,
                    Err((ErrorCode::InvalidArgument, address)),
                ),
                (
                    "8080:80",
                    &status(0, 0),
                    Err((ErrorCode::FailedPrecondition, refused)),
                ),
            ] {
                let options = ContainerOptionsDocument::default()
                    .with_network(Some("web".into()), vec![], vec![])
                    .and_then(|d| d.with_publish(vec![publish.into()]))
                    .and_then(|d| d.to_container_options())
                    .expect("options");
                let got = bridge_options(options, text).and_then(|o| o.network().port_publishes());
                let got = got.map(|p| p.len());
                let got = got.map_err(|e| (e.code(), e.message().to_owned()));
                let want = want.map_err(|(c, m)| (c, m.to_owned()));
                assert_eq!(got, want, "{publish}");
            }
        }

        /// NET-1・NET-6・CORE-6・SUP-14: bridge の定義を接続の対象にするのは capability を持つ起動だけで、pasta の記録がある文書と
        /// 持たない起動は、それぞれの理由の文言で拒否する（ERR-1・#6128）。非 root の実行は後者、root の実行は前者を通る。
        #[test]
        fn net1_3074_bridge_is_attached_only_by_a_privileged_start() {
            use crate::container_options::document::ContainerOptionsDocument;
            use fandhe_container_net::netlink_route::IpPrefix;
            use fandhe_container_net::network_store::{NetworkDefinition, NetworkStore};
            let scratch = crate::scratch_root::ScratchDir::new(
                "fcopt-3074",
                std::time::Duration::from_secs(10),
            );
            let root = scratch.path().join("root");
            std::fs::create_dir(&root).expect("root");
            std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("chmod");
            let subnet = IpPrefix::new(std::net::Ipv4Addr::new(10, 89, 1, 0).into(), 24);
            let definition = NetworkDefinition::bridge("web", subnet.expect("prefix"));
            let store = NetworkStore::open(&root).expect("open");
            store.create(&definition.expect("def")).expect("create");
            let id = ContainerId::new("c1").expect("id");
            let logs = crate::pasta_attach::PastaLogBuffer::new();
            let named = ContainerOptionsDocument::default()
                .with_network(Some("web".into()), vec![], vec![])
                .expect("doc");
            let recorded = named
                .clone()
                .with_pasta(Some("20260120 0 1 1 1 0 1 0 0 755\n/usr/bin/pasta".into()))
                .expect("record");
            let elevated = crate::net_plugin_rpc::holds_net_plugin_capabilities(
                &read_self_status().expect("status"),
            )
            .expect("parse");
            let mismatch = "network definition does not match the container";
            let unprivileged = "supervisor lacks the privileges to connect the container network";
            for (doc, attaches, refused) in [
                (&named, elevated, unprivileged),
                (&recorded, false, mismatch),
            ] {
                let got = options_with_verified_pasta(doc, &id, &logs, &root);
                let got = got.map(|o| o.network().is_bridge());
                let got = got.map_err(|e| (e.code(), e.message().to_owned()));
                let want = if attaches {
                    Ok(true)
                } else {
                    Err((ErrorCode::FailedPrecondition, refused.to_owned()))
                };
                assert_eq!(got, want);
            }
            #[cfg(feature = "net-plugin")]
            {
                // 作成へ渡すサブネットは定義のもので、公開するポートは文書のもの。定義が無い・bridge でないなら断る。
                store
                    .create(&NetworkDefinition::pasta("slirp").expect("def"))
                    .expect("create");
                let publish = fandhe_container_net::network::PortPublish::new(
                    fandhe_container_net::network::PortProtocol::Tcp,
                    [192, 0, 2, 10].into(),
                    8080,
                    80,
                )
                .expect("publish");
                let options = named
                    .with_publish(vec!["192.0.2.10:8080:80".into()])
                    .and_then(|d| d.to_container_options())
                    .expect("options");
                let read = |name| {
                    let name = fandhe_container_net::network::NetworkName::new(name).expect("name");
                    bridge_network(&root, &name, options.network(), &id, &logs, Instant::now())
                        .map(|n| {
                            assert_eq!(n.publish, [publish]);
                            (
                                n.name.as_str().to_owned(),
                                n.subnet.addr(),
                                n.subnet.prefix_len(),
                            )
                        })
                        .map_err(|e| (e.code(), e.message().to_owned()))
                };
                let addr = std::net::Ipv4Addr::new(10, 89, 1, 0).into();
                assert_eq!(read("web"), Ok(("web".to_owned(), addr, 24)));
                for (name, message) in [
                    ("gone", "network definition no longer exists"),
                    ("slirp", "network definition does not match the container"),
                ] {
                    let want = (ErrorCode::FailedPrecondition, message.to_owned());
                    assert_eq!(read(name), Err(want));
                }
            }
        }

        /// REPAIR-4・REPAIR-5・ERR-4・PLUG-12: socket の置き場の残骸を掃除できなかった知らせは、後に続く行と別の行の JSON で
        /// 遅延ログに積まれる。その後の検査（パスの長さ）で失敗しても失われない。
        #[cfg(feature = "net-plugin")]
        #[test]
        fn repair4_6108_sweep_failure_is_logged_on_its_own_line() {
            use crate::net_plugin_start::tests::{Dir, verified_plugin};
            use fandhe_container_core::traits::{IpCidr, NetworkName};
            use std::os::unix::fs::PermissionsExt as _;
            let mkdir = |path: &std::path::Path, mode| {
                std::fs::create_dir_all(path).expect("mkdir");
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                    .expect("chmod");
            };
            let scratch = crate::scratch_root::ScratchDir::new(
                "fcsweep-6108",
                std::time::Duration::from_secs(10),
            );
            // plugin の置き場は、他ユーザーが書ける祖先（`/tmp`）の下だと信頼されない。
            let home = std::path::PathBuf::from(std::env::var_os("HOME").expect("HOME"));
            let bin = Dir::new(home, "sweep", 0o755);
            let id = ContainerId::new("c1").expect("id");
            let logged = |root: std::path::PathBuf| {
                mkdir(&root, 0o700);
                let sockets = root.join("@plugin-net");
                mkdir(&sockets, 0o700);
                mkdir(&sockets.join("fandhe-container"), 0o700);
                // 走査位置ヒントの名前がディレクトリだと、排他を確かめられず掃除を始めない。
                mkdir(&sockets.join("fandhe-container/fcsweep-cursor"), 0o700);
                // 前の接続の印。切り離しの分の残り時間が無いので、plugin を起動せずに「残り得る」と知らせる。
                mkdir(&sockets.join("attached"), 0o700);
                std::fs::write(sockets.join("attached/c1"), "other").expect("mark");
                let subnet = IpCidr::new(std::net::Ipv4Addr::new(10, 89, 1, 0).into(), 24);
                let network = crate::net_plugin_start::BridgeNetwork {
                    name: NetworkName::new("web").expect("name"),
                    subnet: subnet.expect("subnet"),
                    publish: vec![],
                };
                let mut deps = ProductionStartDeps::new(root);
                let until = Instant::now() + std::time::Duration::from_secs(11);
                let failed = deps
                    .attach_verified(verified_plugin(&bin.0), network, &id, until)
                    .unwrap_err();
                let lines = deps.pasta_logs.take().concat();
                let lines: Vec<String> = lines
                    .lines()
                    .map(|line| {
                        crate::stats::tests::parse_json(line).expect(line);
                        line.to_owned()
                    })
                    .collect();
                (failed.message().to_owned(), lines)
            };
            let sweep = "{\"event\":\"plugin_sweep_one_shot\",\"op\":\"plugin.sweep_one_shot\",\"success\":false,\
                \"error_code\":\"FAILED_PRECONDITION\",\"incomplete\":false}"
                .to_owned();
            let left = network_left_line(ErrorCode::Timeout);
            let short = logged(scratch.path().join("s"));
            let long = logged(scratch.path().join("l".repeat(100)));
            assert_eq!(
                short,
                (
                    "not enough time left to call the network plugin".to_owned(),
                    vec![sweep.clone(), left]
                )
            );
            let too_long = "state root path is too long for the network plugin socket; \
                use a shorter --root";
            assert_eq!(long, (too_long.to_owned(), vec![sweep]));
        }

        /// NET-6・NET-9・CLI-1・REPAIR-5(#3575・D10 のロック順): 手順 2c は net の全体ロックを待つ間、FCOPT1 の ID ロックを
        /// 持たない(ID ロックを持ったまま net のロックを待つ逆順の経路が無いことの照合)。排他ロックを握る試験の間、
        /// 同じ ID の ID ロックが即座に取れ、2c は期限(1 秒)で net のコードを保った `Timeout` になる。
        #[cfg(target_os = "linux")]
        #[test]
        fn net6_net9_cli1_3575_step_2c_waits_on_net_lock_without_id_lock() {
            use crate::container_options::document::ContainerOptionsDocument;
            use crate::container_options::store as options_store;
            use fandhe_container_net::network_store::{NetworkDefinition, NetworkStore};
            let scratch = crate::scratch_root::ScratchDir::new(
                "fcopt-3575",
                std::time::Duration::from_secs(10),
            );
            let root = scratch.path().join("root");
            std::fs::create_dir(&root).expect("root");
            std::fs::set_permissions(&root, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("chmod");
            let id = ContainerId::new("c1").expect("id");
            let named = ContainerOptionsDocument::default()
                .with_network(Some("web".into()), vec![], vec![])
                .expect("doc");
            let net = NetworkStore::open(&root).expect("open");
            net.create(&NetworkDefinition::pasta("web").expect("def"))
                .expect("create");
            // network rm の代役として全体の排他ロックを握る。
            let _excl = net.lock_global_exclusive().expect("exclusive");
            let (started_tx, started_rx) = std::sync::mpsc::channel::<()>();
            std::thread::scope(|sc| {
                let step = sc.spawn(|| {
                    let logs = crate::pasta_attach::PastaLogBuffer::new();
                    started_tx.send(()).expect("started");
                    options_with_verified_pasta(&named, &id, &logs, &root)
                });
                started_rx
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .expect("2c started");
                // 2c が net の待ちに入っている間も、同じ ID の ID ロックは取れる。
                std::thread::sleep(std::time::Duration::from_millis(200));
                let lock =
                    options_store::acquire_lock(&root, &id, std::time::Duration::from_millis(500))
                        .expect("2c must not hold the id lock while waiting on the net lock");
                drop(lock);
                let err = step.join().expect("2c thread").unwrap_err();
                assert_eq!(err.code(), ErrorCode::Timeout);
            });
        }

        /// SEC-4・#2027: 応答者（ハブ）の無い本番の deps は手順 4 で拒否する（確実な層を満たせない構成は起動しない）。
        #[test]
        fn sec4_2027_deps_without_seccomp_hub_refuse_at_step_4() {
            let mut deps = ProductionStartDeps::new(std::env::temp_dir());
            deps.privilege = Ok(LaunchPrivilege {
                privilege: IsolationPrivilege::RootlessSingleId,
                subordinate: None,
            });
            let err = deps.check_launcher_available().unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                err.message(),
                "the seccomp audit record path is unavailable"
            );
        }

        /// SEC-4・#2027: 前倒し判定。縮退（`kill_process` が記録されない・Landlock ABI 6）は厳格モードだけが拒否し、
        /// 既定では通す。全項目が揃っていれば厳格モードでも通る。
        #[test]
        fn sec4_2027_precheck_audit_coverage_by_policy() {
            use fandhe_container_core::launch_isolation::RecordedLandlockAudit;
            let mut degraded = KernelAuditProbe::all_clear();
            degraded.actions_logged = Some("kill_thread trap errno".to_owned());
            let abi6 = RecordedLandlockAudit::Unavailable { detected_abi: 6 };
            let abi7 = RecordedLandlockAudit::KernelAuditRequested;
            assert!(
                precheck_audit_coverage(&degraded, abi6, AuditCoveragePolicy::BestEffort).is_ok()
            );
            let err =
                precheck_audit_coverage(&degraded, abi6, AuditCoveragePolicy::Strict).unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                err.message(),
                "audit coverage is degraded and the strict audit policy refuses to start"
            );
            assert!(
                precheck_audit_coverage(
                    &KernelAuditProbe::all_clear(),
                    abi7,
                    AuditCoveragePolicy::Strict
                )
                .is_ok()
            );
        }

        /// SEC-5: rootful は PERMISSION_DENIED（#4709）で、設定ファイルに依らない。
        #[test]
        fn sec5_rootful_still_rejected_before_any_file_is_read() {
            let e = resolve_with("root", Some(ALICE), None, None, "0\t0\t0\t0")
                .err()
                .unwrap();
            assert_eq!(e.code(), ErrorCode::PermissionDenied);
        }

        /// REPAIR-1・SUP-3: launcher の構築器は 1 か所（start と restart の再 launch が同じ設定を使う）。
        #[test]
        fn launcher_builder_is_constructed_in_one_place() {
            let src = include_str!("start_entry.rs");
            let production = src.split("#[cfg(test)]").next().unwrap_or(src);
            assert_eq!(
                production.matches("ProductionLauncher::builder()").count(),
                1
            );
        }

        /// CORE-2・CORE-6: 中断した start の回復用 launcher は、helper が無くても構築できる（写像の検証に依存しない）。
        /// 新規 start 用は helper の検証で拒否される。
        #[test]
        fn recovery_launcher_does_not_validate_mapping_helpers() {
            struct NullSink;
            impl AuditSink for NullSink {
                fn record(
                    &self,
                    _: &fandhe_container_core::audit_log::AuditRecord,
                ) -> Result<(), TraitError> {
                    Ok(())
                }
            }
            // 一意・排他作成の親の子を使う（pid だけの名前の残骸を拾わない。#3374・REPAIR-12）。
            let scratch =
                crate::scratch_root::ScratchDir::new("fc-rec", std::time::Duration::from_secs(10));
            let dir = scratch.path().join("root");
            std::fs::create_dir(&dir).unwrap();
            let missing = dir.join("absent");
            let source = SubordinateIdSource::with_paths(
                Some("alice".to_owned()),
                &missing,
                &missing,
                &missing,
                &missing,
                Duration::from_secs(5),
            )
            .unwrap();
            let mut deps = ProductionStartDeps::new(dir.clone());
            deps.privilege = Ok(LaunchPrivilege {
                privilege: IsolationPrivilege::RootlessSubordinateIds,
                subordinate: Some(source),
            });
            // 範囲写像なら、入口は `newuidmap`・`newgidmap` のための 2 つを bounding に残す（SEC-5・#6172）。
            assert!(deps.uses_subordinate_ids());
            deps.recovery_privilege = Ok(IsolationPrivilege::RootlessSingleId);
            let sink: Arc<dyn AuditSink> = Arc::new(NullSink);
            let strict = deps
                .launcher_builder(true)
                .unwrap()
                .audit_sink(Arc::clone(&sink))
                .build();
            assert!(strict.is_err());
            let recovery = deps
                .launcher_builder(false)
                .unwrap()
                .audit_sink(sink)
                .build();
            assert!(recovery.is_ok());
            // subuid / subgid の設定が壊れて `privilege` が Err でも、回復用の構築器は作れる（CORE-2・CORE-6）。
            deps.privilege = Err(TraitError::new(
                ErrorCode::FailedPrecondition,
                "subordinate id configuration is unusable",
            ));
            assert!(deps.launcher_builder(true).is_err());
            assert!(deps.launcher_builder(false).is_ok());
        }

        /// SEC-1・SUP-1・#2132: fd 0〜2 のどれかが閉じていれば FAILED_PRECONDITION、すべて開いていれば通る。
        #[test]
        fn stdio_check_rejects_any_closed_standard_fd() {
            assert!(check_stdio_open(|_| true).is_ok());
            for closed in 0..3 {
                let e = check_stdio_open(|fd| fd != closed).unwrap_err();
                assert_eq!(e.code(), ErrorCode::FailedPrecondition);
                assert_eq!(e.message(), "stdin, stdout and stderr must be open");
            }
        }
        use fandhe_container_core::traits::{
            CreateStateRequest, DeleteStateRequest, DeleteStateResponse, ListStateRequest,
            StateList,
        };

        /// SEC-4・SUP-1・#2058: 監査中継は単一スレッドでしか作れないため、`run_start_until`（`stderr_sink` の常駐スレッドを
        /// 作る）より前に生成する。実プロセスの単一スレッド条件はテストハーネス（複数スレッド）では再現できないので、
        /// 入口の呼び出し順をソースで固定し、前後が入れ替わる退行（接続拒否が監査へ届かなくなる）を検出する。
        #[test]
        fn sec4_audit_relay_is_spawned_before_the_first_logging_thread() {
            let src = include_str!("start_entry.rs");
            // テスト自身の文字列リテラルに一致しないよう、`run_main_inner` の本体から探す(宣言はテストより前にある)。
            let body = src
                .find("fn run_main_inner<")
                .expect("run_main_inner in the entry");
            let entry = src[body..]
                .find("let relay = crate::audit_relay::open_control_audit_relay(")
                .map(|p| p + body)
                .expect("relay construction in the entry");
            assert!(
                entry < src.find("mod tests").unwrap_or(usize::MAX),
                "relay construction must be found in the production code"
            );
            let spawn = entry;
            // 停止シグナルを無視する構築口を使うこと(#3415)。実体は audit_relay.rs。
            let relay_src = include_str!("audit_relay.rs");
            assert!(
                relay_src.contains(".and_then(ControlAuditRelay::spawn_ignoring_stop_signals)"),
                "the supervisor relay must use the stop-signal-ignoring constructor"
            );
            let run = src[entry..]
                .find("start_after_options(\n")
                .map(|p| p + entry)
                .expect("start_after_options call in the entry");
            assert!(spawn < run, "relay must be spawned before run_start_until");
            // CORE-3・SUP-1: helper は委譲 cgroup に属するため、deps へ同伴プロセスとして宣言してから起動する。
            let deps = src[entry..]
                .find(".with_companions(companions)")
                .map(|p| p + entry)
                .expect("companions declared to the start deps");
            assert!(
                spawn < deps && deps < run,
                "helper must be declared as a cgroup companion before run_start_until"
            );
        }

        /// SEC-1・#5837: plugin-net にだけ渡す capability は、最初の子（監査の helper）を作る前に継承から外す。
        /// 実プロセスの権限は実機前提試験 `net_plugin_real` が照合し、呼ぶ順はソースで固定する。
        #[test]
        fn sec1_5837_bind_capability_is_withheld_before_the_first_child() {
            let src = include_str!("start_entry.rs");
            let production = src.split("#[cfg(test)]").next().unwrap_or(src);
            let entry = &production[production.find("fn run_main_inner<").expect("entry")..];
            let at = |call: &str| entry.find(call).expect(call);
            let withhold = at("withhold_net_plugin_capability_from_children() {");
            assert!(at("if !is_single_threaded()") < withhold);
            assert!(withhold < at("enter_guest_container_scope("));
            assert!(withhold < at("open_control_audit_relay("));
        }

        /// SEC-1・SEC-5・#6172: 範囲写像でない supervisor は、監査の helper を作る前に `CAP_SETGID`・`CAP_SETUID` を bounding から
        /// 落とす。権限モデルを決められなかったときも落とす側に倒す。
        #[test]
        fn sec1_6172_id_map_capabilities_are_dropped_before_the_audit_helper() {
            let src = include_str!("start_entry.rs");
            let production = src.split("#[cfg(test)]").next().unwrap_or(src);
            let entry = &production[production.find("fn run_main_inner<").expect("entry")..];
            let at = |call: &str| entry.find(call).expect(call);
            let drop = at("if !deps.uses_subordinate_ids()");
            assert!(drop < at("drop_id_map_helper_capabilities()"));
            assert!(at("out.limit_until(deadline)") < drop);
            assert!(at("drop_id_map_helper_capabilities()") < at("open_control_audit_relay("));

            let mut deps = ProductionStartDeps::new(std::env::temp_dir());
            deps.privilege = Err(TraitError::new(ErrorCode::Internal, "unreadable"));
            assert!(!deps.uses_subordinate_ids());
            deps.privilege = Ok(LaunchPrivilege {
                privilege: IsolationPrivilege::RootlessSingleId,
                subordinate: None,
            });
            assert!(!deps.uses_subordinate_ids());
        }

        /// SEC-4・ESC-06・#2236: 本番の入口は relay を launcher の回収点の記録先（`exit_audit_sink`）へ渡し、launch の時点の
        /// 記録先（`audit_sink`）は `FileAuditSink` のままにする。実プロセスの結線は単一スレッド条件のためソースで固定する。
        #[test]
        fn sec4_2236_relay_is_wired_to_the_exit_audit_only() {
            let src = include_str!("start_entry.rs");
            let production = src.split("#[cfg(test)]").next().unwrap_or(src);
            let entry = production
                .find("fn run_main_inner<")
                .expect("run_main_inner in the entry");
            let wire = production[entry..]
                .find(".with_exit_audit_sink(Arc::clone(audit))")
                .map(|p| p + entry)
                .expect("relay is passed as the exit audit sink");
            let run = production[entry..]
                .find("start_after_options(\n")
                .map(|p| p + entry)
                .expect("start_after_options call in the entry");
            assert!(wire < run, "relay must be wired before run_start_until");
            let build = production
                .find("fn build_launcher(")
                .expect("build_launcher");
            let body = &production[build..];
            let exit = body
                .find("builder.exit_audit_sink(Arc::clone(sink))")
                .expect("exit audit sink passed to the launcher builder");
            let main = body
                .find(".audit_sink(Arc::clone(audit))")
                .expect("launch-time audit sink");
            assert!(main < exit);
            // 回復用の launcher は launch しないので、exit 監査の記録先を渡さない。
            let recover = production
                .find("self.launcher_builder(false)?")
                .expect("recover_interrupted builds the recovery launcher");
            let recover_end = production[recover..]
                .find("recover_interrupted_start_reported(store")
                .map(|p| p + recover)
                .expect("recovery call follows the builder");
            assert!(!production[recover..recover_end].contains("exit_audit_sink("));
        }

        /// SEC-4・#2481: 本番の入口は relay を start の検証の拒否の記録先（`rejection_audit_sink`）へ渡し、回復用の
        /// launcher には渡さない。実プロセスの結線は単一スレッド条件のためソースで固定する。
        #[test]
        fn sec4_2481_relay_is_wired_to_the_rejection_point() {
            let src = include_str!("start_entry.rs");
            let production = src.split("#[cfg(test)]").next().unwrap_or(src);
            let entry = production
                .find("fn run_main_inner<")
                .expect("run_main_inner in the entry");
            let wire = production[entry..]
                .find(".with_rejection_audit_sink(Arc::clone(audit))")
                .map(|p| p + entry)
                .expect("relay is passed as the rejection audit sink");
            let run = production[entry..]
                .find("start_after_options(\n")
                .map(|p| p + entry)
                .expect("start_after_options call in the entry");
            assert!(wire < run, "relay must be wired before run_start_until");
            let build = production
                .find("fn build_launcher(")
                .expect("build_launcher");
            assert!(production[build..].contains("builder.rejection_audit_sink(Arc::clone(sink))"));
            let recover = production
                .find("self.launcher_builder(false)?")
                .expect("recover_interrupted builds the recovery launcher");
            let recover_end = production[recover..]
                .find("recover_interrupted_start_reported(store")
                .map(|p| p + recover)
                .expect("recovery call follows the builder");
            assert!(!production[recover..recover_end].contains("rejection_audit_sink("));
        }

        /// REPAIR-4・#4780: `recovery_log_line` は根拠ごとに固定語彙の 1 行（末尾の LF なし）を返す。`RecoveredStart` は
        /// core の外で作れないため、本物の `recover_interrupted_start_reported` を根拠を返す偽の launcher で通して得る。
        #[test]
        fn repair4_4780_recovery_log_line_bytes() {
            use fandhe_container_core::oci_runtime::{
                LaunchSpec, LaunchedProcess, NoProcessEvidence, RecordedCgroupOutcome,
                recover_interrupted_start_reported,
            };
            use fandhe_container_core::traits::{
                CgroupPlacement, ContainerStatus, CreateStateRequest, GetStateRequest,
                UpdateStateRequest,
            };
            struct Evidence(NoProcessEvidence);
            impl ProcessLauncher for Evidence {
                fn launch(
                    &self,
                    _: &LaunchSpec,
                    _: Duration,
                ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
                    Err(TraitError::new(ErrorCode::Internal, "not used"))
                }
                fn confirm_no_process_recorded_detailed(
                    &self,
                    _: &ContainerId,
                    _: Option<&CgroupPlacement>,
                    _: Duration,
                ) -> Result<NoProcessEvidence, TraitError> {
                    Ok(self.0)
                }
            }
            let scratch =
                crate::scratch_root::ScratchDir::new("fc4780", std::time::Duration::from_secs(10));
            let bundle = scratch.path().join("bundle");
            let dir = scratch.path().join("root");
            std::fs::create_dir(&bundle).expect("bundle");
            std::fs::create_dir(&dir).expect("dir");
            std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))
                .expect("chmod");
            let store = fandhe_container_core::state_store::FileStateStore::open(
                fandhe_container_core::state_store::StateRoot::from_override(dir).expect("root"),
            )
            .expect("store");
            let cases = [
                (NoProcessEvidence::LaunchLedger, "launch_ledger"),
                (
                    NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::AlreadyAbsent),
                    "already_absent",
                ),
                (
                    NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::WasEmpty),
                    "was_empty",
                ),
                (
                    NoProcessEvidence::RecordedCgroup(RecordedCgroupOutcome::Killed),
                    "killed",
                ),
                (NoProcessEvidence::Unreported, "unreported"),
            ];
            for (n, (evidence, word)) in cases.into_iter().enumerate() {
                let id = ContainerId::new(format!("c4780-{n}")).expect("id");
                let created = store
                    .create(
                        &CreateStateRequest::new(
                            ContainerStatus::created(id.clone(), None),
                            bundle.clone(),
                        )
                        .expect("req"),
                    )
                    .expect("create");
                store
                    .update(&UpdateStateRequest::new(
                        ContainerStatus::running(id.clone(), None),
                        created.revision(),
                    ))
                    .expect("reserve");
                let launcher: Arc<dyn ProcessLauncher> = Arc::new(Evidence(evidence));
                let recovered = recover_interrupted_start_reported(
                    &store,
                    &launcher,
                    &id,
                    &StartTimeouts::default(),
                )
                .expect("recover");
                assert_eq!(
                    recovery_log_line(&recovered).as_deref(),
                    Some(
                        format!(
                            "{{\"level\":\"info\",\"event\":\"interrupted_start_recovered\",\"outcome\":\"{word}\"}}"
                        )
                        .as_str()
                    )
                );
                let got = store.get(&GetStateRequest::new(id)).expect("get");
                assert_eq!(got.status().state(), ContainerState::Created);
            }
        }

        /// 失敗する内側の sink（記録のたびに固定のエラーを返す）。
        struct FailingSink(ErrorCode);

        impl AuditSink for FailingSink {
            fn record(&self, _: &AuditRecord) -> Result<(), TraitError> {
                Err(TraitError::new(self.0, "fake"))
            }
        }

        fn mount_record() -> AuditRecord {
            use fandhe_container_core::audit_log::{AuditEvent, AuditPid, AuditTimestamp};
            AuditRecord::new(
                AuditTimestamp::from_unix_duration(Duration::new(1, 0)),
                AuditPid::new(1).unwrap(),
                AuditEvent::Mount {
                    path: None,
                    reason: None,
                },
            )
        }

        /// SEC-4・REPAIR-4・#2481: 失敗のときだけ、固定のイベント名と内側のエラーコードで 1 回ログを出す。
        #[test]
        fn sec4_2481_observe_logs_only_failures_with_fixed_vocabulary() {
            let seen = std::cell::RefCell::new(Vec::new());
            let log =
                |event: &'static str, code: Option<ErrorCode>, detail: Option<ErrorDetail>| {
                    seen.borrow_mut().push((event, code, detail));
                };
            assert!(ObservedRejectionSink::observe(Ok(()), log).is_ok());
            assert!(seen.borrow().is_empty());
            let e = ObservedRejectionSink::observe(
                Err(TraitError::new(ErrorCode::InvalidArgument, "x")),
                log,
            )
            .unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument);
            assert_eq!(
                seen.borrow().as_slice(),
                [(
                    "rejection_audit_record_failed",
                    Some(ErrorCode::InvalidArgument),
                    None
                )]
            );
            // fork の `EAGAIN` の副原因はそのまま渡り、1 行に `primary` として出る（SEC-4・REPAIR-4・#4702）。
            let forked = TraitError::new(ErrorCode::Internal, "x")
                .with_detail(ErrorDetail::IsolationForkAgain);
            let e = ObservedRejectionSink::observe(Err(forked), log).unwrap_err();
            assert_eq!(e.detail(), Some(ErrorDetail::IsolationForkAgain));
            assert_eq!(
                seen.borrow().last(),
                Some(&(
                    "rejection_audit_record_failed",
                    Some(ErrorCode::Internal),
                    Some(ErrorDetail::IsolationForkAgain)
                ))
            );
            assert_eq!(
                event_line(
                    "rejection_audit_record_failed",
                    Some(ErrorCode::Internal),
                    Some(ErrorDetail::IsolationForkAgain)
                ),
                "{\"component\":\"supervisor\",\"event\":\"rejection_audit_record_failed\",\"code\":\"INTERNAL\",\"primary\":\"isolation_fork_again\"}\n"
            );
            assert_eq!(
                event_line(
                    "rejection_audit_record_failed",
                    Some(ErrorCode::Internal),
                    None
                ),
                "{\"component\":\"supervisor\",\"event\":\"rejection_audit_record_failed\",\"code\":\"INTERNAL\"}\n"
            );
        }

        /// SEC-4・#2481: 包みは内側の成否をそのまま返す（失敗のログは `log_event` が担い、結果は覆さない）。
        #[test]
        fn sec4_2481_observed_rejection_sink_passes_results_through() {
            let ok = ObservedRejectionSink {
                inner: Arc::new(OkSink),
                logs: Arc::default(),
            };
            assert!(ok.record(&mount_record()).is_ok());
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            assert!(ok.record_until(&mount_record(), deadline).is_ok());
            let failing = ObservedRejectionSink {
                inner: Arc::new(FailingSink(ErrorCode::InvalidArgument)),
                logs: Arc::default(),
            };
            assert_eq!(
                failing.record(&mount_record()).unwrap_err().code(),
                ErrorCode::InvalidArgument
            );
            assert_eq!(
                failing
                    .record_until(&mount_record(), deadline)
                    .unwrap_err()
                    .code(),
                ErrorCode::InvalidArgument
            );
        }

        /// SEC-4・CORE-1・#5735: 本番の拒否の記録先は、失敗の行を出口へ書かず、`flush_deferred_logs` が出すバッファへ積む。
        #[test]
        fn sec4_core1_5735_failed_records_wait_in_the_deferred_buffer() {
            let deps = ProductionStartDeps::new(std::env::temp_dir())
                .with_rejection_audit_sink(Arc::new(FailingSink(ErrorCode::Internal)));
            let sink = Arc::clone(deps.rejection_audit.as_ref().expect("sink"));
            let deadline = std::time::Instant::now() + Duration::from_secs(1);
            assert!(sink.record(&mount_record()).is_err());
            assert!(sink.record_until(&mount_record(), deadline).is_err());
            let line = "{\"component\":\"supervisor\",\"event\":\"rejection_audit_record_failed\",\"code\":\"INTERNAL\"}\n";
            let buffer = deps.pasta_log_buffer();
            assert_eq!(buffer.take_audit_failures(), [line, line]);
            assert!(sink.record(&mount_record()).is_err());
            deps.flush_deferred_logs();
            assert!(buffer.take_audit_failures().is_empty());
        }

        /// 資格情報だけを変えた `/proc/self/status` の fixture（必須項目は縮退後の非特権プロセス相当）。
        fn status(uid: &str, gid: &str) -> String {
            format!(
                "Name:\tx\nUid:\t{uid}\nGid:\t{gid}\nGroups:\t\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\nCapBnd:\t000001ffffffffff\nCapAmb:\t0000000000000000\nNoNewPrivs:\t0\n"
            )
        }

        /// SEC-5・CORE-6・#1819: 4 つ組の uid がすべて非 root なら `RootlessSingleId`。
        #[test]
        fn sec5_non_root_uid_selects_rootless_single_id() {
            assert_eq!(
                privilege_for_status(&status("1000\t1000\t1000\t1000", "1000\t1000\t1000\t1000")),
                Ok(IsolationPrivilege::RootlessSingleId)
            );
        }

        /// SEC-5・#1819: real / effective / saved / fs のどれかが 0 なら rootful として、core の launcher と同じ
        /// `PermissionDenied`（固定文言）で副作用の前に拒否する。
        #[test]
        fn sec5_any_root_uid_is_rejected_as_permission_denied() {
            for uid in [
                "0\t1000\t1000\t1000",
                "1000\t0\t1000\t1000",
                "1000\t1000\t0\t1000",
                "1000\t1000\t1000\t0",
                "0\t0\t0\t0",
            ] {
                let e = privilege_for_status(&status(uid, "1000\t1000\t1000\t1000"))
                    .expect_err("rootful must be rejected");
                assert_eq!(e.code(), ErrorCode::PermissionDenied, "uid: {uid}");
                assert_eq!(
                    e.message(),
                    "the rootful privilege model is permanently refused by policy (SEC-5)"
                );
            }
        }

        /// REPAIR-4・#2067: 親が symlink の `--root` でも、ログはストアの解決済み状態ルートの下に開ける。
        #[cfg(unix)]
        #[test]
        fn repair4_log_root_follows_store_host_state_root_through_symlink() {
            // 排他作成の `ScratchDir` の子 `base`（0700）を使う（#3434・REPAIR-12）。
            let scratch =
                crate::scratch_root::ScratchDir::new("fc-slog", std::time::Duration::from_secs(10));
            let base = scratch.path().join("base");
            let real = base.join("real");
            std::fs::create_dir_all(&real).expect("mkdir");
            {
                use std::os::unix::fs::PermissionsExt as _;
                for d in [&base, &real] {
                    std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700))
                        .expect("chmod");
                }
            }
            let link_parent = base.join("link");
            std::os::unix::fs::symlink(&base, &link_parent).expect("symlink");
            let raw_root = link_parent.join("real");
            let store = crate::state::open_default_store(Some(raw_root.clone())).expect("store");
            let log_root = supervisor_log_root(&store, &raw_root).to_path_buf();
            let id = ContainerId::new("c1").expect("id");
            let opened = crate::supervisor_log::open(&log_root, &id);
            assert!(
                opened.is_ok(),
                "log must open under the store root: {:?}",
                opened.err()
            );
        }

        /// 指定の結果を返す `get` だけのストア（他は到達しない）。
        struct GetOnly(Result<(), ErrorCode>);
        impl StateStore for GetOnly {
            fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
                Err(TraitError::new(ErrorCode::Internal, "unused"))
            }
            fn update(&self, _: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
                Err(TraitError::new(ErrorCode::Internal, "unused"))
            }
            fn get(&self, _: &GetStateRequest) -> Result<StateRecord, TraitError> {
                match self.0 {
                    Ok(()) => StateRecord::new(
                        ContainerStatus::created(ContainerId::new("c1").expect("id"), None),
                        std::env::temp_dir().join("b"),
                        StateRevision::from_raw(1),
                    ),
                    Err(c) => Err(TraitError::new(c, "fake")),
                }
            }
            fn list(&self, _: &ListStateRequest) -> Result<StateList, TraitError> {
                Err(TraitError::new(ErrorCode::Internal, "unused"))
            }
            fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
                Err(TraitError::new(ErrorCode::Internal, "unused"))
            }
        }

        /// REPAIR-4・#2067: レコードなし（`NotFound`）だけが「なし」。`Timeout` 等の取得失敗はエラーで返す。
        #[test]
        fn repair4_record_exists_distinguishes_not_found_from_get_failure() {
            let id = ContainerId::new("c1").expect("id");
            assert_eq!(record_exists(&GetOnly(Ok(())), &id), Ok(true));
            assert_eq!(
                record_exists(&GetOnly(Err(ErrorCode::NotFound)), &id),
                Ok(false)
            );
            let e = record_exists(&GetOnly(Err(ErrorCode::Timeout)), &id)
                .expect_err("timeout must not be treated as absent");
            assert_eq!(e.code(), ErrorCode::Timeout);
        }

        /// SEC-5・#1819: 壊れた・欠けた入力は fail-closed に拒否し、入力値を文言へ埋め込まない。
        #[test]
        fn sec5_malformed_status_fails_closed() {
            for text in ["", "Uid:\t1000\n", "Name:\tx\nUid:\tabc\n"] {
                let e = privilege_for_status(text).expect_err("must be rejected");
                assert_eq!(e.code(), ErrorCode::FailedPrecondition, "text: {text:?}");
                assert_eq!(e.message(), "failed to read the process credentials");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fandhe_container_core::traits::{
        CreateStateRequest, DeleteStateRequest, DeleteStateResponse, ListStateRequest, StateList,
    };
    use std::sync::atomic::{AtomicU32, Ordering};

    /// 試験用の cgroup 記録（世代の識別子 instance = 7）。
    fn test_placement() -> fandhe_container_core::traits::CgroupPlacement {
        fandhe_container_core::traits::CgroupPlacement::new(
            fandhe_container_core::traits::CgroupScope::new("/user.slice/x.scope").unwrap(),
            StateRevision::from_raw(7),
        )
    }

    /// 試験用の start 時 instance（[`test_placement`] と同じ世代）。
    fn test_instance() -> Option<StateRevision> {
        Some(StateRevision::from_raw(7))
    }

    /// 1 レコードを持つメモリ上のストア（`update` は status・監視・明示 stop を反映して revision を進める）。
    struct OneRecord(Mutex<StateRecord>);

    impl OneRecord {
        fn stopped() -> Arc<Self> {
            let rec = StateRecord::new(
                ContainerStatus::stopped(ContainerId::new("c1").expect("id"), None),
                std::env::temp_dir().join("b"),
                StateRevision::from_raw(1),
            )
            .expect("record")
            .with_cgroup(test_placement());
            Arc::new(Self(Mutex::new(rec)))
        }
    }

    impl StateStore for OneRecord {
        fn create(&self, _: &CreateStateRequest) -> Result<StateRecord, TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "unused"))
        }
        fn update(&self, req: &UpdateStateRequest) -> Result<StateRecord, TraitError> {
            let mut g = self.0.lock().unwrap();
            if g.revision() != req.expected_revision() {
                return Err(TraitError::new(ErrorCode::FailedPrecondition, "stale"));
            }
            let explicit = req.explicit_stop().unwrap_or(g.explicit_stop());
            let next = StateRecord::new(
                req.status().clone(),
                g.bundle().to_path_buf(),
                StateRevision::from_raw(g.revision().value() + 1),
            )
            .expect("record")
            .with_cgroup(test_placement())
            .with_supervision(req.supervision().unwrap_or_else(|| g.supervision()))
            .with_explicit_stop(explicit);
            *g = next.clone();
            Ok(next)
        }
        fn get(&self, _: &GetStateRequest) -> Result<StateRecord, TraitError> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn list(&self, _: &ListStateRequest) -> Result<StateList, TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "unused"))
        }
        fn delete(&self, _: &DeleteStateRequest) -> Result<DeleteStateResponse, TraitError> {
            Err(TraitError::new(ErrorCode::Internal, "unused"))
        }
    }

    /// SUP-9・SUP-3・契約 14・#2440: 再 launch 中に受理した明示 stop が未記録のまま回収だけ後始末で完了した経路
    /// （最初の terminate 失敗後の再試行成功、待ち切れず後始末で回収完了）では、回収確認後に明示 stop を残し、
    /// `unless-stopped` の再開が再起動対象にしない。
    #[test]
    fn sup9_2440_pending_explicit_stop_is_persisted_after_disposal() {
        use crate::restart::{NoRestartReason, RestartDecision, evaluate_resume};
        let id = ContainerId::new("c1").expect("id");
        let st = OneRecord::stopped();
        let store: Arc<dyn StateStore> = st.clone();
        assert_eq!(
            finish_disposed_explicit(&store, &id, test_instance(), (true, vec![]), 0, true),
            0
        );
        let rec = st.0.lock().unwrap().clone();
        assert_eq!(rec.explicit_stop(), ExplicitStop::Recorded);
        assert_eq!(rec.status().state(), ContainerState::Stopped);
        assert_eq!(
            evaluate_resume(
                crate::restart::RestartPolicy::UnlessStopped,
                rec.explicit_stop()
            ),
            RestartDecision::DoNotRestart {
                reason: NoRestartReason::ExplicitStop
            }
        );
    }

    /// SUP-9・#2440: 回収を確かめられなければ明示 stop を残さず非 0（INTERNAL）。pending でなければ記録を動かさない。
    #[test]
    fn sup9_2440_explicit_stop_not_persisted_when_disposal_unconfirmed_or_not_pending() {
        let id = ContainerId::new("c1").expect("id");
        let internal = exit_code_for(ErrorCode::Internal).get();
        let st = OneRecord::stopped();
        let store: Arc<dyn StateStore> = st.clone();
        assert_eq!(
            finish_disposed_explicit(&store, &id, test_instance(), (false, vec![]), 0, true),
            internal
        );
        assert_eq!(
            st.0.lock().unwrap().explicit_stop(),
            ExplicitStop::NotRecorded
        );
        assert_eq!(
            finish_disposed_explicit(&store, &id, test_instance(), (true, vec![]), 0, false),
            0
        );
        assert_eq!(
            st.0.lock().unwrap().explicit_stop(),
            ExplicitStop::NotRecorded
        );
    }

    /// SUP-9・SUP-3・SEC-1・契約 14・#2440: start 時の instance も記録の cgroup も無い（`None == None`）ときは
    /// 同一世代とみなさず、明示 stop を書かない（同じ ID で再作成された新世代の unless-stopped を止めない）。
    #[test]
    fn sup9_2440_persist_skips_when_no_generation_identifier() {
        let id = ContainerId::new("c1").expect("id");
        let st = OneRecord::stopped();
        *st.0.lock().unwrap() = StateRecord::new(
            ContainerStatus::stopped(id.clone(), None),
            std::env::temp_dir().join("b"),
            StateRevision::from_raw(1),
        )
        .expect("record");
        let store: Arc<dyn StateStore> = st.clone();
        assert_eq!(
            finish_disposed_explicit(&store, &id, None, (true, vec![]), 0, true),
            0
        );
        assert_eq!(
            st.0.lock().unwrap().explicit_stop(),
            ExplicitStop::NotRecorded
        );
    }

    /// SUP-9・#2440: 記録が `Stopped` でない（残せない）なら fail-closed で非 0。
    #[test]
    fn sup9_2440_persist_fails_closed_when_record_not_stopped() {
        let id = ContainerId::new("c1").expect("id");
        let st = OneRecord::stopped();
        *st.0.lock().unwrap() = StateRecord::new(
            ContainerStatus::running(id.clone(), NonZeroU32::new(43)),
            std::env::temp_dir().join("b"),
            StateRevision::from_raw(1),
        )
        .expect("record")
        .with_cgroup(test_placement());
        let store: Arc<dyn StateStore> = st.clone();
        assert_eq!(
            finish_disposed_explicit(&store, &id, test_instance(), (true, vec![]), 0, true),
            exit_code_for(ErrorCode::Internal).get()
        );
    }

    /// 書かれたバイト列を共有する書き手(#2008 の試験用)。
    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// NET-6・D8・REPAIR-4(#1873): host のときだけ固定の 1 行が改行付きでログへ入る。`None` は何も出さない。
    #[test]
    fn net6_log_network_mode_line_is_fixed() {
        use crate::stderr_sink::StderrSink;
        let buf = SharedBuf::default();
        let sink = StderrSink::spawn(buf.clone(), 4);
        assert!(log_network_mode_to(&sink, Some("host")).is_some());
        assert_eq!(log_network_mode_to(&sink, None), None);
        sink.flush(Duration::from_secs(5));
        assert_eq!(
            String::from_utf8(buf.0.lock().unwrap().clone()).unwrap(),
            "{\"component\":\"supervisor\",\"event\":\"network_mode\",\"network_mode\":\"host\"}\n"
        );
    }

    const LEGACY_LINE: &str = r#"{"level":"warn","event":"legacy_tiocsti_enabled","sysctl":"dev.tty.legacy_tiocsti","value":1}"#;

    /// CORE-5・SEC-1・REPAIR-4(#2008): 有効のとき固定 1 行が改行付きでログへ入る。
    #[test]
    fn sup_core5_2008_enabled_logs_exact_line() {
        use crate::stderr_sink::{EmitOutcome, StderrSink};
        use fandhe_container_core::legacy_tiocsti::LegacyTiocsti;
        let buf = SharedBuf::default();
        let sink = StderrSink::spawn(buf.clone(), 4);
        assert_eq!(
            log_legacy_tiocsti_to(&sink, LegacyTiocsti::Enabled),
            Some(EmitOutcome::Queued)
        );
        assert_eq!(sink.flush(Duration::from_secs(5)), EmitOutcome::Written);
        assert_eq!(
            buf.0.lock().unwrap().as_slice(),
            format!("{LEGACY_LINE}\n").as_bytes()
        );
    }

    /// SEC-4・REPAIR-4(#2027): 縮退した監査の網羅の評価値は固定 1 行が改行付きでログへ入り、縮退なし・記録なしでは入らない。
    #[test]
    fn sec4_2027_degraded_audit_coverage_reaches_the_supervisor_log() {
        use crate::stderr_sink::{EmitOutcome, StderrSink};
        use fandhe_container_core::audit_log::{
            AuditCoverage, AuditCoveragePolicy, DegradeReason, KernelAuditLayerStatus,
        };
        use fandhe_container_core::launch_isolation::{
            LaunchIsolationRecord, RecordedLandlock, RecordedRule, RecordedTarget, RootIdentity,
        };
        let base = || {
            LaunchIsolationRecord::from_parts(
                RootIdentity::new(44, 1234),
                RecordedLandlock::new(0xFFFF, vec![RecordedRule::new(RecordedTarget::Root, 0x7)])
                    .unwrap(),
            )
        };
        let degraded = base().with_audit_coverage(
            AuditCoveragePolicy::BestEffort,
            AuditCoverage::new(
                KernelAuditLayerStatus::Degraded(DegradeReason::SeccompKillNotLogged),
                KernelAuditLayerStatus::Degraded(DegradeReason::LandlockAuditAbiTooOld),
            ),
        );
        let buf = SharedBuf::default();
        let sink = StderrSink::spawn(buf.clone(), 4);
        assert_eq!(
            log_audit_coverage_to(&sink, Some(&degraded)),
            Some(EmitOutcome::Queued)
        );
        assert_eq!(sink.flush(Duration::from_secs(5)), EmitOutcome::Written);
        assert_eq!(
            buf.0.lock().unwrap().as_slice(),
            concat!(
                r#"{"component":"core.audit","operation":"audit_coverage","outcome":"degraded","#,
                r#""seccomp_kill":"seccomp_kill_not_logged","landlock":"landlock_audit_abi_too_old"}"#,
                "\n"
            )
            .as_bytes()
        );
        let clear = base().with_audit_coverage(
            AuditCoveragePolicy::BestEffort,
            AuditCoverage::new(
                KernelAuditLayerStatus::Requested,
                KernelAuditLayerStatus::Requested,
            ),
        );
        assert_eq!(log_audit_coverage_to(&sink, Some(&clear)), None);
        assert_eq!(log_audit_coverage_to(&sink, Some(&base())), None);
        assert_eq!(log_audit_coverage_to(&sink, None), None);
    }

    /// SEC-4・REPAIR-4(#2468): 縮退の監査記録を書けなかった launch だけが、縮退の行に続けて記録失敗の固定 1 行をログへ入れる。
    #[test]
    fn sec4_repair4_2468_record_failure_reaches_the_supervisor_log() {
        use crate::stderr_sink::{EmitOutcome, StderrSink};
        use fandhe_container_core::audit_log::{
            AuditCoverage, AuditCoveragePolicy, DegradeReason, KernelAuditLayerStatus,
        };
        use fandhe_container_core::launch_isolation::{
            LaunchIsolationRecord, RecordedLandlock, RecordedRule, RecordedTarget, RootIdentity,
        };
        let base = || {
            LaunchIsolationRecord::from_parts(
                RootIdentity::new(44, 1234),
                RecordedLandlock::new(0xFFFF, vec![RecordedRule::new(RecordedTarget::Root, 0x7)])
                    .unwrap(),
            )
        };
        let degraded = base().with_audit_coverage(
            AuditCoveragePolicy::BestEffort,
            AuditCoverage::new(
                KernelAuditLayerStatus::Degraded(DegradeReason::SeccompKillNotLogged),
                KernelAuditLayerStatus::Degraded(DegradeReason::LandlockAuditAbiTooOld),
            ),
        );
        let degraded_line = concat!(
            r#"{"component":"core.audit","operation":"audit_coverage","outcome":"degraded","#,
            r#""seccomp_kill":"seccomp_kill_not_logged","landlock":"landlock_audit_abi_too_old"}"#,
            "\n"
        );
        let failed_line = concat!(
            r#"{"component":"core.audit","operation":"audit_coverage_record","outcome":"failed"}"#,
            "\n"
        );

        // 記録に失敗した起動: 縮退の行 + 記録失敗の行。
        let failed = degraded
            .clone()
            .with_audit_coverage_record_failed()
            .unwrap();
        let buf = SharedBuf::default();
        let sink = StderrSink::spawn(buf.clone(), 4);
        assert_eq!(
            log_audit_coverage_to(&sink, Some(&failed)),
            Some(EmitOutcome::Queued)
        );
        assert_eq!(
            log_audit_coverage_record_failed_to(&sink, Some(&failed)),
            Some(EmitOutcome::Queued)
        );
        assert_eq!(sink.flush(Duration::from_secs(5)), EmitOutcome::Written);
        assert_eq!(
            buf.0.lock().unwrap().as_slice(),
            format!("{degraded_line}{failed_line}").as_bytes()
        );

        // 記録に成功した縮退・縮退なし・評価なし・記録なしでは記録失敗の行は入らない。
        let buf = SharedBuf::default();
        let sink = StderrSink::spawn(buf.clone(), 4);
        let clear = base().with_audit_coverage(
            AuditCoveragePolicy::BestEffort,
            AuditCoverage::new(
                KernelAuditLayerStatus::Requested,
                KernelAuditLayerStatus::Requested,
            ),
        );
        for r in [Some(&degraded), Some(&clear), Some(&base()), None] {
            assert_eq!(log_audit_coverage_record_failed_to(&sink, r), None);
        }
        assert_eq!(
            log_audit_coverage_to(&sink, Some(&degraded)),
            Some(EmitOutcome::Queued)
        );
        assert_eq!(sink.flush(Duration::from_secs(5)), EmitOutcome::Written);
        assert_eq!(buf.0.lock().unwrap().as_slice(), degraded_line.as_bytes());
    }

    /// CORE-5(#2008): 対象外の状態では何も入れない。
    #[test]
    fn sup_core5_2008_non_applicable_logs_nothing() {
        use crate::stderr_sink::StderrSink;
        use fandhe_container_core::legacy_tiocsti::LegacyTiocsti;
        for state in [
            LegacyTiocsti::Absent,
            LegacyTiocsti::Disabled,
            LegacyTiocsti::Unexpected,
            LegacyTiocsti::ReadFailed {
                kind: std::io::ErrorKind::PermissionDenied,
            },
        ] {
            let buf = SharedBuf::default();
            let sink = StderrSink::spawn(buf.clone(), 4);
            assert_eq!(log_legacy_tiocsti_to(&sink, state), None, "{state:?}");
            let _ = sink.flush(Duration::from_secs(5));
            assert!(buf.0.lock().unwrap().is_empty(), "{state:?}");
        }
    }

    /// REPAIR-5(#2008)・REPAIR-12(#2538): 書き手が止まりキューが満杯でも待たずに `QueueFull` で戻る。
    ///
    /// 専用スレッドが 1 行目を取り出す時刻は呼び出し側の emit と順序が決まっていない。取り出しが遅れると
    /// 後半の emit の途中で空きができ、最後が `Queued` になる（macOS CI で観測）。書き手に入ったことを
    /// 待ってから連続 emit し、空きの位置を固定する(#1970 と同じ対策)。
    #[test]
    fn sup_repair5_2008_full_queue_does_not_block() {
        use crate::stderr_sink::test_support::stuck;
        use crate::stderr_sink::{EmitOutcome, StderrSink};
        use fandhe_container_core::legacy_tiocsti::LegacyTiocsti;
        let (release, arrived, writer) = stuck();
        let sink = StderrSink::spawn(writer, 1);
        assert_eq!(
            log_legacy_tiocsti_to(&sink, LegacyTiocsti::Enabled),
            Some(EmitOutcome::Queued)
        );
        arrived
            .recv_timeout(Duration::from_secs(5))
            .expect("the drain thread must reach the stuck writer");
        // キューは空・容量 1。ここから先は専用スレッドが戻らないので結果が決まる。
        let started = Instant::now();
        let outcomes: Vec<_> = (0..8)
            .map(|_| log_legacy_tiocsti_to(&sink, LegacyTiocsti::Enabled))
            .collect();
        assert!(started.elapsed() < Duration::from_secs(1));
        let mut expected = vec![Some(EmitOutcome::Queued)];
        expected.extend(std::iter::repeat_n(Some(EmitOutcome::QueueFull), 7));
        assert_eq!(outcomes, expected);
        drop(release);
    }

    /// terminate が呼び出し側の期限より遅れて成功する起動ハンドル。
    struct SlowOk(u32, Duration);

    impl LaunchedProcess for SlowOk {
        fn pid(&self) -> NonZeroU32 {
            NonZeroU32::new(self.0).unwrap()
        }
        fn wait(
            &self,
            _: Duration,
        ) -> Result<Option<fandhe_container_core::oci_runtime::ProcessExit>, TraitError> {
            Ok(None)
        }
        fn terminate(&self, _: Duration) -> Result<(), TraitError> {
            std::thread::sleep(self.1);
            Ok(())
        }
    }

    /// CRI-2・SUP-1・CORE-4・#4811: 回収の後の kill-all は、pid を共有しないコンテナでは何もせず結果を変えず、共有する
    /// コンテナで止めきれなければ終了コードだけを INTERNAL にする（回収の結果は変えず `Stopped` の記録を続ける）。
    #[test]
    fn sup1_4811_kill_after_dispose_fails_cleanup_when_kill_all_fails() {
        let id = ContainerId::new("c1").unwrap();
        let pid = NonZeroU32::new(42).unwrap();
        let disposed = || (true, vec![pid]);
        assert_eq!(
            kill_after_dispose(disposed(), false, &id, None),
            (disposed(), true)
        );
        // 共有するが配置が無い（cgroup を作っていない）: 止めるものが無く成功。
        assert_eq!(
            kill_after_dispose(disposed(), true, &id, None),
            (disposed(), true)
        );
        crate::pid_share::force_failure_for_test(Some(ErrorCode::Timeout));
        let failed = kill_after_dispose(disposed(), true, &id, None);
        let skipped = kill_after_dispose(disposed(), false, &id, None);
        crate::pid_share::force_failure_for_test(None);
        // 止めきれなくても回収の結果（ok・pid）は変えない（`Stopped` の記録を続ける）。終了コードだけ INTERNAL にする。
        assert_eq!(failed, (disposed(), false));
        assert_eq!(skipped, (disposed(), true));
        assert_eq!(
            killed_code(false, 0),
            exit_code_for(ErrorCode::Internal).get()
        );
        assert_eq!(killed_code(true, 7), 7);
    }

    /// CRI-2・CORE-2・REPAIR-5・#5573: start の失敗の後始末は、pid を共有する起動だけ kill-all を通す。回収を
    /// 確かめられなくても止め、cgroup を消すのは回収と kill-all の両方が済んだときだけ。
    #[test]
    fn cri2_5573_release_after_failure_requires_settle_and_kill_all() {
        let placement = CgroupPlacement::new(
            fandhe_container_core::traits::CgroupScope::new("/fandhe-no-such-scope").unwrap(),
            StateRevision::from_raw(1),
        );
        // 戻り値は（結果, 止めた回数, 消した回数）。
        let run = |settled, shared, kill_ok| {
            let (mut kills, mut releases) = (0, 0);
            let kill = |p: &CgroupPlacement| {
                assert_eq!(p, &placement);
                kills += 1;
                kill_ok
            };
            let ok = release_after_failure(settled, shared, kill, || {
                releases += 1;
                true
            });
            (ok, kills, releases)
        };
        assert_eq!(run(true, Some(&placement), true), (true, 1, 1));
        assert_eq!(run(true, Some(&placement), false), (false, 1, 0));
        assert_eq!(run(false, Some(&placement), true), (false, 1, 0));
        assert_eq!(run(true, None, false), (true, 0, 1));
        assert_eq!(run(false, None, true), (false, 0, 0));
    }

    /// SUP-1・CORE-2・REPAIR-5: 待ちの期限を過ぎてから terminate が成功しても、もう 1 回分の期限内なら回収済みの pid
    /// を返す（Stopped 記録の対象にする）。それより遅ければ確かめられなかった扱い（`None`）。
    #[test]
    fn sup1_terminate_retrying_returns_late_reaped_pid() {
        let timeout = Duration::from_millis(10);
        let late = timeout + LAUNCHER_REPLY_GRACE + Duration::from_millis(300);
        assert_eq!(
            terminate_retrying(Box::new(SlowOk(91, late)), timeout).map(NonZeroU32::get),
            Some(91)
        );
        let too_late = (timeout + LAUNCHER_REPLY_GRACE) * 2 + Duration::from_millis(500);
        assert_eq!(
            terminate_retrying(Box::new(SlowOk(92, too_late)), timeout),
            None
        );
    }

    /// REPAIR-5: 報告の書き込み上限は `min(5s, 残り)`。期限を過ぎていれば 0、期限が無ければ 5s。
    #[test]
    fn repair5_write_limit_is_capped_by_remaining_time() {
        let base = Duration::from_secs(5);
        let now = Instant::now();
        assert_eq!(write_limit(base, None, now), base);
        assert_eq!(
            write_limit(base, Some(now + Duration::from_secs(9)), now),
            base
        );
        assert_eq!(
            write_limit(base, Some(now + Duration::from_secs(2)), now),
            Duration::from_secs(2)
        );
        assert_eq!(
            write_limit(base, Some(now), now + Duration::from_secs(1)),
            Duration::ZERO
        );
    }

    /// REPAIR-5・CORE-2: 止まった後始末は期限で `false` になり、遅れて終わった処理は放棄後も最後まで走る。
    #[test]
    fn repair5_run_bounded_times_out_but_lets_late_work_finish() {
        let done = Arc::new(AtomicU32::new(0));
        let flag = Arc::clone(&done);
        let started = Instant::now();
        let ok = run_bounded("test-bounded", Duration::from_millis(50), move || {
            std::thread::sleep(Duration::from_millis(300));
            flag.store(1, Ordering::SeqCst);
            true
        });
        assert!(!ok);
        assert!(started.elapsed() < Duration::from_millis(250));
        assert_eq!(done.load(Ordering::SeqCst), 0);
        let end = Instant::now() + Duration::from_secs(5);
        while done.load(Ordering::SeqCst) == 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(done.load(Ordering::SeqCst), 1);
    }

    /// 期限内に終われば結果をそのまま返す。
    #[test]
    fn repair5_run_bounded_returns_the_result_within_the_limit() {
        assert!(run_bounded("test-bounded", Duration::from_secs(5), || true));
        assert!(!run_bounded("test-bounded", Duration::from_secs(5), || {
            false
        }));
    }

    /// REPAIR-4（#4780）: 回復の op 名は固定語彙だけで、根拠ごとに決まる。
    #[test]
    fn repair4_issue4780_recovery_op_names_are_fixed() {
        let cases = [
            (None, "supervisor.start_recovery.failed"),
            (
                Some(NoProcessEvidence::LaunchLedger),
                "supervisor.start_recovery.launch_ledger",
            ),
            (
                Some(NoProcessEvidence::RecordedCgroup(
                    RecordedCgroupOutcome::AlreadyAbsent,
                )),
                "supervisor.start_recovery.already_absent",
            ),
            (
                Some(NoProcessEvidence::RecordedCgroup(
                    RecordedCgroupOutcome::WasEmpty,
                )),
                "supervisor.start_recovery.was_empty",
            ),
            (
                Some(NoProcessEvidence::RecordedCgroup(
                    RecordedCgroupOutcome::Killed,
                )),
                "supervisor.start_recovery.killed",
            ),
            (
                Some(NoProcessEvidence::Unreported),
                "supervisor.start_recovery.unreported",
            ),
        ];
        for (evidence, want) in cases {
            assert_eq!(start_recovery_op(evidence), want);
            assert!(OpName::new(want).is_ok());
        }
    }

    /// NET-1・REPAIR-5・D15: 接続の期限は、起動の期限から launch の見込み（39.45 秒）・スレッドの消滅の待ち（1 秒）・報告
    /// （1 秒）を引いた所。既定の上限では起動から 15.45 秒後になる。期限が無い・足りないなら接続を始めさせない。
    #[test]
    fn net1_repair5_3074_attach_deadline_leaves_time_to_launch() {
        let (limits, now) = (StartTimeouts::default(), Instant::now());
        let total = crate::start_contract::result_deadline(&limits);
        assert_eq!(total, Duration::from_millis(56_900));
        let until = attach_deadline(now.checked_add(total), &limits);
        assert_eq!(until - now, Duration::from_millis(15_450));
        assert!(attach_deadline(None, &limits) <= Instant::now());
        assert!(attach_deadline(Some(now), &limits) <= Instant::now());
    }

    /// NET-1・REPAIR-5・D15: 切り離しの上限は、往復 10 秒・終了の待ち 9.5 秒・監査の待ちの合計を下回らない。
    /// 戻らない切り離しは上限で打ち切り、時間切れとして返す。
    #[test]
    fn net1_repair5_3074_detach_limit_covers_the_worst_case_and_is_enforced() {
        let worst =
            Duration::from_millis(19_500) + fandhe_container_core::audit_log::RECORD_WAIT_LIMIT;
        assert_eq!(worst, Duration::from_millis(30_950));
        assert!(NETWORK_DETACH_LIMIT > worst);

        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let (limit, mode) = (Duration::from_millis(50), NetworkAttachMode::Plugin);
        let got = run_or_tell_left("test-detach", limit, mode, move || {
            blocked.recv_timeout(Duration::from_secs(30)).is_ok()
        });
        assert_eq!(got, Err(ErrorCode::Timeout));
        drop(release);

        // 最後の終了の切り離しも同じで、戻らなくても supervisor は残らない。
        let (release, blocked) = std::sync::mpsc::channel::<()>();
        let (called, was_called) = std::sync::mpsc::channel();
        let hung = move || {
            called.send(()).unwrap();
            let _ = blocked.recv_timeout(Duration::from_secs(30));
            Ok(())
        };
        let started = Instant::now();
        detach_after_exit(Box::new(hung), true, Duration::from_millis(500));
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(was_called.recv_timeout(Duration::from_secs(5)), Ok(()));
        drop(release);
    }

    /// NET-1・REPAIR-4: 孤児が残ったことの行は、このコンテナの接続が残った行と別の event で、code と手順書を指す。
    #[test]
    fn net1_repair4_3074_orphan_line_is_fixed() {
        assert_eq!(
            network_orphan_line(ErrorCode::Timeout),
            r#"{"component":"supervisor","event":"network_orphan_left","code":"TIMEOUT","detail":"a network attachment of another container that is no longer running may remain; see docs/setup/network-reclaim-recovery.md"}"#
        );
    }

    /// NET-1・REPAIR-4: 削除の結果は計測の 1 行に出し、失敗のときだけ、接続の残りとは別の event で code と手順書を指す。
    #[test]
    fn net1_repair4_3074_delete_result_is_counted_and_told() {
        let lines = |result| network_deleted_lines(Instant::now(), result);
        let ok = lines(Ok(()));
        let counted = r#"{"component":"supervisor","event":"network_delete_metrics","ops":[{"op":"supervisor.network_delete","success":1,"failure":0,"#;
        assert!(ok.starts_with(counted), "{ok}");
        assert_eq!(ok.lines().count(), 1);

        let failed = lines(Err(ErrorCode::Timeout));
        let (metrics, told) = failed.split_once('\n').expect("two lines");
        assert!(metrics.contains(r#""success":0,"failure":1,"#), "{metrics}");
        assert_eq!(
            told,
            concat!(
                r#"{"component":"supervisor","event":"network_delete_failed","code":"TIMEOUT","detail":"an unused network may remain; the next container on it reuses it and deletes it when it ends; see docs/setup/network-reclaim-recovery.md"}"#,
                "\n"
            )
        );
    }

    /// NET-1・REPAIR-5・D15: launch の前の巻き戻しの枠は、起動の上限が短くても、切り離しの上限と残りの後始末の両方を収める。
    /// 接続を持たない構成の枠は変えない。
    #[test]
    fn net1_repair5_3074_discard_frame_holds_a_detach_with_short_timeouts() {
        let ms = Duration::from_millis;
        let short = StartTimeouts::new(ms(100), ms(1000), ms(500)).unwrap();
        for limits in [short, StartTimeouts::default()] {
            let rest = crate::start_contract::result_deadline(&limits);
            let frame = |mode| discard_claim_limit(&limits, mode);
            assert_eq!(frame(NetworkAttachMode::None), rest);
            assert_eq!(
                frame(NetworkAttachMode::Plugin),
                rest + NETWORK_DETACH_LIMIT
            );
        }
        // 短い上限では、切り離しの上限だけで元の枠を超える。
        assert!(crate::start_contract::result_deadline(&short) < NETWORK_DETACH_LIMIT);
    }

    /// 起動の後の失敗と、接続（NET-1・D12）の巻き戻しの順。
    #[cfg(target_os = "linux")]
    mod attached_rollback {
        use super::*;
        use fandhe_container_core::oci_runtime::{LaunchNetworkMode, LaunchSpec, ProcessExit};

        const PLUGIN: NetworkAttachMode = NetworkAttachMode::Plugin;

        /// 呼ばれた順と、切り離しの時点の状態の記録。
        type Log = Arc<Mutex<Vec<String>>>;

        fn push(log: &Log, what: impl Into<String>) {
            log.lock().unwrap().push(what.into());
        }

        fn state_of(store: &dyn StateStore) -> String {
            let rec = store
                .get(&GetStateRequest::new(ContainerId::new("c1").unwrap()))
                .unwrap();
            let status = rec.status();
            format!(
                "{:?}/{:?}",
                status.state(),
                status.pid().map(NonZeroU32::get)
            )
        }

        /// 切り離しと cgroup の解放を、そのときの状態の記録とともに控える deps。
        struct Attached {
            log: Log,
            store: Arc<dyn StateStore>,
            fails: bool,
            /// `true` なら切り離しが panic する（結果を返さずに終わる）。
            panics: bool,
            /// `true` なら切り離しの間に記録の revision が進み、その後の予約の解放が失敗する。
            overtaken: bool,
        }

        impl StartDeps for Attached {
            fn check_launcher_available(&self) -> Result<(), TraitError> {
                unreachable!()
            }
            fn prepare_cgroup(
                &mut self,
                _: &dyn StateStore,
                _: &StateRecord,
            ) -> Result<Option<StateRevision>, TraitError> {
                unreachable!()
            }
            fn build_audit_sink(&mut self) -> Result<(), TraitError> {
                unreachable!()
            }
            fn build_launcher(&mut self) -> Result<Arc<dyn ProcessLauncher>, TraitError> {
                unreachable!()
            }
            fn detach_network(&mut self) -> Result<(), TraitError> {
                push(&self.log, format!("detach {}", state_of(&*self.store)));
                assert!(!self.panics, "detach panicked");
                if self.overtaken {
                    let id = ContainerId::new("c1").unwrap();
                    let rec = self.store.get(&GetStateRequest::new(id))?;
                    let same = UpdateStateRequest::new(rec.status().clone(), rec.revision());
                    self.store.update(&same)?;
                }
                if self.fails {
                    return Err(TraitError::new(ErrorCode::Timeout, "detach failed"));
                }
                Ok(())
            }
            fn release_cgroup(&mut self) -> Result<(), TraitError> {
                push(&self.log, format!("release {}", state_of(&*self.store)));
                Ok(())
            }
        }

        /// 参加先を後から受け取る launcher。プロセスが残っていないことの確認は `gone` に従う。
        struct Joining {
            log: Log,
            gone: bool,
        }

        impl ProcessLauncher for Joining {
            fn network_mode(&self) -> LaunchNetworkMode {
                LaunchNetworkMode::JoinPinned
            }
            fn launch(
                &self,
                _: &LaunchSpec,
                _: Duration,
            ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
                unreachable!()
            }
            fn confirm_no_process(&self, _: &ContainerId, _: Duration) -> Result<(), TraitError> {
                push(&self.log, "confirm");
                if self.gone {
                    return Ok(());
                }
                Err(TraitError::new(ErrorCode::Internal, "cannot confirm"))
            }
        }

        /// 作成済みのコンテナと、そのストア・launcher・記録。一時領域は戻り値が持つ。
        struct Case {
            store: Arc<dyn StateStore>,
            launcher: Arc<dyn ProcessLauncher>,
            log: Log,
            id: ContainerId,
            scratch: crate::scratch_root::ScratchDir,
        }

        impl Case {
            fn new(gone: bool) -> Self {
                let scratch =
                    crate::scratch_root::ScratchDir::new("sup-attached", Duration::from_secs(10));
                let bundle = scratch.path().join("b");
                std::fs::create_dir_all(bundle.join("rootfs")).unwrap();
                std::fs::write(
                    bundle.join("config.json"),
                    r#"{"ociVersion":"1.2.0","root":{"path":"rootfs"},
"process":{"user":{"uid":0,"gid":0},"args":["/bin/true"],"cwd":"/"},
"linux":{"namespaces":[{"type":"pid"},{"type":"mount"},{"type":"user"},{"type":"uts"},{"type":"ipc"}]}}"#,
                )
                .unwrap();
                // 予約はプロセス内で ID ごとに 1 つなので、並行する試験と重ならない ID にする。
                static NEXT: AtomicU32 = AtomicU32::new(0);
                let id = format!("attached-{}", NEXT.fetch_add(1, Ordering::Relaxed));
                let id = ContainerId::new(id).unwrap();
                let status = ContainerStatus::created(id.clone(), None);
                let rec = StateRecord::new(status, bundle, StateRevision::from_raw(1)).unwrap();
                let log = Log::default();
                Self {
                    store: Arc::new(OneRecord(Mutex::new(rec.with_cgroup(test_placement())))),
                    launcher: Arc::new(Joining {
                        log: log.clone(),
                        gone,
                    }),
                    log,
                    id,
                    scratch,
                }
            }

            fn claim(&self) -> Box<ClaimedNetnsStart> {
                let req = StartRequest::new(self.id.clone());
                let claim = claim_start_awaiting_netns(&*self.store, &*self.launcher, &req);
                Box::new(claim.expect("claim"))
            }

            fn deps(&self, fails: bool) -> Box<Attached> {
                Box::new(Attached {
                    log: self.log.clone(),
                    store: self.store.clone(),
                    fails,
                    panics: false,
                    overtaken: false,
                })
            }

            /// launch の失敗の後始末。
            fn clean_up(&self, left: FailedAttachment, detach_fails: bool) -> bool {
                self.clean_up_with(left, self.deps(detach_fails))
            }

            fn clean_up_with(&self, left: FailedAttachment, deps: Box<Attached>) -> bool {
                let late = Arc::new(LateWrites::default());
                let cleanup =
                    Cleanup::AfterFailure(self.launcher.clone(), Vec::new(), late, None, left);
                let limits = StartTimeouts::default();
                cleanup_after_report(deps, &self.store, &self.id, &limits, PLUGIN, cleanup)
            }

            /// `confirm`（回数は回復の内訳で変わる）を除いた記録と、最後の状態。
            fn result(&self) -> (Vec<String>, String) {
                let log = self.log.lock().unwrap();
                let log = log.iter().filter(|l| *l != "confirm").cloned().collect();
                (log, state_of(&*self.store))
            }
        }

        const HELD: &str = "Running/None";

        /// NET-1・CORE-2・SEC-1: プロセスを残さない launch の失敗では、予約を握ったまま切り離し、予約を戻してから cgroup を
        /// 消す。切り離しに失敗したら後始末は未完了（終了コードは INTERNAL）だが、予約は戻り、次の起動権を取れる。
        #[test]
        fn net1_core2_3074_launch_failure_detaches_while_reserved() {
            for fails in [false, true] {
                let case = Case::new(true);
                let held = FailedAttachment::Held(case.claim());
                assert_eq!(state_of(&*case.store), HELD);
                assert_eq!(case.clean_up(held, fails), !fails);
                let (log, state) = case.result();
                assert_eq!(log, ["detach Running/None", "release Created/None"]);
                assert_eq!(state, "Created/None");
                case.claim().release(&*case.store).expect("release");
            }
        }

        /// NET-1・CORE-2・SEC-1: プロセスが残り得る失敗では、不在を確かめて予約を戻し、起動権を取り直して握ってから切り離す。
        #[test]
        fn net1_core2_3074_lost_reservation_is_taken_again_before_detach() {
            for fails in [false, true] {
                let case = Case::new(true);
                // 予約の記録だけを残して手元の予約を失う（launch がプロセスを残し得たときと同じ）。
                drop(case.claim());
                assert_eq!(state_of(&*case.store), HELD);
                assert_eq!(case.clean_up(FailedAttachment::Lost, fails), !fails);
                assert_eq!(case.log.lock().unwrap()[0], "confirm");
                let (log, state) = case.result();
                assert_eq!(log, ["detach Running/None", "release Created/None"]);
                assert_eq!(state, "Created/None");
            }
        }

        /// CORE-2・NET-1・SEC-1: 予約を戻せたと確かめられなければ、cgroup を消さない（予約が残るなら cgroup も残る）。
        #[test]
        fn core2_net1_3074_cgroup_is_kept_while_the_reservation_may_remain() {
            let overtaken = |case: &Case| {
                let mut deps = case.deps(false);
                deps.overtaken = true;
                deps
            };
            let detach = || vec!["detach Running/None".to_owned()];

            // 取り直した予約を戻せない。
            let case = Case::new(true);
            drop(case.claim());
            assert!(!case.clean_up_with(FailedAttachment::Lost, overtaken(&case)));
            assert_eq!(case.result(), (detach(), HELD.into()));

            // 予約を取り直せない（bundle が壊れた）。
            let case = Case::new(true);
            drop(case.claim());
            std::fs::remove_file(case.scratch.path().join("b/config.json")).unwrap();
            assert!(!case.clean_up(FailedAttachment::Lost, false));
            assert_eq!(case.result(), (vec![], "Created/None".into()));

            // launch の前の失敗で、予約を戻せない。
            let case = Case::new(true);
            let cleanup = Cleanup::DiscardClaim(Claim::Netns(case.claim()));
            let (deps, limits) = (overtaken(&case), StartTimeouts::default());
            assert!(!cleanup_after_report(
                deps,
                &case.store,
                &case.id,
                &limits,
                PLUGIN,
                cleanup
            ));
            assert_eq!(case.result(), (detach(), HELD.into()));

            // 握ったままの予約を戻せないときは、直後の確認が戻す。戻せたときだけ cgroup を消す。
            for gone in [true, false] {
                let case = Case::new(gone);
                let held = FailedAttachment::Held(case.claim());
                assert_eq!(case.clean_up_with(held, overtaken(&case)), gone);
                let (mut log, mut state) = (detach(), HELD);
                if gone {
                    log.push("release Created/None".to_owned());
                    state = "Created/None";
                }
                assert_eq!(case.result(), (log, state.into()));
            }
        }

        /// NET-1・SEC-1: プロセスの不在を確かめられない・起動権を取り直せない（別の start が動かしている）なら、切り離さない。
        #[test]
        fn net1_sec1_3074_attachment_is_kept_when_a_process_may_run() {
            let case = Case::new(false);
            drop(case.claim());
            assert!(!case.clean_up(FailedAttachment::Lost, false));
            assert_eq!(case.result(), (vec![], HELD.into()));

            let case = Case::new(true);
            let status = ContainerStatus::running(case.id.clone(), NonZeroU32::new(43));
            let update = UpdateStateRequest::new(status, StateRevision::from_raw(1));
            case.store.update(&update).expect("running");
            let mut deps = case.deps(false);
            let reclaimed = reclaim_and_detach(
                deps.as_mut(),
                PLUGIN,
                &*case.store,
                &case.launcher,
                &case.id,
            );
            assert_eq!(reclaimed, (false, false));
            assert_eq!(case.result(), (vec![], "Running/Some(43)".into()));
        }

        /// NET-1・REPAIR-4: 切り離しを試さなかった 3 つの場合（プロセスの不在を確かめられない・起動権を取り直せない・起動した
        /// プロセスを回収できない）は、切り離しが断られたときの行ではなく、見送りの行だけを 1 行ずつ出す。
        /// stderr の行を照合するため、この試験だけを子プロセスで再実行する。
        #[test]
        fn net1_repair4_3074_skipped_detach_is_told_apart_from_a_refused_one() {
            const NAME: &str = "net1_repair4_3074_skipped_detach_is_told_apart_from_a_refused_one";
            const ROLE: &str = "FANDHE_TEST_3074_DETACH_SKIPPED";
            if std::env::var_os(ROLE).is_some() {
                net1_sec1_3074_attachment_is_kept_when_a_process_may_run();
                let case = Case::new(true);
                reclaim(&case, false, case.deps(false));
                let flushed = crate::stderr_sink::flush_stderr(Duration::from_secs(5));
                assert!(flushed.is_delivered(), "{flushed:?}");
                return;
            }
            let path = module_path!().split_once("::").unwrap().1;
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", &format!("{path}::{NAME}"), "--no-capture"])
                .env(ROLE, "1");
            let out = crate::reap::output_within(&mut cmd, Duration::from_secs(60)).unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            let ran = String::from_utf8_lossy(&out.stdout).contains("1 passed");
            assert!(out.status.success() && ran, "{stderr}");
            let lines: Vec<_> = stderr
                .lines()
                .filter(|l| l.contains("_detach_") || l.contains("_attachment_"))
                .collect();
            assert_eq!(lines, [NETWORK_DETACH_SKIPPED_LINE.trim_end(); 3]);
        }

        /// 回収の結果を選べるプロセス（pid 43）。
        struct Launched {
            log: Log,
            reaped: bool,
        }

        impl LaunchedProcess for Launched {
            fn pid(&self) -> NonZeroU32 {
                NonZeroU32::new(43).unwrap()
            }
            fn wait(&self, _: Duration) -> Result<Option<ProcessExit>, TraitError> {
                Ok(None)
            }
            fn terminate(&self, _: Duration) -> Result<(), TraitError> {
                push(&self.log, "terminate");
                if self.reaped {
                    return Ok(());
                }
                Err(TraitError::new(ErrorCode::Timeout, "not reaped"))
            }
        }

        /// 起動済み（pid 43）の記録を持つ `case` の、launch の後の失敗の回収。
        fn reclaim(case: &Case, reaped: bool, deps: Box<Attached>) -> NonZeroU8 {
            let status = ContainerStatus::running(case.id.clone(), NonZeroU32::new(43));
            let update = UpdateStateRequest::new(status, StateRevision::from_raw(1));
            case.store.update(&update).expect("running");
            let log = case.log.clone();
            let running = Running {
                process: Box::new(Launched { log, reaped }),
                relauncher: Arc::new(NoSpecRelauncher),
                instance: test_instance(),
                logs: None,
                seccomp: None,
                kill_all_on_init_exit: false,
                placement: None,
                network: None,
            };
            let error = op_err(TraitError::new(ErrorCode::Timeout, "failed after launch"));
            let limits = StartTimeouts::default();
            reclaim_launched(
                running,
                deps,
                &case.store,
                &case.id,
                &limits,
                PLUGIN,
                &error,
            )
        }

        /// NET-1・SEC-1・REPAIR-5: 切り離しの結果を得られなければ、まだ動いていて作り直した同じ ID の接続を外し得るので、
        /// `Stopped` を記録しない。予約を握った後始末でも未完了とし、予約を手放さない。
        #[test]
        fn net1_sec1_3074_unconfirmed_detach_never_gives_up_the_record() {
            let case = Case::new(true);
            let mut deps = case.deps(false);
            deps.panics = true;
            let got = reclaim(&case, true, deps);
            assert_eq!(got, exit_code_for(ErrorCode::Internal));
            let detach = "detach Running/Some(43)";
            let want = vec!["terminate".to_owned(), detach.to_owned()];
            assert_eq!(case.result(), (want, "Running/Some(43)".into()));

            let case = Case::new(true);
            let mut deps = case.deps(false);
            deps.panics = true;
            let cleanup = Cleanup::DiscardClaim(Claim::Netns(case.claim()));
            let limits = StartTimeouts::default();
            assert!(!cleanup_after_report(
                deps,
                &case.store,
                &case.id,
                &limits,
                PLUGIN,
                cleanup
            ));
            assert_eq!(case.result().0, ["detach Running/None"]);
        }

        /// NET-1・SEC-1・CORE-2: launch の後の失敗では、プロセスを回収し、`Stopped` を記録する前に切り離す。回収できなければ
        /// 切り離さない。切り離しに失敗したら `Stopped` は記録し、終了コードを INTERNAL にする。
        #[test]
        fn net1_sec1_3074_launched_process_is_reaped_before_detach() {
            let timeout = exit_code_for(ErrorCode::Timeout);
            let internal = exit_code_for(ErrorCode::Internal);
            let detach = "detach Running/Some(43)";
            for (reaped, fails, want, code, state) in [
                (
                    true,
                    false,
                    vec!["terminate", detach],
                    timeout,
                    "Stopped/None",
                ),
                (
                    true,
                    true,
                    vec!["terminate", detach],
                    internal,
                    "Stopped/None",
                ),
                (
                    false,
                    false,
                    vec!["terminate", "terminate"],
                    internal,
                    "Running/Some(43)",
                ),
            ] {
                let case = Case::new(true);
                let got = reclaim(&case, reaped, case.deps(fails));
                assert_eq!(got, code, "{reaped} {fails}");
                assert_eq!(
                    case.result(),
                    (want.iter().map(|s| s.to_string()).collect(), state.into())
                );
            }
        }
    }

    /// プロセス数の上限でスレッドを 1 本も作れないときの回収と記録（SUP-1・CORE-1・SEC-4・REPAIR-5・#5763）。
    /// 上限はプロセス全体に効くため、各試験は自分だけを走らせる子プロセスの中で本体を動かす。
    #[cfg(target_os = "linux")]
    mod at_process_limit {
        use super::*;
        use fandhe_container_core::audit_log::{AuditRecord, AuditSink};
        use fandhe_container_core::oci_runtime::{LaunchSpec, ProcessExit};

        const ROLE_ENV: &str = "FANDHE_TEST_5763_ROLE";

        /// `body` を、上限を下げた子プロセスで走らせる。`case` は呼び出し元の試験の名前。
        fn run(case: &str, body: fn()) {
            if std::env::var(ROLE_ENV).is_ok_and(|v| v == case) {
                crate::nproc_limit::lower_own_nproc();
                body();
                return println!("\nresult ok");
            }
            if crate::nproc_limit::skip_if_exempt(case) {
                return;
            }
            crate::nproc_limit::require_prlimit();
            let mut cmd = std::process::Command::new(std::env::current_exe().expect("exe"));
            cmd.args(["--exact", "--nocapture"])
                .arg(format!("start_entry::tests::at_process_limit::{case}"))
                .env(ROLE_ENV, case);
            let out = crate::reap::output_within(&mut cmd, Duration::from_secs(60)).expect("run");
            let stdout = String::from_utf8_lossy(&out.stdout);
            let done = stdout.lines().any(|l| l == "result ok");
            assert!(out.status.success() && done, "{out:?}");
        }

        /// `terminate` の呼び出しを数え、最初の第 2 要素の回数だけ失敗するプロセス（pid 43）。
        struct Counted(Arc<AtomicU32>, u32);

        impl LaunchedProcess for Counted {
            fn pid(&self) -> NonZeroU32 {
                NonZeroU32::new(43).unwrap()
            }
            fn wait(&self, _: Duration) -> Result<Option<ProcessExit>, TraitError> {
                Ok(None)
            }
            fn terminate(&self, _: Duration) -> Result<(), TraitError> {
                if self.0.fetch_add(1, Ordering::SeqCst) < self.1 {
                    return Err(TraitError::new(ErrorCode::Timeout, "not reaped"));
                }
                Ok(())
            }
        }

        /// [`Counted`] と数を共有し、回収 1 回の後の `release_cgroup` だけを認める。ほかの手順は通らない。
        struct Release(Arc<AtomicU32>);

        impl StartDeps for Release {
            fn check_launcher_available(&self) -> Result<(), TraitError> {
                unreachable!()
            }
            fn prepare_cgroup(
                &mut self,
                _: &dyn StateStore,
                _: &StateRecord,
            ) -> Result<Option<StateRevision>, TraitError> {
                unreachable!()
            }
            fn build_audit_sink(&mut self) -> Result<(), TraitError> {
                unreachable!()
            }
            fn build_launcher(&mut self) -> Result<Arc<dyn ProcessLauncher>, TraitError> {
                unreachable!()
            }
            fn release_cgroup(&mut self) -> Result<(), TraitError> {
                assert_eq!(self.0.fetch_add(1, Ordering::SeqCst), 1);
                Ok(())
            }
        }

        /// 呼ばれない launcher と監査 sink。
        struct Unused;

        impl AuditSink for Unused {
            fn record(&self, _: &AuditRecord) -> Result<(), TraitError> {
                unreachable!()
            }
        }

        impl ProcessLauncher for Unused {
            fn launch(
                &self,
                _: &LaunchSpec,
                _: Duration,
            ) -> Result<Box<dyn LaunchedProcess>, TraitError> {
                unreachable!()
            }
        }

        fn store_with(status: ContainerStatus) -> Arc<OneRecord> {
            let st = OneRecord::stopped();
            let rec = StateRecord::new(status, "/b".into(), StateRevision::from_raw(1)).unwrap();
            *st.0.lock().unwrap() = rec.with_cgroup(test_placement());
            st
        }

        /// 回収は 1 回だけ再試行し、だめならハンドルを保管する。後始末の結果はそのまま返る。
        #[test]
        fn sup1_5763_runs_on_the_calling_thread() {
            run("sup1_5763_runs_on_the_calling_thread", || {
                let timeout = Duration::from_millis(100);
                for (fail, calls, reaped) in [(0, 1, Some(43)), (1, 2, Some(43)), (2, 2, None)] {
                    let n = Arc::new(AtomicU32::new(0));
                    let got = terminate_retrying(Box::new(Counted(n.clone(), fail)), timeout);
                    assert_eq!(got.map(NonZeroU32::get), reaped, "fail={fail}");
                    assert_eq!(n.load(Ordering::SeqCst), calls, "fail={fail}");
                }
                assert_eq!(STRANDED.lock().unwrap().len(), 1);
                assert!(run_bounded("test-bounded", timeout, || true));
                assert!(!run_bounded("test-bounded", timeout, || false));
            });
        }

        /// `OK` の前に seccomp の応答を始められない start は、`ERR` を返し、回収して `Stopped` を記録する。
        #[test]
        fn sec4_5763_failed_attach_records_stopped() {
            run("sec4_5763_failed_attach_records_stopped", || {
                let id = ContainerId::new("c1").unwrap();
                let st = store_with(ContainerStatus::running(id.clone(), NonZeroU32::new(43)));
                let store: Arc<dyn StateStore> = st.clone();
                let calls = Arc::new(AtomicU32::new(0));
                let hub = SeccompNotifyHub::new(Arc::new(Unused), id.clone(), Default::default());
                // listener を渡さないプロセスなので、応答ハブへの引き渡しは必ず失敗する。
                let running = Running {
                    process: Box::new(Counted(calls.clone(), 0)),
                    relauncher: Arc::new(NoSpecRelauncher),
                    instance: test_instance(),
                    logs: None,
                    seccomp: Some(Arc::new(hub)),
                    kill_all_on_init_exit: false,
                    placement: None,
                    network: None,
                };
                let mut out = Vec::new();
                let limits = StartTimeouts::default();
                let got = attach_seccomp_before_report(
                    running,
                    Box::new(Release(calls.clone())),
                    &store,
                    &id,
                    &limits,
                    NetworkAttachMode::None,
                    &mut out,
                );
                assert_eq!(got.err().map(NonZeroU8::get), Some(1));
                let out = String::from_utf8(out).unwrap();
                assert_eq!(
                    out,
                    "FCSUP1 ERR INTERNAL 1 the seccomp listener was not delivered\n"
                );
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                let rec = st.0.lock().unwrap().clone();
                assert_eq!(rec.status().state(), ContainerState::Stopped);
                assert_eq!(rec.supervision().supervisor_pid(), None);
            });
        }

        /// 失敗した start の後始末は、残ったプロセスを回収してから cgroup を消す。
        #[test]
        fn core1_5763_failed_start_is_reclaimed() {
            run("core1_5763_failed_start_is_reclaimed", || {
                let id = ContainerId::new("c1").unwrap();
                let store: Arc<dyn StateStore> =
                    store_with(ContainerStatus::created(id.clone(), None));
                let calls = Arc::new(AtomicU32::new(0));
                let cleanup = Cleanup::AfterFailure(
                    Arc::new(Unused),
                    vec![Box::new(Counted(calls.clone(), 0))],
                    Arc::new(LateWrites::default()),
                    None,
                    FailedAttachment::None,
                );
                let (deps, limits) = (Release(calls.clone()), StartTimeouts::default());
                assert!(cleanup_after_report(
                    Box::new(deps),
                    &store,
                    &id,
                    &limits,
                    NetworkAttachMode::None,
                    cleanup
                ));
                assert_eq!(calls.load(Ordering::SeqCst), 2);
            });
        }
    }
}

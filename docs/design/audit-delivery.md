# seccomp・Landlock の拒否を監査の記録先へ届ける配送経路（設計ドラフト）

カーネルが返す seccomp と Landlock の拒否を、`AuditSink`（`FileAuditSink` ほか）へ届ける配送経路の候補を、同じ比較軸で並べた判断資料。

> **位置づけ**: **方式は採用済み・一部実装（`KILL_PROCESS` 側の補助記録は #2004 で実装。USER_NOTIF 版のフィルタ構築は #2023、start 経路の応答者は #2025、exec 経路の応答者は #2544 で実装済み。ほかは未着手）**。TASK-41 追補・#1835 の設計ドラフトとして作り、2026-10-15 にオーナーが 4 章の組み合わせ案と 7 章の推奨を採用した（判断の記録は #2018 のコメント。11 章の承認事項 1〜4 を含む）。実装は 9 章の issue が担い、本書は実装済みを装わない（REPAIR-3）。SEC-4 の「100% 記録」は記録経路が利用できる環境で満たすと spec に明記した（fandhe-container-spec#21。11 章）。

- 対象ビヘイビア: SEC-4（関連: SEC-2・CORE-1・CORE-5・SUP-2・SUP-6・REPAIR-3・REPAIR-5）
- タスク: TASK-41 追補、MS-2、#1835（前提: #1834 の seccomp 拒否時の動作。origin/main 9a933113 で反映済み）
- 作成日・確認日: 2026-10-15（同日にオーナーが方式を採用。#2018）
- 出典: SSOT は `docs/spec` の `04-behavior/security-isolation.md`（SEC-4）と `03-poc/security-isolation/`（ESC 表・監査ログ設計）。本書は ID で参照し、長い引用はしない

## 1. 背景と目的

SEC-4（Must）は分離違反の試行の 100% 記録を要求する。現状は、記録を組み立てるヘルパは実装済みだが、**カーネルの拒否をヘルパへ渡す配送経路が無い**（#205 の条件つき承認が指摘した未追跡事項）。#206（TASK-43）の「エスケープ成功 0 件」は監査の 100% 記録を含めないため、本書は #206 の前提ではない。

## 2. 一次情報

| 文書 | 版 | 節 | 要点 | 確認 |
| ---- | -- | -- | ---- | ---- |
| `seccomp(2)` man ページ（手元の man-pages） | 手元の版 | `SECCOMP_RET_KILL_PROCESS` | 呼び出し元から見て SIGSYS による終了。SIGSYS のハンドラが登録されていても無視され必ず終了する。親の `waitpid` は SIGSYS 終了を見る（Linux 4.14 以降） | 確認済み（2026-10-15） |
| 同上 | 同上 | `SECCOMP_RET_TRAP` | スレッド宛ての SIGSYS を送り、システムコールは実行しない。ハンドラで捕捉できる | 確認済み |
| 同上 | 同上 | `SECCOMP_RET_USER_NOTIF`（Linux 5.0） | 付属の supervisor へ転送する。`SECCOMP_FILTER_FLAG_NEW_LISTENER` 無し、または listener の fd が閉じられている場合は `ENOSYS` を返す。他のフィルタがより優先順位の高い値を返すと supervisor は通知されない | 確認済み |
| 同上 | 同上 | `SECCOMP_FILTER_FLAG_NEW_LISTENER`（Linux 5.0）・`SECCOMP_FILTER_FLAG_LOG`（Linux 4.14） | スレッドに入れられる NEW_LISTENER 付きフィルタは最大 1 つ（`EBUSY`）。LOG は `actions_logged` に載る動作の記録を要求する | 確認済み |
| 同上 | 同上 | Audit logging of seccomp actions | KILL_PROCESS・KILL_THREAD は `actions_logged` に載っていれば記録される。それ以外の動作は、フィルタが LOG フラグを要求して `actions_logged` に載っているか、監査対象のプロセスのとき記録される。`ALLOW` は記録されない | 確認済み |
| `/proc/sys/kernel/seccomp/actions_logged` | 手元のカーネル（開発機。本リポの対象カーネルの代表ではない） | - | 既定の値は `kill_process kill_thread trap errno user_notif trace log` | 手元で確認済み |
| `seccomp_unotify(2)` man ページ | 手元の版 | 通知と応答 | 通知の cookie（id）を `SECCOMP_IOCTL_NOTIF_ID_VALID`（Linux 5.0）で検証し、PID の再利用による競合を避ける。listener の fd は UDS の `SCM_RIGHTS` または `pidfd_getfd(2)` で受け渡せる | 確認済み |
| 同上 | 同上 | `SECCOMP_USER_NOTIF_FLAG_CONTINUE`（Linux 5.5） | 対象のシステムコールをそのまま実行させる。注意が必要で、安全性の判定には使えない（TOCTOU）。拒否の応答には使わない | 確認済み |
| Linux v6.12 `kernel/seccomp.c`（`seccomp_set_mode_filter`・`init_listener`・`has_duplicate_listener`） | v6.12 | `NEW_LISTENER` の処理 | 重複 listener の検査は祖先の filter が listener を持つかだけを見て、BPF が `USER_NOTIF` を返すかは調べない（`init_listener` が無条件に通知用の状態を作る）。listener fd は `get_unused_fd_flags(O_CLOEXEC)` で確保され syscall の戻り値になる。このため ERRNO 版の filter でも listener を得られ、通知は生じない（#2024 の本番方式はこれを使う） | 確認済み（2026-10-19。GitHub の v6.12 タグの原文） |
| `unix(7)` | 手元の版 | `SO_PASSCRED`・`SCM_CREDENTIALS` | 受信側が `SO_PASSCRED` を有効にすると、送信側が付けなくても送信元の資格情報が届く。pid は受信側の PID namespace の値に変換される。socketpair の `SO_PEERCRED` は作成者を返す | 確認済み（PID namespace の変換は実機の `production_launcher` で #2024 の照合が未実行のため、実機確認は未完） |
| 同上 | 同上 | 通知の `pid` の名前空間 | 通知の `pid` が listener 側の PID namespace の値であること、`/proc/<pid>` の参照に PID 再利用の競合があることの両方は、本書で原文を確認しきれていない | **確認済み（2026-10-19。#2025）**: v6.12 `seccomp_notify_recv` は `unotif.pid = task_pid_vnr(knotif->task)`（RECV を呼んだ側の PID namespace の TID）。`ID_VALID` は RECV 済み（応答待ち）の通知が存在するとき 0、無ければ `ENOENT`。`poll` は未処理の通知で `EPOLLIN`、filter の利用者が 0 で `EPOLLHUP`。利用者が 0 の RECV は待たず `ENOENT`。supervisor は `/proc/<TID>/status` の `NSpid` 末尾へ変換し、読んだ後に `ID_VALID` で検証する |
| Linux v6.12（タグ commit `adc218676eef25575469234709c2d87185ca223a`）`kernel/audit.c`（`audit_receive_msg`・`audit_receive`・`audit_netlink_ok`・`audit_init`・`audit_log_start`）・`kernel/auditfilter.c`（`audit_filter`）・`net/netlink/af_netlink.c`（`netlink_create`） | v6.12 | `NETLINK_AUDIT` のユーザーメッセージ（代替経路の `AUDIT_TRUSTED_APP`） | 実行時に `audit_enabled` が無効だと、`AUDIT_USER_AVC` 以外のユーザーメッセージは記録の前に `return 0` し、`NLM_F_ACK` なら ACK 0 が返る（記録は出ない）。USER フィルタ規則が `never` で一致する場合と、`audit_log_start` が NULL（EXCLUDE 規則・backlog 超過・確保失敗）の場合も ACK 0 で記録は出ない。起動時の `audit=0` では `audit_init` が netlink の登録に届かず、`socket()` が `EPROTONOSUPPORT` で失敗する見込み。初期 user namespace 以外は `ECONNREFUSED`、`CAP_AUDIT_WRITE` 無しは `EPERM`。ACK 成功は「カーネルが受理した」の意味で、挙動の変更は不要 | 確認済み（2026-10-26。#2498。起動時 `audit=0` の実機観測は未実施） |
| Linux v6.12 `net/core/scm.c`（`scm_check_creds`・`__scm_send`・`scm_detach_fds`）・`include/net/scm.h`（`__scm_recv_common`・`scm_set_cred`）・`net/unix/af_unix.c`（`__unix_dgram_recvmsg`） | v6.12 | `SCM_CREDENTIALS` / `SCM_RIGHTS` の受け渡し | 送信側が `SCM_CREDENTIALS` を指定するとき、pid の偽装は PID namespace を所有する user namespace の `CAP_SYS_ADMIN`、uid は `CAP_SETUID`、gid は `CAP_SETGID` で可能（pid は実在するものに限る）。受信は `SCM_CREDENTIALS` が先、`SCM_RIGHTS` が後で、入らない fd は割り当てずに解放して `MSG_CTRUNC`。`MSG_DONTWAIT` で待機中メッセージ無しは `EAGAIN`、`SOCK_SEQPACKET` で相手が閉じていれば EOF（長さ 0） | 確認済み（2026-10-26。#2498。行は `crates/core/src/sys/seccomp_notify.rs` の doc に記載） |
| Linux `userspace-api/landlock`（docs.kernel.org） | - | 監査ログ（`AUDIT_LANDLOCK_ACCESS`・`AUDIT_LANDLOCK_DOMAIN`）と `landlock_restrict_self` のログ制御フラグ | ABI 7（Linux 6.15 の見込み）で監査ログに対応し、`landlock_restrict_self` のログ制御フラグ（`LANDLOCK_RESTRICT_SELF_LOG_*`）を持つ見込み。execve の後の拒否を記録する指定が必要な見込み。本リポの Landlock は ABI 6・Linux 6.12 前提で差がある | 一部確認済み（2026-10-18）。`linux/landlock.h` で `LOG_SAME_EXEC_OFF`(1)・`LOG_NEW_EXEC_ON`(2)・`LOG_SUBDOMAINS_OFF`(4) を確認し、既定では execve の後の拒否が記録されないため `LOG_NEW_EXEC_ON` だけを渡す。v6.15 のソース（`security/landlock/syscalls.c`・`limits.h`）で ABI 7・flags のマスクが `CONFIG_AUDIT` に依らず、`CONFIG_AUDIT=n` でも flags 2 は受理されることを確認（2026-10-21。#2306）。実機未確認で、手順は `docs/verification/landlock-audit-exec.md` |
| Linux カーネル監査（`AUDIT_SECCOMP`〔1326〕） | v6.12 | 記録項目・有効化・読み出し権限 | `auid uid gid ses pid comm exe sig arch syscall compat ip code` が記録される。`audit_seccomp` は `audit_enabled` に関係なく記録を強制する。`CONFIG_AUDITSYSCALL` が無い・起動時 `audit=0`・exclude 規則・backlog 超過では出ない。読み出し（`AUDIT_NLGRP_READLOG`）は初期 user namespace の `CAP_AUDIT_READ` と初期 network namespace が要る。`contid` は無い | **確認済み（2026-10-20。v6.12 の原文。#2237）**。詳細と読み手の判断材料は `audit-seccomp-reader.md` |
| moby / containerd | - | seccomp の拒否の記録 | 既定は auditd 任せの見込み（moby 既定プロファイルは KILL 系を使わない。`seccomp.rs` のコメントと整合） | **未確認** |

Landlock には USER_NOTIF に相当するユーザー空間への通知経路が無い見込み（`EACCES` は呼び出したプロセスにしか返らない）。この点も上記 Landlock 文書で確かめる（未確認）。

## 3. 現状（本リポ、実装済みを装わない）

| 要素 | 状態 | 場所 |
| ---- | ---- | ---- |
| seccomp 違反の記録の組み立て | フック実装済み。呼び出し元は supervisor の USER_NOTIF listener ループ（#2025。`record_seccomp_denial_for` でコンテナ ID を付ける）。SIGSYS ハンドラ経路は未実装 | `crates/core/src/audit_log/seccomp_hook.rs`（`SeccompDenialReport::from_sigsys`・`from_user_notif`、`record_seccomp_denial`） |
| 拒否時の動作（#1834） | `unshare`・`ptrace`・`kexec_load` の 3 件は `SECCOMP_RET_KILL_PROCESS`、残り 43 件は `ERRNO(EPERM)`（`mount`・`pivot_root`・`umount2` を含む。ESC-03 が EPERM を要求）。加えて `socket(AF_VSOCK)` だけが引数つきルールで `ERRNO(EPERM)`（`DeniedSocketFamily`・MAC-4・#2277） | `crates/core/src/seccomp.rs`（`DenyAction`・`DeniedSyscall::deny_action`） |
| USER_NOTIF 版のフィルタ構築（#2023） | `ErrnoDelivery::UserNotif` で ERRNO 側 43 件（と条件付きの `socket(AF_VSOCK)`）を `SECCOMP_RET_USER_NOTIF` にしたフィルタを構築できる（`build_deny_filter_with`）。KILL の 3 件・arch 不一致・x32 は不変。**既定の launcher の適用経路は ERRNO 版のまま（start と exec は応答者つきで opt-in。#2025・#2544）**（listener が開いたまま誰も応答しないと `USER_NOTIF` 側の syscall が止まり、閉じると `ENOSYS` になり ESC-03 と食い違うため。応答側は #2025） | `crates/core/src/seccomp.rs`・`crates/core/src/exec/seccomp.rs`（テスト） |
| listener の取得と受け渡し（#2024） | 本番の起動（PID 1）は `NEW_LISTENER` 付きで ERRNO 版の filter を載せ、listener fd を socketpair（`SOCK_SEQPACKET`）の `SCM_RIGHTS` で起動側 C へ渡す。C は `SCM_CREDENTIALS` の pid・fd の種別（`anon_inode:seccomp notify`）・close-on-exec・fd がちょうど 1 本であることを検証してから ACK を返す。PID 1 は ACK を待ってから exec に進む。取得・送信・受信・検証・ACK のどれが失敗しても起動を失敗にし（fail-closed）、PID 1 を回収する。受け取った listener は `LaunchedProcess::take_seccomp_listener` で 1 回だけ取り出せる。**既定の launcher は ERRNO 版のまま（通知は生じない）。supervisor の start 経路だけが `ProductionLauncherBuilder::seccomp_errno_delivery(UserNotif)` で opt-in し、listener は #2025 のループ（下の行）が読んで応答する**。制約: ワークロード、または祖先の filter が既に listener を持つ環境（例: syscall の intercept を有効にした Incus のコンテナ）では `EBUSY` となり launch が `FailedPrecondition`（段 `Seccomp`）で失敗する。稼働中コンテナへの exec（SUP-6）の再適用 worker は、#2385 で同じ受け渡しを行う（下の「exec 経路の受け渡し（#2385）」の行） | `crates/core/src/exec/seccomp_listener.rs`・`crates/core/src/sys/seccomp_notify.rs`・`crates/core/src/exec/launch_intermediate.rs` |
| exec 経路の受け渡し（#2385） | 稼働中コンテナへの exec（SUP-6）の worker（exec 専用の親プロセスが fork する使い捨て）も、`reapply_restrictions` の最後（seccomp の段）で `NEW_LISTENER` 付きの ERRNO 版 filter を載せ、listener fd を親へ同じ socketpair 方式で渡す（起動側 C は exec では worker を fork した親）。親は **worker の終了を待つ前に** 期限（exec の全体期限。worker の ACK 待ちは全体期限と 60 秒の短い方）つきで受信・検証して ACK を返す（先に終了を待つと worker の ACK 待ちとの相互待ちになる）。検証・失敗の扱いは launch と同じ（fail-closed）。受け渡しに失敗（拒否・期限切れ）したら worker を待たずに止めて回収し、exec を拒否する（段 `Seccomp`）。worker が何も渡さずに終わったときは、worker の失敗（違反の理由つき）をそのまま返し、成功を返していたら ACK 無しで進んだものとして `Internal` で拒否する。`ExecRestrictions::with_seccomp_listener` で送り手を付けない本番の再適用（`Complete`）は、何も適用せず `FailedPrecondition`（段 `Validate`）で拒否する。成功の証跡は `ExecOutcome::seccomp_listener`（`Verified`）。**filter の届け方は親が fork 前に決め（`spawn_exec_worker_with_listener` の `delivery` 引数）、本番の exec は `USER_NOTIF` で載せる。応答者は exec の親（#2544。次の行と 9.4）で、受け取った listener は worker の回収が済むまで保持してから閉じる**。制約: コンテナの `RLIMIT_NOFILE` が極端に小さいと listener の fd を確保できず（`EMFILE`）exec が段 `Seccomp` で失敗する（fail-closed）。外側の filter が listener を持つ環境は launch と同じく `EBUSY`（`FailedPrecondition`） | `crates/core/src/exec/seccomp_listener.rs`（`ExecListenerSender`・`ExecListenerReceiver`）・`crates/core/src/exec/exec_command.rs`（`spawn_exec_worker_with_listener`）・`crates/core/src/exec/reapply.rs`・`crates/supervisor/src/exec.rs`（`run_in_worker_with`）・試験 `crates/supervisor/tests/exec_seccomp_listener.rs` |
| listener ループ（#2025） | supervisor の `SeccompNotifyHub`（listener スレッド 1 本と recorder スレッド 1 本）が、通知を読んで「`/proc` で PID を変換 → `ID_VALID` で cookie 検証 → `ControlAuditRelay` へ記録（期限 1 秒。超えても応答する）→ `-EPERM` で応答」を行う。応答は `-EPERM` の 1 種類だけで、引数・命令ポインタは core が公開しない（TOCTOU）。記録の段にだけトークンバケット（20 件/秒・バースト 64）と有界キュー（64）を置き、超えた分は記録せず待たずに応答して集計し、固定語彙の構造化ログ（`seccomp_audit_suppressed` 等）を 1 秒以上の間隔で出す。start と restart の再 launch で listener を差し替える（再 launch が本番で成り立つかは #2043）。listener が届かない・スレッドを作れないときは起動を失敗にする。応答者が消えると拒否は `ENOSYS` のまま保たれる。**exec 経路（SUP-6）はこのハブを使わない（exec の親は単一スレッドでなければならずスレッドを持てないため。応答者は #2544 の同期の応答者で、次の行）。記録先（`ControlAuditRelay`）を作れないとき、または応答者（ハブ）の無い構成は起動を拒否する（`FailedPrecondition`。#2027、7.1）** | `crates/supervisor/src/seccomp_notify.rs`・`crates/core/src/exec/seccomp_listener.rs`・`crates/core/src/audit_log/control_relay.rs`（seccomp の枠） |
| exec 経路の応答者（#2544） | exec の親（`exec::run_in_worker_with`）が、listener を受け取った後に **単一スレッドで同期に** 応答する（`seccomp_notify::ExecResponder`）。worker の終了を `wait_for_exit(0)`（kill しない観測）で見ながら 20ms 刻みで listener を待ち、通知ごとに「`/proc` で PID を変換 → `ID_VALID` で cookie 検証 → トークンバケット（20 件/秒・バースト 64）→ `record_seccomp_denial_for_until`（`min(応答期限 1 秒, exec の全体期限)` で打ち切り。記録先は exec の `audit`、本番は `FileAuditSink` → `@audit.log`、コンテナ ID は記録の ID）→ `-EPERM` で応答」を行う。応答は `-EPERM` の 1 種類だけで、記録の可否に関わらず必ず応答する。応答者を続けられなくなったとき（待機・受信の失敗、応答の送信の失敗）は listener を即座に閉じ、カーネルが待機中の syscall を `ENOSYS` で解く（許可に倒れない）。exec は止めず、`ExecOutcome::seccomp_audit`（`responder` が `Served` / `Lost`、`counts.recorded` が記録できた拒否の件数）と固定語彙の構造化ログ（待たない出口。共有の出力口は専用スレッドを作り、後続の `FileAuditSink` の主経路が要する `Threads: 1` を壊すため使わない）に出す。応答者の構成（記録先・コンテナ ID・設定）を値で持つ `ListenerPolicy::Respond` だけが本番の値で、「`USER_NOTIF` なのに応答者がいない」組み合わせは本番の経路で構築できない。判断と残余は 9.4 | `crates/supervisor/src/seccomp_notify.rs`（`ExecResponder`）・`crates/supervisor/src/exec.rs`（`respond_and_collect`）・`crates/core/src/audit_log/seccomp_hook.rs`（`record_seccomp_denial_for_until`）・試験 `crates/supervisor/tests/exec_seccomp_listener.rs` |
| Landlock の記録 | プロセス内で観測した `EACCES` の写像まで（ワークロードの拒否の証拠にしない）。ABI 7 以上では `landlock_restrict_self` に `LOG_NEW_EXEC_ON` を渡してカーネル監査へ要求し、ABI 6 では縮退を `state.json` の `launchIsolation.landlock.audit` と構造化ログに出す（#2026。読み手は外部の auditd 等）。ホストの縮退の判定・警告・厳格モードは #2027（7.1） | `crates/core/src/audit_log/landlock.rs`（`landlock_denial_record`） |
| 本番 sink | `FileAuditSink`（ファイル主経路と NETLINK_AUDIT フォールバック。常時 tee は未実装）。supervisor の exec 経路は `default_audit_sink` で配線済み（#1594） | `crates/core/src/audit_log/file_sink.rs`・`crates/supervisor/src/exec.rs` |
| コンテナ ID | `AuditRecord::container_id`（#1618）。seccomp は #2025 で付与（`record_seccomp_denial_for`）。Landlock の記録への付与は未実装 | `crates/core/src/audit_log.rs` |
| 型の制約 | `AuditEvent::Seccomp` は syscall 番号と arch が必須で、「syscall の無い seccomp 違反」を構築できない | `crates/core/src/audit_log.rs` |
| 試験 | ESC-03（seccomp）・ESC-08（mount の bind の元・create のパース時の destination 拒否〔#2480〕・start の TOCTOU の destination 書き換え〔`esc-08-start-destination-rewrite`・#2641〕。plugin-cri の create と start の再検証の destination 拒否は結合試験 `crates/plugin-cri/tests/create_destination_audit_relay.rs`・`crates/supervisor/tests/start_destination_audit_relay.rs` が relay 経由で照合する〔#2594〕）は `Required` で、コンテナの外で回収した状態ルートの `@audit.log` を照合する。ESC-01・07（landlock 帰属）・10 は `Required` で、カーネル監査の `LANDLOCK_ACCESS` を opt-in の段（`FANDHE_CONTAINER_TEST_KERNEL_AUDIT=1`）で照合し、opt-in なしは `audit-not-verified`（合格に数えない）。ESC-06 だけ `Deferred`（#2237 の D1 A・D2 A で確定。9.1。残りは #4720）。試験の側が記録を作る経路（`record_landlock_denial`・`audit_mount_config_error` の直接呼び出し〔create_audited 経由に置換。#2480〕・子の pipe の `audit=` 行）は削除した（#2028。9 章の案 7 の結果。9.3） | `crates/core/tests/escape_suite.rs` |

本リポの #1834 から導かれる制約:

- `KILL_PROCESS` では終了するプロセス自身が記録を書けない。プロセス内の SIGSYS ハンドラ経由の `from_sigsys` は使えない
- `ERRNO(EPERM)` はユーザー空間へ何も報告しない
- `SECCOMP_RET_TRAP` は SIGSYS を捕捉・無視できるため、「強制終了」と両立しない

## 4. seccomp の拒否の配送方式の比較

評価軸は 6 章の表。ここでは各候補の内容と論点を示す。

- **(a) `SECCOMP_RET_USER_NOTIF` と supervisor の listener**: 対象の syscall を supervisor（コンテナごとの監視プロセス。CORE-1 と整合し、中央デーモンを要しない）へ転送し、supervisor が記録して `-EPERM` で応答する。ERRNO 側の 40 件に使えば ESC-03 の EPERM と両立する。`KILL_PROCESS` の 3 件には使えない（USER_NOTIF は強制終了を表さない。supervisor が SIGKILL を送ると終了シグナルが SIGSYS でなくなり ESC-06 の期待と食い違う）。論点: listener fd の受け渡し（子から supervisor へ UDS）、exec（SUP-6）の再適用ごとに別フィルタ・別 listener になること、応答の期限（REPAIR-5。無期限に対象を止めない）、supervisor クラッシュ時の対象の挙動（fd が閉じられれば `ENOSYS`。拒否は維持されるが `EPERM` とは異なる）、`pid` の PID namespace 変換、supervisor の常駐メモリ（SUP-2）と syscall レイテンシ、`DenyAction` に variant を足す公開 API の変更
- **(b) `SECCOMP_RET_TRAP` とプロセス内 SIGSYS ハンドラ**: **非推奨**。根拠は 3 点。(1) ハンドラが攻撃コードと同じプロセスで動き、記録を偽造・抑止できるため証拠にならない（`escape_suite.rs` 冒頭の方針）。(2) 一次資料のとおり SIGSYS は捕捉・無視でき、execve でハンドラは既定に戻る見込みのため（execve 後の挙動は未確認。`signal(7)` で確かめる）、イメージ任意の entrypoint には載せにくい。(3) #1834 の強制終了と両立しない
- **(c) カーネルの監査（`AUDIT_SECCOMP`）**: KILL 系を含め syscall・arch・pid が取れる見込みで、fandhe-container のクラッシュや改ざんの後も残る（SEC-4 の spec が求めるフェイルセーフ経路）。`audit_enabled` には依存しない（v6.12 の原文で確認済み。`audit-seccomp-reader.md` 2.2 章。#2237）。一方で、記録の読み取り権限、rootless での可否、コンテナ ID の欠落があり、`AuditSink` へは自前では届かない（auditd 等の別の読み手が要る）。3 件の `KILL_PROCESS` の syscall 情報を得られる唯一の候補になり得る
- **(d) 親が得る終了シグナルだけからの記録（`waitpid`）**: syscall 番号は得られない。SIGSYS はコンテナ内の `kill(SIGSYS)` でも同じになり、seccomp 由来と断定できない。親の側で syscall を推測して記録を作るのは監査の偽造になるため行わない。(c) の記録との突き合わせの補助としては使える。`AuditEvent::Seccomp` の型の制約により、単独で使うには新しいレコード種別が要る
- **(e) `SECCOMP_RET_TRACE` と supervisor の ptrace**: syscall 番号・引数が得られる見込みだが、ptrace の権限と scope、コンテナ内の `ptrace` 禁止との関係、tracer 不在時の `ENOSYS`、複雑さの面で不利と見込む（詳細は未調査）

**組み合わせ案（2026-10-15 採用。#2018）**: 3 件の `KILL_PROCESS` は (c) と (d)、40 件の `ERRNO` は (a)。#1834 の動作を変えずに全 43 件を覆う。(d) は (c) との突き合わせの補助にとどめ、親の側で syscall を推測した記録は作らない。

### #1834 と両立する方式

| 方式 | `KILL_PROCESS` の 3 件 | `ERRNO(EPERM)` の 40 件 |
| ---- | -------------------- | --------------------- |
| (a) | 不可 | 可（応答は `-EPERM`） |
| (b) | 不可（強制終了にならない） | 動作が `EPERM` でなくなる |
| (c) | 可（動作を変えない） | 可（`FILTER_FLAG_LOG` と `actions_logged` の指定が要る） |
| (d) | 可（補助。単独では不十分） | 不可（終了しない） |
| (e) | 不可 | 可（動作が変わる） |

## 5. Landlock の拒否の捕捉方式の比較

- **(L-a) カーネル監査**（`AUDIT_LANDLOCK_ACCESS` 系。ABI 7・Linux 6.15 の見込み。`landlock_restrict_self` のログ制御フラグの指定が要る）: クラッシュの後も残るが、読み手（auditd 等）が要る。本リポの Landlock 適用コードの変更範囲は小さい見込みだが、未確認
- **(L-b) プロセス内の `EACCES` 観測**（現行の `landlock_denial_record`）: ランタイム自身のプローブしか見えず、ワークロードの拒否は捕捉できない。DAC の `EACCES` と区別できない
- **(L-c) USER_NOTIF でファイル系 syscall を横取りして再判定する案、eBPF・fanotify**: 性能（全ファイル操作が往復）、TOCTOU、権限、依存の面で不利と見込む。eBPF は spec が将来案として挙げている点にも触れる（内容は spec を参照）
- **(L-d) 捕捉しない**: カーネルが未対応のホストでの縮退（6 章の判断へ）

## 6. 比較表

| 軸 | (a) USER_NOTIF | (b) TRAP | (c) カーネル監査 | (d) 終了シグナル | (e) TRACE | (L-a) Landlock 監査 | (L-b) EACCES 観測 |
| -- | -------------- | -------- | ---------------- | ---------------- | --------- | ------------------- | ----------------- |
| 必要な版・権限（rootless） | Linux 5.0。rootless 可の見込み（未確認） | 全版 | 監査有効化と読み出し権限が要る。rootless は不可の見込み | 全版 | ptrace の権限 | Linux 6.15 の見込み。読み出しは (c) と同じ | 全版 |
| SEC-4 の記録項目（syscall・パス・PID・時刻） | syscall・pid・arch・時刻 | 同左（偽造可能） | syscall・pid・arch（見込み） | シグナルと pid のみ | syscall・引数 | パス・アクセス種別（見込み） | パスのみ。帰属が曖昧 |
| コンテナ ID | supervisor が付与できる | 付与できる（信頼できない） | 付与できない（見込み） | 付与できる | 付与できる | 付与できない（見込み） | 付与できる |
| fandhe-container のクラッシュ・改ざん後に残る | listener が落ちると失う | 残らない | 残る | 親が落ちると失う | 失う | 残る | 失う |
| 中央デーモン不要（CORE-1） | 適合 | 適合 | 外部の読み手が要る | 適合 | 適合 | 外部の読み手が要る | 適合 |
| syscall レイテンシ | 往復が加わる | シグナル配送 | 小さい | なし | 往復が加わる | 小さい | なし |
| `unsafe` と依存 | `sys` の薄いラッパー（事前承認の範囲）。依存は不要の見込み | 同左 | 既存の `kernel_audit.rs` で足りる見込み | 不要 | `sys` のラッパー | `sys` のラッパー | 不要 |
| #1834 との両立 | 40 件のみ | 不可 | 全 43 件 | 補助 | 不可 | - | - |
| crate 境界 | core にフィルタ構築、supervisor に listener | - | core に読み手、または外部 | supervisor | supervisor | core | core |

「見込み」「不可の見込み」は一次資料で未確認の項目で、確定扱いしない。

## 7. 「100% 記録」を満たせない環境での挙動

対象の例: カーネル監査が無効なホスト、権限が足りない rootless、Landlock の監査に未対応のカーネル（6.15 未満の見込み）。

| 選択肢 | 内容 |
| ------ | ---- |
| 起動を拒否する（fail-closed） | seccomp の適用失敗時の挙動と揃う。環境によっては使えなくなる |
| 警告して続行し、縮退を状態に明示する | inspect・構造化ログ・記録に「記録の網羅が縮退している」と出す |
| 利用者の選択にする（opt-in / opt-out） | 厳格モードの既定を決める必要がある |

**推奨（暫定）**: rootless でも確実に使える層（USER_NOTIF など）は fail-closed、カーネル監査頼みの層は警告して続行し縮退を状態へ明示する。厳格モード（縮退を拒否する）は opt-in で選べるようにする。2026-10-15 にオーナーが採用した（#2018）。

### 7.1 実装した挙動（#2027。SEC-4・TASK-41 追補。監査配送 6/6）

| 層 | 使えないとき | 実装 |
| -- | ------------ | ---- |
| 確実な層（seccomp の ERRNO 側 43 件を USER_NOTIF で supervisor が記録） | **起動を拒否**（`FailedPrecondition`、文言は固定の `the seccomp audit record path is unavailable`） | supervisor の入口（`require_seccomp_audit_sink`）が、記録先 `ControlAuditRelay` を作れなければ手順 3 より前に止める。応答者（ハブ）の無い構成も手順 4 で拒否する。listener の取得・受け渡し失敗は #2024・#2025 の fail-closed のまま |
| カーネル監査頼みの層（`KILL_PROCESS` の `AUDIT_SECCOMP` 3 件、Landlock の `AUDIT_LANDLOCK_*`） | **警告して続行**。縮退を 3 か所に出す | core の launcher が fork の前に `audit_log::assess` で評価する。(1) 構造化ログの 1 行（`core.audit` / `audit_coverage` / `degraded`）、(2) 監査記録（層 `audit_coverage`、縮退した層の理由トークン。1 launch につき最大 1 件）、(3) `state.json` の `launchIsolation.audit_coverage` と supervisor の inspect の `auditCoverage`。(2) を記録先へ書けなかったときは、固定の診断行（`core.audit` / `audit_coverage_record` / `failed`）が fd 2 に加えて supervisor のログ（`@supervisor-logs`）にも残り、その事実は `launchIsolation.audit_coverage.record = "failed"` に保存される（#2468・SEC-4・REPAIR-4。inspect の `auditCoverage.record` に `"failed"` として出る〔#2601〕。`null` は「記録された」保証ではなく、縮退なし・記録成功・旧記録を区別しない） |
| 厳格モード | 縮退（調べられなかった場合を含む）を**拒否**（`FailedPrecondition`、固定文言） | opt-in。supervisor の argv `--audit-policy strict`（既定 `best-effort`）。手順 4（cgroup の追記より前）と launcher（fork の前）の 2 か所で判定する |

縮退の判定に使う観測は、非特権で読める 3 点に限る。`/proc/sys/kernel/seccomp/actions_logged` に `kill_process` が無い（`seccomp_kill_not_logged`）、`/proc/cmdline` の `audit=0` 系（`kernel_audit_disabled_at_boot`）、`/proc/self/loginuid` が無い（`kernel_audit_not_built`。`CONFIG_AUDIT` なしのカーネル）、Landlock ABI 7 未満（`landlock_audit_abi_too_old`）。読めなかった観測は `unknown`（理由 `probe_failed`）とし、縮退と同じに扱う。procfs の読み取りは 4 KiB までに上限を設ける。出力は固定語彙だけで、`/proc/cmdline` などホスト由来の文字列は転記しない。

**残余（REPAIR-3）**: `kernel_audit_requested` は「観測できる範囲に否定する証拠が無く、記録を要求した」だけを意味し、「記録された」ではない。外部の読み手がいるか（居ないと記録は間引かれうる dmesg の 1 行しか残らない。`AUDIT_SECCOMP` は `audit_enabled` に依存せず、v6.12 の原文で確認済み。#2237）、exclude 規則と backlog 超過（非特権では観測できない）は、`AUDIT_GET` に `CAP_AUDIT_CONTROL` 等が要り最小権限集合（`privilege-separation.md`）を変えるため判定に使っていない。上記 3 点の観測の条件（`actions_logged` の語彙、`loginuid` が `CONFIG_AUDIT` で作られること、`audit=0` の効き方）は、v6.12 の原文で確認済み（`audit-seccomp-reader.md` 2 章。#2237）。CLI の `start` / `run` から `--audit-policy` を渡す配線は未実装（`--restart` と同じく supervisor の契約までで、後続 issue）。起動した後に relay や recorder が失われた場合は、従来どおり `unrecorded` の集計と構造化ログで、停止はしない。

**完了の条件**に含める: ESC-01・03・06・10 の `AuditExpectation::Deferred` を `Required` へ切り替える。ESC-07・08 が試験の側で作っている記録（`record_landlock_denial`、`audit_mount_config_error` の直接呼び出し）を、本番の配送経路が出した記録に置き換える。本番 sink の出力ファイルを親が回収して照合する形を含める。

達成状況（#2028。9.3）: ESC-01・03・10 は `Required` に切り替え、ESC-07・08 の試験側の記録は削除して本番の記録の照合に置き換えた。ESC-06 は **`Deferred` で確定**（2026-11-13・#2237 の D2 A）。ESC-06 の `Required` 化は行わないと決めたため、この条件は ESC-06 について未達のまま確定した（達成ではない）。

### 7.2 主経路の fork の `EAGAIN` の伝え方（#4702・#4923。SEC-4・REPAIR-2・REPAIR-4）

プロセス数の上限（`RLIMIT_NPROC`）に達すると、`FileAuditSink` は主経路の子も失敗通知の子もスレッドも作れず、両経路の失敗の通知 1 行が出ない。そのため主経路の失敗種別 `isolation_fork_again` を、集約コード（`Internal`・`Timeout`）を変えずに型つきで呼び出し元まで運ぶ。

| 経路 | 運び方 |
| ---- | ------ |
| `FileAuditSink` の戻り値 | `TraitError` の副原因 `ErrorDetail::IsolationForkAgain`（`detail()`）。両経路の失敗と、主経路の失敗の後の期限切れの `Timeout` に付く。`message` の末尾の `(primary: isolation_fork_again)` も残す |
| `ControlAuditRelay` | helper が別の失敗応答（`ACK_FAIL_FORK_AGAIN`）を返し、親が `Internal` に同じ副原因を付ける。成功応答と待ちの期限は変えない |
| 構造化ログ | supervisor の `rejection_audit_record_failed`・`pasta_audit_unavailable` と plugin-cri の `create_audit_record_failed` に、副原因があるときだけ `"primary":"isolation_fork_again"` を足す。実リレーの失敗応答からログ行までの照合（#4931）は `create_destination_audit_relay`・`start_destination_audit_relay` と、委譲 cgroup が要る `rejection_audit_record_failed` だけ `supervisor_bin_real` のシナリオ M |
| リレーのほかの呼び出し元（#4930） | supervisor の制御チャネルの観測は `control_audit_unavailable` に、plugin-cri の peer 認証の拒否の配送は `plugin_peer_audit_unavailable` に、同じ `"primary"` を足す。seccomp の通知のハブは `seccomp_audit_unrecorded` の行を副原因ごとに分け、`EAGAIN` の件数の行だけに `"primary"` を足す（同じ `event` の `count` の合計は変わらない）。exec の親の応答者（`ExecResponder`）の集計行も同じ分け方をする（#5733。9.4）。照合は `start_destination_audit_relay`・`create_destination_audit_relay`・`exec_seccomp_listener` |
| 起動の前の確かめ（#5732） | `FileAuditSink::probe_primary` は `Unavailable` に、`ControlAuditRelay::probe` は記録と同じ応答から `Internal` に、helper 自身の fork の `EAGAIN` は `Unavailable` に、同じ副原因を付ける。出す行は表の下 |
| CLI の exec（#4929） | sink が stderr へ出せなかった通知の行を `UndeliveredNotices` に残し、`exec` の本体（委譲スコープの中の子）が終了時に最後のエラー行の直前へ出す。全体で 2 秒の期限つき。スレッドを作れず stderr が pipe なら、`O_NONBLOCK` で開き直して 4096 バイト以下を 1 回で書く（共有の記述のフラグは変えない）。親は届いた順に転送するだけで、プロセス間の新しい受け渡しは無い |

起動の前の確かめの失敗（#5732）: 以前は `probe_primary` と helper の応答が種別を捨てており、呼び出し元に副原因が届かなかった。呼び出し元が出す行は次のとおり。`code` は、確かめの失敗なら `INTERNAL`（期限までに応答が無ければ `TIMEOUT`）、helper を fork できなければ `UNAVAILABLE`。

| 呼び出し元 | 出す行 |
| ---------- | ------ |
| supervisor の start | 報告は固定文言（`FAILED_PRECONDITION`）のまま変えない。supervisor のログに `{"component":"supervisor","event":"audit_relay_unavailable","code":"INTERNAL","primary":"isolation_fork_again"}` を、遅延バッファの監査の枠から報告の後に 1 行出す。副原因が無い失敗でも出し、`"primary"` を省く |
| plugin-cri の起動 | stderr の `error: INTERNAL: failed to open the audit log` の末尾に、副原因があるときだけ、空白 1 つと `(primary: isolation_fork_again)` を足す |
| shim v2 のデーモンの起動（#5759・CRI-5） | `daemon.log` の JSON 1 行の `message`（helper を用意できなければ `cannot start audit relay`、記録先を開けなければ `cannot open audit log`）の末尾に、plugin-cri と同じ形で足す。`code` は元の失敗によらず常に `INTERNAL`。`start` が containerd へ返す 1 行は固定文言（`shim daemon exited before becoming ready`）のまま変えない |

照合は `start_destination_audit_relay`・`start_pasta_tamper_audit`・`create_destination_audit_relay`・`startup_cli`・`shim_bin_bootstrap`。

残余（CLI の exec）: 次の行は残らない。二重に出さないことと待ち続けないこと（REPAIR-5）を優先する。

- 書き始めた後に詰まった通知（出せたか分からないため出し直さない）と、置き場の上限（64 行・64 KiB）を超えた通知
- スレッドを作れないときに、pipe の空きが足りない場合の全行と、1 回の書き込み（4096 バイト）に収まらない通知。エラー行だけで収まらないときは、行を落とさず `code`（と `op`）を保って `message` を固定文に替える。stderr が pipe・AF_UNIX の socket 以外の場合の全行
- 親が期限で子を止めた場合の、まだ出していない行

ログ出口の専用スレッドを作れないとき（#4930）: ログ出口は初回の呼び出しで専用スレッドを作るため、自プロセスもプロセス数の上限に達していると作れない。このとき、失敗した start と plugin-cri は、監査の記録失敗の診断を呼び出し元のスレッドが直接書く（新しいスレッドもプロセスも作らない）。成功した start は直接書かず、行を溜めて監視に入る（表の下。#5739）。

| プロセス | 対象の行 | 書き方と待ち |
| -------- | -------- | ------------ |
| supervisor（失敗した start だけ） | `rejection_audit_record_failed`（遅延バッファの専用の枠。上限 16 行）と、pasta の改ざんの疑いを記録できなかった start の遅延バッファの全行（`pasta_audit_unavailable` のほか `pasta_verify` なども含む。上限 64 行） | 差し込まれた supervisor ログの書き手へ書く。どちらも報告を試みた後の入口スレッドで書き、期限は無い。書き手を差し込む前（fd 2 のまま）は従来どおり捨てる |
| plugin-cri | `create_audit_record_failed`・`plugin_peer_audit_unavailable` | stderr が FIFO なら `O_NONBLOCK` で開き直し、AF_UNIX の socket なら `MSG_DONTWAIT` で送る（どちらも待たない）。ほか（端末・通常ファイル・開き直せない FIFO）は書き込みが止まり得るため書かない。書けなければ欠落件数へ集約する |

遅延バッファを全行書くのは、改ざんの疑いなら start は必ず拒否され監視に入らないため。この場合は行を選り分けない。

`rejection_audit_record_failed` は、pod の namespace への参加の受理を記録できないときなど、start が成功しても出る（#5735）。

- 作業スレッドは書かずに遅延バッファへ積み、報告の後の flush が出す。ログ出口の常駐スレッドを launch の前に作ると、core の launcher の単一スレッドの検査（CORE-1）で start が落ちるため
- 上限を超えた行は捨て、件数を `rejection_audit_record_failed_dropped` の `count` で 1 行出す。`code` は最初に捨てた 1 件のもので、`"primary"` はその 1 件に副原因があるときだけ付く（#5729）

成功した start は、専用スレッドを作れなければログの行をメモリに溜める（#5739・SUP-1・REPAIR-5）。ログの FS が止まっていても監視と終了を止めないためで、入口・監視のスレッドはログを直接書かない。

- 溜め始めるのは起動結果の報告の直後。遅延バッファの flush（監査の行は最大 16 行と件数 1 行）も、監視中のログより先にここへ入る
- 専用スレッドの作り直しは、監視の待ちのたび（合図で待つときは最長でおよそ 60 秒ごと）と、終了前の `flush_stderr` で試す。作れたら、溜めた行を元の順で、後から出す行より前に書く
- 溜めるのは最大 256 行（ふつうのキューと同じ）。監査の行は先に入るので必ず残り、あふれるのは監視中のふつうのログだけ。ふつうのログの欠落は、今のキュー満杯と同じく数えない
- 終了前の待ちは `flush_stderr` の期限のまま変えない

期限を付けるためのスレッドを作れないとき、supervisor は回収（`terminate_bounded`）と後始末・`Stopped` の記録（`run_bounded`）を、呼び出したスレッドで直接行う（#5763・SUP-1・CORE-1・REPAIR-5）。`FCSUP1 OK` の後に出力の捕捉を始められない start も、コンテナを回収して `Stopped` を記録し、非 0 で終わる。

起動結果の報告（`FCSUP1`）も、専用スレッドを作れないときだけ入口スレッドが直接書く（#5734・ERR-1・REPAIR-5）。

- 結果チャネルの FIFO を `/proc/self/fd` から `O_NONBLOCK` で開き直して 1 回だけ書き、すぐ閉じる。待たない。共有の記述のフラグは変えない
- 報告は `MAX_REPORT_LEN`（`PIPE_BUF` 以下）までなので、全部届くか 1 バイトも届かないかのどちらか。上限を超えた報告は途中で切れ得るため書かずに拒否する（#5742）
- 満杯・開き直せない・期限を超えた前の書き込みが残っているときも、書かずに失敗とする（呼び出し元からは従来どおり報告なしの終了に見える）。前の書き込みが残っているときの文言は `the previous write is still in progress` で、スレッドを作れない失敗と分ける（#5742）
- 順序は変わらない。報告を試みた後に、遅延バッファの flush が上の表の行を書く（成功した start では溜める）

報告を読む側（CLI・plugin-cri の `start_client`）はスレッドを作らず、呼び出し元のスレッドが `poll` で期限つきに読む（#5740・REPAIR-5）。両方が上限に達していても、報告の理由がそのまま呼び出し元へ届く（照合は `supervisor_bin` の `repair4_5740_report_reaches_the_caller_when_both_are_at_the_limit`）。

残余（#4930）:

- supervisor のログの FS が止まると、入口スレッドの直接の書き込みは戻らない（失敗した start だけ。報告を試みた後なので、呼び出し元は結果を受け取れる）
- 成功した start で溜めた行は、終了まで専用スレッドを作れないか、supervisor が SIGKILL されると失われる。監視中のふつうのログは、溜めた行が 256 行に達すると数えずに捨てる（#5739）
- 後始末と `Stopped` の記録を直接行う間は、呼び出し側の期限が効かない。プロセス数の上限と、状態ストアの FS の停止が重なると、supervisor は状態ストアの読み書きで止まりうる。起動結果は報告済みで、`FCSUP1 OK` を返した start ならコンテナの回収も済んでいる。失敗した start は予約の解放を確かめてから回収するため、回収の前に止まりうる。失敗した start に予約（Running・pid なし）が残ったときは、上限の間は不在を確かめられないため、予約と cgroup を次の start の回復まで残す（#5763）
- `rejection_audit_record_failed` は報告の後まで出ない。その前に supervisor が SIGKILL されると行は失われる
- 入口の後ろ盾の flush が済んだ後に、戻らなかった作業スレッドが記録に失敗すると、行は遅延バッファに残ったまま出ない
- plugin-cri の stderr が端末・通常ファイル・開き直せない FIFO のときは、診断の行は出ず欠落件数だけが残る（peer 認証の監査の転送を止めないため。REPAIR-5）
- リレーの応答が期限に間に合わなければ、親は `Timeout` だけを知り、副原因は付かない
- CRI の exec では、seccomp の集計行の `primary` はログに出ない。plugin-cri の診断が集計行を数えるだけで転送しないため（9.4 の表。#5733）
- supervisor 自身もプロセス数の上限に達していると、ログの保存先を開く手順 2b のスレッドの作成が先に失敗する。報告は `INTERNAL`（`failed to spawn the log prepare worker`）になり、`audit_relay_unavailable` は出ない（#5732）
- shim v2 の `start` の時点でプロセス数の上限に達していると、デーモンの起動が先に失敗する。containerd へは `INTERNAL`（`cannot spawn shim daemon`）が返り、副原因はどこにも出ない（#5759）

## 8. 配線状況の一覧（マウント検証/API 層など）

| 呼び出し元 | 記録ヘルパ | 配線 | 追う issue |
| ---------- | ---------- | ---- | ---------- |
| supervisor の exec（`exec_target`・`entrypoint`・`rootfs_pivot` の mount） | `AuditSink` | 配線済み（`default_audit_sink`。#1594） | - |
| launch 経路のマウントの拒否 | mount 層 | pivot 前段の失敗の記録は #1815（closed）で対応。読み取り専用化・覆い（固定集合・config 由来）の適用失敗も、理由 `readonly_path_apply_failed`・`masked_path_apply_failed` で同じ経路に載せた（SEC-2・SEC-4。#2013）。マウント操作の失敗は環境起因（古いカーネル・LSM）と rootfs の内容起因を親が区別できず、記録漏れの方が過剰な記録より悪いため記録する（理由トークンは対象の検査の拒否と分ける）。記録に段のフィールドは無く、段は返る `ExecError.stage` に載る（フィールドの追加は #653） | - |
| launch 経路の Landlock 段の Mount 由来のルールの照合の違反（`landlock_mount_identity_mismatch`・`landlock_mount_not_root`・`landlock_mount_not_read_only`） | mount 層（`path` なし） | 配線済み（#2130・SEC-1・SEC-4・CORE-5）。Landlock 段は `P` の後、seccomp の listener を送る前に走り、失敗すると親は listener の EOF しか見えない。そこで失敗した PID 1 が状態 pipe に `E landlock <CODE> <reason\|->` を書き、launch の親は listener の EOF（送り手が閉じただけの場合）に限って状態 pipe を残りの期限で読み、段 `landlock` と整合する 3 理由だけを引き直して層 `mount` に 1 拒否 1 件を記録する（段・理由の食い違いは `Malformed`）。理由なし・読めない・期限切れは従来どおり記録なしで失敗。1 行目は `P` の直後に `E` が続き得るため、listener 経路では 1 バイトずつ LF まで読む。exec の再適用は識別子を照合しない（`NotRecorded`）ため、`mount_identity_mismatch`・`mount_not_root` は届かない（識別子の永続化と exec での照合は後続 issue）。`STATX_MNT_ID_UNIQUE` は使わない判断（`(st_dev, st_ino)` の照合で足り、`sys` に新しい unsafe が要るため） | - |
| launcher の `plan()` 時点の拒否（`no_namespaces`・`user_namespace_required`・`host_root_identity_mapping` 等の `PlanRejected`） | mount 層（`path` なし・段 `validate`） | 配線済み（#2130・SEC-1・SEC-4）。fork の前の拒否を、本番 launcher の `spawn` の 1 か所が `record_launch_plan_rejection` で記録する（共有の写像は `PlanRejected` を記録しないまま、launch 専用の写像を使う）。`host_root_identity_mapping` は #2241 の決定（D1 A・恒久拒否。#4709）後も拒否の内容は変わらないため、記録する側に倒した | - |
| launch 経路のエントリポイント検証の拒否（本番 launcher の子） | `audit_entrypoint_violation`（entrypoint 層・`path` なし） | 配線済み（#2624）。PID 1 が listener の ACK の後、`execveat` の直前に状態 pipe の 2 行目（`R` / `E <step> <CODE> <reason\|->`。`step` は失敗した手順の固定語彙、#2895）を書き、launch の親が読んで 1 拒否 1 件を記録し、起動失敗にして PID 1 を回収する。`R` の後の `execveat` 自体の errno 由来の失敗は、子が 3 行目 `X <CODE>`（errno の分類のみ）を書き、親は `R` の後も EOF まで読んで起動失敗にする（#2716）。違反ではないため記録しない（ENOENT・ENOEXEC 等は設定の誤り、EACCES・EPERM は DAC / noexec / Landlock / LSM を区別できず、Landlock・LSM の拒否はカーネル側の監査が担う。誤記録と二重記録を避ける判断で、オーナーが見直し得る）。窓の限界: `R` から `execveat` の完了までにシグナルで死ぬと成功と判定される。状態 pipe を持たない `spawn_container` 系の子は、製品の呼び出し元が無いため配線しないと決定（#2716） | - |
| 起動時の pasta バイナリの再検証の拒否（`AuditLayer::PastaVerify`。理由 `pasta_record_changed`・`pasta_permission_denied`） | `PastaVerifyRejection::audit_event` と supervisor の start の入口の `record_pasta_tamper`（`ControlAuditRelay` の `record_until`。期限は `TAMPER_AUDIT_BUDGET` と起動の期限の小さい方） | 配線済み（#3334。Linux のみ・`path` なし・コンテナ ID つき）。作成時（CLI の create）の `PermissionDenied` は D2 と両立しないため対象外。2c の期限超過後の遅れた印の配送は #3462・#3494 | - |
| `mounts[]` の bind mount | mount 層 | 未配線（検証済みの型への変換が先） | #1911（open）ほか |
| `mounts[].destination` の拒否（create・start の再検証） | `audit_mount_config_error`（mount 層・`path` なし） | CLI の create は `FileAuditSink` を直接使う（#2480）。plugin-cri の create は単一スレッドの間に作った `ControlAuditRelay`（#2484 の relay を共有）を使う。start の手順 5（`prepare_cgroup` の `load_resource_limits_audited`）と手順 8（`build_spec`）は supervisor の `rejection_audit`（relay）を使う（#2594）。非 Linux は記録先が無く記録しない | #2430（非 Linux） |
| seccomp・Landlock | `record_seccomp_denial`・`landlock_denial_record` | ERRNO 側は start の supervisor（#2025）と exec の親（#2544）で USER_NOTIF 版＋listener ループにより配送する（9 章）。既定の launcher と送り手の無い経路は ERRNO のままで通知は生じない。Landlock は配送経路が無い（本書の対象）。`KILL_PROCESS` 側は #2004 で補助の `exit_signal` レコードを本番 launcher の回収点に配線済み（正の記録はカーネルの `AUDIT_SECCOMP`） | #1835（本書）→ 実装は #2023〜#2028・#2004（9 章） |
| plugin 信頼検証（`AuditLayer::PluginTrust`） | `verify_candidate_audited` | CLI の plugin バックエンド（macOS・Windows の本番経路）に配線済み（#2013）。記録先は `FileAuditSink::open_in_state_root`。作れないときは `SinkFailed`（黙って捨てない。拒否は覆らない）。Windows ホストは `FileStateStore` が恒久拒否（#2428 の案 C・#4332）で記録先を作れず `SinkFailed`。core の入口 `plugin_backend::open_backend_runtime`（#4684）も `ScopedAllowlists::verify_audited` 経由で同じく記録する | #4684（closed） |
| CLI・healthcheck | - | CLI は plugin 信頼検証の記録先を配線済み（#2013）。healthcheck は exec 専用 helper が `FileAuditSink` を直接使う（#2441。monitor への結線は #2953 で実装済み。`@audit.log` は 16 MiB の上限を超えると書かずに `size_limit_exceeded` で代替経路へ回す）、CLI の exec コマンドは `default_audit_sink` の sink を `run_command_with_pidfd_env` へ渡す（#2626。作れなければ exec しない） | 同じ理由の連続の抑制とローテーションは未実装 |
| DNS ヘルパーの制御 UDS の認証・照合の失敗（ヘルパー側・送り手側・掃除経路の 7 語彙。NET-5・PLUG-12） | net の `append_control_audit`（ネットワークのディレクトリの `dns.audit`。0600・`O_APPEND`・64 KiB 上限） | core の `@audit.log` へは中継しない（#3552 の案 A・#3573。net は core に依存しない・DNS ヘルパーは rootful の bridge 専用で、D13 の実装（#3074）がまだ無く本番経路が無い。再評価条件は rootful の bridge が本番に入ったときに net の監査 sink のトレイトで中継する案 C。詳細は `network-wiring.md`） | - |
| コンテナ ID の付与 | `AuditRecord::container_id` | mount・exec_target・entrypoint・pasta_verify（#3330）は付与済み。plugin 検証の plugin_trust は付与しない（検証はコンテナを特定する前にバックエンドを解決するために走り、特定のコンテナに属さないため。#2013）。CDI の hook の plugin_trust（`cdi_hook_untrusted`）は付与する（#5573）。seccomp は #2025 で付与済み、landlock は未配線 | #1618（closed。型のみ）。seccomp は #2025（実装済み） |

監査ログ・可観測性・エラー出力の統一は #653（TASK-98.2。open）が担う。本書は配送経路に限り、レコード形式の統一とは分ける。着手時に `git grep` と issue 検索で最新の状態を確かめる。

## 9. 実装 issue の分割（2026-10-15 起票。#58 配下）

粒度は 2h・1 PR・1 関心事を目安とする。各案の issue は表の右端の列。

| 案 | 内容 | crate | issue |
| -- | ---- | ----- | ----- |
| 1 | `DenyAction` の拡張と USER_NOTIF 用フィルタの構築（命令数の期待値の更新） | core | #2023（構築関数とテストは実装済み。本番は未適用） |
| 2 | listener fd の取得と受け渡し（`sys` のラッパー） | core・supervisor | #2024（launch 経路は実装済み。supervisor は `take_seccomp_listener` で取り出せる状態まで）・#2385（exec 経路の受け渡しは実装済み）・#2544（exec の filter を `USER_NOTIF` にして親が応答。9.4） |
| 3 | supervisor の listener ループ（期限・PID 変換・`record_seccomp_denial`・`EPERM` 応答） | supervisor | #2025（実装済み。start の経路で結線）・#2544（exec 経路の応答者を実装済み。9.4） |
| 4 | `KILL_PROCESS` 側の記録（親の終了シグナルとカーネル監査の突き合わせ。レコード型の拡張の要否） | core・supervisor | #2004（実装済み。判断は 9.1） |
| 5 | Landlock のカーネル監査対応（ABI 7 のログ制御フラグ）と縮退時の状態表示 | core | #2026 |
| 6 | 縮退時の挙動（起動拒否／警告）の実装 | core・supervisor | #2027（実装済み。7.1。CLI からの `--audit-policy` の受け渡しは後続） |
| 7 | `escape_suite.rs` の整備 | core | #2028（9.3。ESC-06 は残余で `Deferred` のまま確定〔#2237・#2486〕。supervisor の relay 経由の mount 拒否は #2481 で結合試験を追加。パース時の destination 拒否は #2480 で本番の create 経路に配線） |

### 9.1 案 4（#2004）の判断と結果

- **正の記録はカーネルの `AUDIT_SECCOMP`**: 読むには `NETLINK_AUDIT` の `AUDIT_NLGRP_READLOG` の購読が要り、初期 user namespace の `CAP_AUDIT_READ` が必要。supervisor の承認済みの最小権限集合（`privilege-separation.md`）に含まれないため、プロセス内の読み手は作らず、auditd 等の外部の読み手に任せる（4 章 (c) と整合）。`CAP_AUDIT_READ` は付与しないと決定した（D1 A。2026-11-13・#2237）。最小権限集合は変えない
- **`SECCOMP_FILTER_FLAG_LOG` は不要**: `seccomp(2)` の Audit logging 節のとおり、`KILL_PROCESS` は `actions_logged` に載っていれば記録される。現行の適用経路（`prctl(PR_SET_SECCOMP)`）はフラグを渡せず、フィルタは変えない。**カーネルソース（`kernel/seccomp.c` の `seccomp_log` 等）での記録が出なくなる条件・pid の名前空間・rootless での記録有無の一次資料確認は未実施**（man ページ以外は未確認。#2027 の縮退判定は、確認できた観測だけを使い、できないものは 7.1 の残余とした）
- **補助の `exit_signal` レコード**: 本番 launcher の回収点（`ContainerChildProcess` の `wait` / `terminate`）が SIGSYS の終了をちょうど 1 回、層 `exit_signal`（`AuditEvent::ExitSignal`。シグナルと回収側の PID namespace の対象 pid だけを持つ）で記録する。コンテナ内の `kill(SIGSYS)` と区別できないため seccomp 由来とは断定せず、syscall・arch は型として持たない（親の側で syscall を推測した記録は作れない）
- **縮退**: カーネル監査を使えない環境では補助レコードだけが残る（syscall は残らない）。検出と表示は #2027（7.1）
- **複数スレッド・rootless での配送（#2236 で実装）**: supervisor は監視の時点で複数スレッドのため `FileAuditSink` の隔離（fork）が使えず、rootless では代替のカーネル監査送信（`CAP_AUDIT_WRITE` が要る）も失敗する。そこで `ControlAuditRelay` が `ExitSignal` の固定長の枠（タグ 0x82。signal 1 バイトと target_pid 4 バイト。復号は長さの厳密一致と値の範囲検査で、壊れた枠は記録にしない）も運ぶようにし、supervisor の入口が単一スレッドの間に作った relay を `ProductionLauncherBuilder::exit_audit_sink` で launcher の**回収点だけ**の記録先に渡す。launch の時点の記録（監査網羅の縮退・pre-pivot の違反）は単一スレッドで出るため従来どおり `FileAuditSink` のままにする（relay は理由つきの `Mount` 等を運べず、sink 全体を差し替えると退行するため）。start の検証（bind・sysfs の拒否）の記録先は #2481 で別に扱う（次の項目）。回収点は `AtomicBool` で 1 回だけ記録し、relay の待ちは `RECORD_WAIT_LIMIT` までで、応答が無ければ helper を SIGKILL して以後は `Unavailable`（REPAIR-5。終了状態の返却は変えない）
- **start の bind・sysfs の拒否の配送（#2481 で実装）**: `claim_start` の検証は作業スレッド `supervisor-start` で走り、入口スレッドが待つ間はプロセスが複数スレッドになる。このため launcher の `audit_sink`（`FileAuditSink`）は主経路を試せず、rootless では代替経路も失敗して mount 層の拒否が `@audit.log` に残らなかった（`claim_start` は記録の結果を捨てる）。そこで `ControlAuditRelay` が理由なしの `Mount` の固定の枠（タグ 0x83。path_present 1・path_len 2・original_len 8 の後にパス本体を生バイトで運ぶ。復号は長さの厳密一致・保持長 4096 以下・`AuditPath` の切り詰めの整合を検査し、矛盾する枠は記録にしない。helper は本体を確保する前に長さを上限と照合する）を運ぶようにし、supervisor の入口が `ProductionLauncherBuilder::rejection_audit_sink` で start の検証の拒否だけの記録先に relay を渡す。relay が記録できなかったときは、記録先を包む `ObservedRejectionSink` が固定語彙の構造化ログ（`rejection_audit_record_failed`・エラーコード）を 1 行出し、拒否の結果は変えない。結合試験は `crates/supervisor/tests/start_bind_audit_relay.rs`
- **start の rootfs の固定の違反の配送（#2623 で実装）**: `RootfsDir::pin` が検証後の差し替え（symlink・非ディレクトリ・不在）を拒否したとき、`build_spec` が `RootfsPinError::violation` の理由（`path_symlink_or_not_directory`・`path_missing`）を launcher の `rejection_audit_sink` へ層 `mount`・パスなし・コンテナ ID つきで 1 件記録する（違反を伴わない失敗は記録しない。記録の成否で拒否は変えない）。relay は理由つきの `Mount` の枠（タグ 0x85。理由の添字 1 バイトに `MountHeader` とパス本体が続く）を運び、理由は閉じた表（`MOUNT_REASONS`）の添字だけで、復号側は表の静的トークンから `AuditReason` を作る（表に無い理由は `InvalidArgument`、範囲外の添字は記録にしない）。結合試験は `crates/supervisor/tests/start_rootfs_pin_audit_relay.rs`（作業スレッドから start の前半を実行し、`@audit.log` を要求ごとに 1 行照合。overlay の層の配置の拒否も通す）
- **`AuditEvent` の種類ごとの relay の扱い（#2481）**: relay で運ぶのは下表の「運ぶ」だけで、運ばない種類は `InvalidArgument` で失敗が見える（黙って捨てない）。運ばない種類は、記録するのが単一スレッドの段か別プロセスのため、`FileAuditSink` で足りる。`audit_sink` を丸ごと relay へ差し替えない（差し替えると理由つきの `Mount` や縮退の記録が `InvalidArgument` で落ちて退行する）

  | 種類 | relay | 記録する段・スレッドの状況 | 使う sink |
  | ---- | ----- | -------------------------- | --------- |
  | `ControlPeer` | 運ぶ | 制御チャネルのサーバスレッド（複数スレッド） | relay |
  | `Seccomp` | 運ぶ | seccomp ハブのスレッド（複数スレッド） | relay |
  | `ExitSignal` | 運ぶ | launcher の回収点（監視スレッド。複数スレッド） | relay（`exit_audit_sink`） |
  | `Mount`（理由なし） | 運ぶ | start の bind・sysfs の拒否（作業スレッド。複数スレッド） | relay（`rejection_audit_sink`） |
  | `Mount`（閉じた表の理由つき。rootfs の固定の 2 理由） | 運ぶ（#2623。理由は表の添字で運び、復号側が表の静的トークンへ戻す） | start の作業スレッド（`rejection_audit_sink`） | relay |
  | `Mount`（それ以外の理由つき） | 運ばない（理由の静的トークンは開いた語彙で、復号側で閉じた表へ戻せない） | launch・create・exec の拒否（単一スレッド） | `FileAuditSink` |
  | `PluginTrust`（理由 `cdi_hook_untrusted` のみ） | 運ぶ（#5573。理由は 1 つなので添字を持たない） | start の CDI の hook の検査（複数スレッド） | relay（`rejection_audit_sink`） |
  | `Landlock`・`PluginTrust`（それ以外）・`ExecTarget`・`Entrypoint` | 運ばない | 単一スレッドの段（launch の pre-pivot・exec の親・plugin 検証） | `FileAuditSink` またはカーネル監査 |
  | `AuditCoverageDegraded` | 運ばない | launcher の launch（入口スレッド。単一スレッド）。`start_entry_audit_record_failed.rs` が照合済み。restart の再 launch は supervisor が常駐スレッドを止めて監視スレッドで直接呼ぶ（#2043。止められなければ launch しない） | `FileAuditSink`（`audit_sink`） |

- **supervisor の exec コマンド（#2236 で実装）**: exec worker が回収したコマンドの終了状態を pipe の 1 行で返す際に、コマンドの PID も載せる（`ExecOutcome::command_pid`。worker は `pid_for_children` だけをコンテナの PID namespace へ移すため、worker・親と同じ PID namespace の値）。親（単一スレッドの exec 専用プロセス）が、コマンドが SIGSYS で終了した（`Signaled(31)`）ときだけ層 `exit_signal` を 1 件記録し、結果は `AuditedOutcome::exit_audit` で返す（違反の記録の `audit` とは別の欄）
- **残余（未実装。REPAIR-3）: PID 1 以外の子孫と、exec コマンドの子孫の SIGSYS 終了は親から観測できない**。コンテナ内の子孫は同じ PID namespace の中の親が回収し、孤児は namespace 内の init（PID 1）に再親付けされる（`find_new_reaper` は同じ namespace の中で探すため、外にいる supervisor の child subreaper には届かない）。承認済みの最小権限集合（`privilege-separation.md`）の範囲で、取りこぼしなく、かつそのコンテナに帰属させて親が得る手段は無い。候補ごとの調査は下の「子孫の SIGSYS 終了の観測経路（#4720）」（#2237 の D3 A。2026-12-02）。この範囲の正の記録はカーネルの `AUDIT_SECCOMP` が担う（読み手は置かない〔#2237 の D1 A〕。外部の auditd 等が読む）。spec の受け入れ範囲は見直さない（D2 A）
- **読み手と `CAP_AUDIT_READ` の判断材料**: 記録されない条件・rootless・選択肢 A/B は `audit-seccomp-reader.md`（#2237。2026-11-13 決定: D1 A・D2 A）。上の「カーネルソースでの確認は未実施」は同書 2 章で確認済み（v6.12）
- **実機試験**: `crates/core/tests/seccomp_kill_audit.rs`（`--ignored`。root と auditd が前提。`AGENTS.md` 参照）

- **ESC-06 を `Required` にできない理由と再評価の条件**（#2237 の D1 A・D2 A。2026-11-13・#2486。詳細は `audit-seccomp-reader.md` 4 章）: (1) プロセス内に読み手を置かないため `AUDIT_SECCOMP` を回収できない、(2) 補助の `exit_signal` は syscall を持たず seccomp 由来と断定できず、試験の入口では作られない、(3) 子孫と exec の子孫の SIGSYS 終了は親から観測できない（#4720）。再評価は、D1 を B に変える、opt-in のカーネル監査の段（D2 C）を採る、spec の ESC-06・SEC-4 の受け入れ範囲を見直す、のいずれかのとき。**残余（REPAIR-3）**: spec は ESC-06 の監査記録を要求したままで、試験は合否に使っていない。この差を達成とは読まない

#### 子孫の SIGSYS 終了の観測経路（#4720。SEC-4・ESC-06）

PID 1 以外の子孫と exec コマンドの子孫の SIGSYS 終了を、`CAP_AUDIT_READ` を付与せず（#2237 の D1 A。最小権限集合は変えない）親から観測できるかを候補ごとに調べた（2026-12-02）。判定の基準は既存の補助記録と同じく、**取りこぼしなく（「確実に」）、かつそのコンテナのプロセスだと帰属できること**である。どの候補でも syscall・arch は得られず、得られた記録もコンテナ内の `kill(SIGSYS)` と区別できない（補助記録の契約は変えない。REPAIR-3）。

| 候補 | 観測できるもの | 観測できないもの | 権限の増減 | 複数スレッドの supervisor との整合 | 判定 |
| ---- | -------------- | ---------------- | ---------- | ---------------------------------- | ---- |
| (1) supervisor・exec worker の child subreaper | 自分の子（コンテナの init・exec コマンド）の終了状態。実装済み（9.1 の `exit_signal`） | 子孫の終了。孤児は同じ PID namespace の init へ再親付けされ、外の subreaper には届かない | なし | 実装済み（relay の 0x82 の枠と exec 専用プロセスの記録） | 子孫には届かない |
| (2) PID namespace の init（コンテナの init） | なし（init はワークロードのプログラムで、本リポのコードではない） | 子孫の終了状態は init か子孫自身の親が回収し、本リポへ渡らない | なし | — | 届かない |
| (3) pod の pid `POD` の pod-init（#4815） | pod の PID namespace で pod-init へ再親付けされた孤児の終了状態（pod-init は本リポのコードで、回収点を持つ） | 親が生きているうちに親に回収された子孫（通常の場合）。pid `CONTAINER` のコンテナ・CLI 経路のコンテナ・exec の子孫は対象外 | なし。ただし pod-init は capability なし・単一スレッドで、記録先への経路を持たない | 新しい経路（pod-init から plugin-cri への枠）が要る | 孤児だけで閉じない |
| (4) cgroup v2 の `cgroup.events`・`memory.events`・`pids.events` | `cgroup.events` は `populated`・`frozen`、`memory.events` は low・high・max・oom・oom_kill・oom_group_kill の件数、`pids.events` は上限到達の件数 | プロセスごとの終了シグナル・pid | なし（委譲 cgroup の読み取りで足りる） | 読むだけで整合する | 終了シグナルを出さない |
| (5) pidfd（Linux 6.12） | `pidfd_open` は権限検査なしで開け、poll で終了したことは分かる | 終了状態。`waitid(P_PIDFD)` は自分の子と ptrace の対象しか待てない | なし | 整合する | 終了状態が得られない |
| (6) pidfd の `PIDFD_INFO_EXIT`（Linux 6.15 以上） | `exit_code`（シグナルを含む）と終了時の cgroup ID（帰属に使える） | pidfd を開く前に回収されたプロセスの終了状態。短命なプロセス（fork 後すぐ終了し親が回収）を取りこぼす。新しいプロセスを見つける手段も別に要る（`cgroup.procs` の走査は間に合わない） | なし。ただし下限のカーネルが 6.15 に上がる | 整合する（読む専用のスレッド） | 取りこぼしがあり「確実に」を満たせない |
| (7) proc connector の exit イベント | ホスト全体のプロセスの終了（`exit_code`・`exit_signal`・初期 PID namespace の pid・tgid・親の pid） | 送信の失敗・受信バッファの溢れで落ちたイベント。コンテナへの帰属（イベントに cgroup が無い。fork のイベントで系譜を追うと、落ちた分で系譜が切れ、pid の再利用でホストの別プロセスを取り違える） | Linux 6.6 以上は capability 不要（6.5 以前は初期 user namespace の `CAP_NET_ADMIN`）。購読は初期 user namespace かつ初期 PID namespace のプロセスだけで、入れ子のコンテナ内では使えない | 専用の受信スレッドと relay で運べるが、記録の pid の意味（回収側の PID namespace）が変わり型の契約の変更が要る | 取りこぼしと取り違えがあり満たせない |
| (8) コアダンプ（`core_pattern` のパイプ） | `KILL_PROCESS` はコアダンプを伴う SIGSYS で終わるため、パイプの受け手はシグナルと pid を受け取れる | 受け手の設定が無い・コアダンプが起きない条件の場合 | `core_pattern` はホスト全体で 1 つの sysctl で、書き換えはホストの設定の変更（ランタイムはホストの設定を変えない） | — | 採らない（ホストの設定の変更） |
| (9) ptrace（`PTRACE_O_TRACEFORK` 等で全子孫に付く） | 全子孫の終了 | — | rootful では対象の uid が違うため `CAP_SYS_PTRACE` が要る（最小集合に無く、`security.md` の既定拒否の対象）。rootless の可否は未確認 | tracer はスレッド単位で、専用のスレッドが要る | 採らない（権限と、ワークロードのデバッガ・strace を壊す） |

根拠（カーネルの原文。行番号ではなく関数名で示す。tag と、tag が指す commit を併記する）:

- Linux v6.12（commit `adc218676eef25575469234709c2d87185ca223a`）
  - (1)(2): `kernel/exit.c` の `find_new_reaper` は、`has_child_subreaper` のとき `real_parent` を `task_pid(reaper)->level == ns_level` の間だけ遡り、外れたら `child_reaper`（その PID namespace の init）を返す。exec コマンドは exec worker の `pid_for_children` でコンテナの PID namespace に作られるため、コマンドが先に終わると、その子は worker ではなくコンテナの init へ再親付けされる。`kernel/fork.c` の `copy_process` は `has_child_subreaper` を親から継ぐが、namespace の境界を越えない点は変わらない
  - (4): `kernel/cgroup/cgroup.c` の `cgroup_events_show` は `populated` と `frozen` だけを出す。`mm/memcontrol.c` の `__memory_events_show`、`kernel/cgroup/pids.c` の `pids_events_show` もプロセスの終了状態を持たない
  - (5): `kernel/pid.c` の `pidfd_open` は `find_get_pid` の後に権限検査をしない。`kernel/exit.c` の `kernel_waitid` は `P_PIDFD` を `PIDTYPE_PID` の待ちに変えるだけで、待つ対象は `do_wait_thread`（`tsk->children`）と `ptrace_do_wait`（`tsk->ptraced`）に限られる
  - (7): `drivers/connector/cn_proc.c` の `proc_exit_connector` は `exit_code`・`exit_signal`・pid・tgid・親の pid・tgid を載せ、cgroup は載せない。呼ぶ位置は `do_exit` の `cgroup_exit` と `exit_notify` の後。`cn_proc_mcast_ctl` は `current_user_ns() != &init_user_ns` か初期 PID namespace でない要求を無視し、capability は見ない。`drivers/connector/connector.c` の `cn_bind` は `CN_IDX_PROC` の購読を `CAP_NET_ADMIN` なしで許し、受信用の socket は `netlink_kernel_create(&init_net, ...)` の 1 つだけ。`send_msg` は `GFP_NOWAIT` で送り、失敗したら送らない（同関数のコメント）。`net/netlink/af_netlink.c` の `netlink_broadcast_deliver` は受信バッファを超えると配送せず、`netlink_overrun` が `ENOBUFS` を立てて `sk_drops` を数える
  - (8): `kernel/seccomp.c` の `__seccomp_filter` の `SECCOMP_RET_KILL_PROCESS` は `force_sig_seccomp(this_syscall, data, true)`（コアダンプを伴う SIGSYS）を呼ぶ。`fs/coredump.c` の `core_pattern` は 1 つの静的配列で、sysctl `kernel.core_pattern`（mode 0644）から書く
  - (9): `kernel/ptrace.c` の `__ptrace_may_access` は uid・gid が一致しなければ `ptrace_has_cap`（対象の user namespace の `CAP_SYS_PTRACE`）を要る。`ptrace_attach` は既に tracer が居る対象を `EPERM` で拒否する（1 つのプロセスに tracer は 1 つ）
- Linux v6.6（commit `ffc253263a1375a65fa6c9f62a893e9767fbebfa`）と v6.5（commit `2dde18cd1d8fac735875f2e4987f11817cc0bc2c`）
  - (7): v6.5 の `cn_proc_mcast_ctl` は `__netlink_ns_capable(nsp, &init_user_ns, CAP_NET_ADMIN)` を要る。v6.6 で `connector.c` に `cn_bind` が入り、`CN_IDX_PROC` は非特権で購読できるようになった。以前の本節の「proc connector は `CAP_NET_ADMIN`」は v6.5 以前の記述で、v6.6 以降には当たらない（本調査で訂正）
- Linux v6.15（commit `0ff41df1cb268fc69e703a08a57ee14ae967d0ca`）
  - (6): `include/uapi/linux/pidfd.h` に `PIDFD_INFO_EXIT`・`PIDFD_GET_INFO`・`exit_code`・`cgroupid` がある（v6.12 の同ファイルには無い）。`fs/pidfs.c` の `pidfs_exit` は、`task_pid(tsk)->stashed` に dentry がある（既に誰かが pidfd を開いている）ときだけ `exit_code` と cgroup ID を残す。呼ぶ位置は `kernel/exit.c` の `release_task`（回収の時点）。`pidfd_info` は呼び出し元の PID namespace の階層に居ない pid を `ESRCH` で拒否する

**結論**: 実装 issue は起票しない。最小権限集合を変える提案は無く、承認事項は無い。(6)・(7) は capability を足さずに子孫の終了シグナルの一部を観測できるが、(6) は短命なプロセスを、(7) は落ちたイベントを取りこぼし、(7) はホストの別プロセスを取り違えうる。取り違えは補助記録に偽の行を足すため、取りこぼしより悪い。(3) は pod の孤児だけを扱い、残りを閉じない。この範囲は「観測できない残余」として残し、正の記録はカーネルの `AUDIT_SECCOMP`（外部の読み手）に任せる。ESC-06 は D2 A のとおり `Deferred` のまま変えない。

**観測できない残余（REPAIR-3。実装済みを装わない）**: PID 1 以外の子孫と exec コマンドの子孫が SIGSYS で終了しても、本リポのプロセスは補助の `exit_signal` を記録しない。記録が無いことは「SIGSYS 終了が無かった」ことを意味しない。

**再評価の条件**（どれか 1 つで見直す）:

- 本リポの対象カーネルの下限が 6.15 以上になり、かつ取りこぼしを閉じる手段が得られたとき。例: 子孫の作成と同時に親へ pidfd 相当を渡す仕組みや、cgroup 単位で子孫の終了状態を通知する仕組みがカーネルに入ったとき（どちらも v6.15 の原文には無い）
- proc connector の exit イベントに cgroup ID が載り、送信の失敗と受信の溢れを受け手が検出して縮退として記録できるとき（`ENOBUFS` は溢れたことだけを伝え、何を落としたかは伝えない）
- 補助記録に、取りこぼしを許す best-effort の層を足すことをオーナーが認めたとき（(3)・(6)・(7) が候補。取り違えを避ける帰属の手段が前提）
- #2237 の D1 を B に変える（プロセス内に `AUDIT_SECCOMP` の読み手を置く）、または opt-in のカーネル監査の段（D2 C）を採るとき。この場合は子孫も `AUDIT_SECCOMP` の側で記録される（`audit-seccomp-reader.md` 4 章）
- spec の ESC-06・SEC-4 の受け入れ範囲を見直すとき

### 9.2 保証範囲（ワークロードの追加フィルタ。#2404 の指摘）

- 既定フィルタは Docker / OCI 互換のため `seccomp(2)` と `prctl(PR_SET_SECCOMP)` を許可する（`NO_NEW_PRIVS` は設定済みで、特権なしで追加フィルタを載せられる）。カーネルは複数フィルタの結果を `KILL` > `TRAP` > `ERRNO` > `USER_NOTIF` > `TRACE` > `LOG` > `ALLOW` の優先順位で採るため、ワークロードが自分で `kcmp` 等に `ERRNO` を返すフィルタを載せると、`USER_NOTIF` の通知は出ず supervisor の記録も残らない
- **契約**: 本経路（SEC-4）が記録するのは、ランタイムが載せた最終フィルタが `USER_NOTIF` で拒否した syscall だけである。ワークロード自身が追加した制限による拒否は分離違反ではなく、ランタイムの監査対象に含めない。いずれにせよ拒否は保たれ（許可に倒れない）、失われるのは記録だけ
- **未採用の案**: `seccomp` / `prctl(PR_SET_SECCOMP)` の一律禁止、または両方を `USER_NOTIF` にして追加フィルタの導入を監査する案。前者は Chrome のサンドボックスや systemd 系など追加フィルタを使う正規のワークロードを壊し、Docker 既定との互換を大きく変える。後者は通知側がフィルタ本体のポインタを読む TOCTOU を避けられない。どちらもオーナー判断が要るため実装していない

### 9.3 案 7（#2028）の結果と残余

| ケース | 層 | 本番の配送経路 | 照合する証拠 | 段 |
| ------ | -- | -------------- | ------------ | -- |
| ESC-03 | seccomp（ERRNO 側） | `UserNotif` 版の filter ＋ `NEW_LISTENER` → `SCM_RIGHTS` の受け渡し（本番と同じ検証）→ 応答者が `record_seccomp_denial_for` → `ControlAuditRelay` → `FileAuditSink` → `@audit.log` | seccomp 層の行がちょうど 1 行（`mount` の syscall 番号・arch・攻撃した子の pid・コンテナ ID） | 既定の `--ignored` の段（root 不要）。応答者は試験側の応答ループで、本番の `SeccompNotifyHub` をコンテナ経由で通す同じ攻撃の照合は `supervisor_bin_real` のシナリオ E（実機前提・人間が実行。作成時は未実行。#2482） |
| ESC-08（bind の元） | mount | `create` → `start` → `validate_bind_mounts` → `audit_bind_mount_error` → `ProcessLauncher::rejection_audit_sink` → `FileAuditSink` → `@audit.log` | mount 層の行が要求ごとに 1 行（元が rootfs・bundle・状態ルートの計 3 行・コンテナ ID）。`start` は `InvalidArgument` で拒否され launcher に到達せず、状態は Created のまま | 既定の `--ignored` の段 |
| ESC-08（start の TOCTOU の destination） | mount | `create` → `config.json` の destination 書き換え → `start` → `build_spec` → `validate_bundle_audited` → `audit_mount_config_error` → `ProcessLauncher::rejection_audit_sink` → `FileAuditSink` → `@audit.log` | mount 層の行が要求ごとに 1 行（遡り・`/`・相対 `..` の計 3 行・コンテナ ID）。`start` は `InvalidArgument` で拒否され launcher に到達せず、状態は Created のまま（#2641） | 既定の `--ignored` の段 |
| ESC-01・07（landlock 帰属）・10 | landlock | カーネル監査 `AUDIT_LANDLOCK_ACCESS`（ABI 7。core は `LOG_SAME_EXEC_OFF` を渡さない） | `/var/log/audit/audit.log` のケース開始後の追記で、`blockers=` の要素（`fs.write_file` / `fs.read_file` / `fs.make_reg`）が完全一致し、同じイベント連番の `SYSCALL` の `pid` が攻撃した子のホスト pid で、時刻が開始以降 | opt-in の段（root か audit ログの読み取り権限・auditd・ABI 7） |

試験の側が書く部分は 2 つだけである。(1) ESC-03 の応答ループ（core の公開 API だけで組む。supervisor の `SeccompNotifyHub` の試験ではなく、それは `crates/supervisor/tests/seccomp_notify_audit.rs`。また hub をコンテナ経由で通す照合は `crates/supervisor/tests/supervisor_bin_real.rs` のシナリオ E〔#2482〕）。(2) ESC-08 の launcher（`rejection_audit_sink` を返すだけの最小実装。本番の `ProductionLauncher` は構築にホストの前提〔cgroup 等〕を要するため使わず、sink の転送は `launcher.rs` の単体試験が担う）。子の記録（pipe）の `audit=` 行は拒否する。

**残余（REPAIR-3。実装済みを装わない）**:

- **ESC-06（`KILL_PROCESS` の 3 件）は `Deferred`**: `USER_NOTIF` に載らず、補助の `exit_signal` は本番 launcher の回収点が出して試験の入口（`spawn_container_probe`）では作られず、正の記録はカーネルの `AUDIT_SECCOMP`（読み手は置かない。#2237）。#2237 の D1 A・D2 A で `Deferred` のまま確定した（9.1）。#2236 の側は、複数スレッド・rootless での `exit_signal` の配送と exec コマンドの記録を実装した（9.1。実機の照合は `production_launcher` のシナリオ Q〔#1621 で人間が実行〕）。子孫の SIGSYS 終了は親から観測できず未達のまま（#4720）
- **`create` のパース時の destination 拒否（遡り・`/`・相対 `..`）は、CLI の create だけ本番で監査される（#2480）**: `create_audited` / `create_with_image_audited` が `audit_mount_config_error` を通し、`FileAuditSink`（`<状態ルート>/@audit.log`）へ mount 層で 1 件記録する（`esc-08-config-destination` と、start の TOCTOU の `esc-08-start-destination-rewrite`〔#2641〕は `Required` で 3 行を照合。結合試験は `tests/create_mount_audit_delivery.rs`・`crates/cli/tests/binary_entry.rs`）。plugin-cri の `CoreLifecycleRuntime::create` と start の TOCTOU 再検証（create 後に書き換えられた destination の拒否）も #2594 で配線した。新しい中継は作らず、既存の `ControlAuditRelay` が理由なし・`path` なしの `Mount` を運ぶ（plugin-cri は `main.rs` が単一スレッドの間に作った relay を create の記録先として共有する。tokio のマルチスレッドでは `FileAuditSink` の fork 隔離が使えず、rootless では `SinkFailed` になるため）。start は手順 5 の `load_resource_limits_audited` と手順 8 の `build_spec` が supervisor の `rejection_audit` へ記録し、手順 5 で拒否されれば手順 8 へ進まないので 1 回の start で高々 1 件。CLI と plugin-cri の start は同じ supervisor を通るため両方に効く。残余（REPAIR-3）: 非 Linux は記録先が無い（#2430 の判断待ち）。plugin-cri の bin から実 supervisor を通した照合は実機前提（#850・#2062・#1621）で未実施で、本番の `prepare_cgroup` の結線はソース構造の単体試験で固定している
- **supervisor の `start` 経由の bind の元の拒否の監査は、結合試験までを照合済み（#2481）**: supervisor は launcher の launch の時点の監査 sink に `FileAuditSink`（`build_audit_sink`）を渡し、start の検証の拒否の記録先（`rejection_audit_sink`）・回収点の `exit_signal` 専用の記録先（`exit_audit_sink`）・seccomp ハブ・制御チャネルには `ControlAuditRelay` を渡す。`crates/supervisor/tests/start_bind_audit_relay.rs` が、公開の `run_start`（作業スレッドで `claim_start`）から relay 経由で `@audit.log` に mount 層 3 行が届くことを照合する（relay を使わず `FileAuditSink` のままだと 0 行になることも確認済み）。残余: 本番の `ProductionStartDeps::build_launcher` の結線は core の単体試験とソース構造の試験で固定しており、本番 bin から実コンテナまでの通し（委譲 cgroup 等の実機前提。人間担当の #1621 の範囲）での照合は未実施
- カーネル監査の段の実機での実行と記録は人間担当の #206。この環境（AppArmor が非特権 user namespace を制限）では、分離を要するケースを含め実機部は実行できていない

### 9.4 exec 経路の応答者（#2544。SEC-4・SUP-6・REPAIR-5）

exec で起動したコマンドの ERRNO 側 43 件の拒否を記録先へ届けるため、exec の filter を `USER_NOTIF` で載せる。通知に誰が応答するかを次の 2 案から選んだ（なお #2524 は同じスコープの起票で、本 issue が実装した）。

| 案 | 内容 | 判断 |
| -- | ---- | ---- |
| A | supervisor の `SeccompNotifyHub` へ exec の listener を 2 段目の `SCM_RIGHTS` で転送する | **後続**。ハブは供給元を 1 本しか持たず（`attach_with` が先頭で `quiesce()` して直前の監視を畳む）、複数 listener の同時監視への再設計が要る。supervisor から exec 専用プロセスへの経路が本番に無い（`run_command_with_pidfd` の本番の呼び出し元〔healthcheck #2441・CLI の exec #2626〕が未配線）。転送先の UDS の所有者・peer credential 検証の設計も要る |
| B | exec の親に per-exec の `SeccompNotifyHub` を持たせ、記録先に単一スレッドのうちに fork した `ControlAuditRelay` を渡す | 不採用。`ControlAuditRelay::spawn` は具体型 `FileAuditSink` を取り `&dyn AuditSink` と噛み合わない。exec ごとに helper を fork する。ハブのスレッド 2 本を `audit_worker_result`（`Threads: 1` 必須）より前に必ず畳む生存期間管理が要り、畳めなければ rootless で記録に失敗する |
| **C（採用）** | exec の親が単一スレッドで、worker の終了待ちと listener の待ちを交互に回して同期に応答する | exec の親は fork と `FileAuditSink` の主経路の 2 か所で `Threads: 1` を要するため、スレッドを作らずに済む。期限つきの記録 API（`AuditSink::record_until`）が既にあり、`FileAuditSink` は主経路・代替経路・失敗通知の全段を絶対期限で切る。exec の既存の監査（`exec_target`・`entrypoint`・`exit_signal`）も「worker の結果を受けた親」が同じ `audit` に記録しており、listener の寿命（exec の寿命）とも一致する |

**fail-closed の 2 段**: (1) fork 前: 本番の `ListenerPolicy::Respond` は応答者の構成を値で持ち、filter の届け方（`UserNotif`）もそこから決まる。 (2) 稼働中: `wait` / `receive` の失敗、応答の送信不能（上限つき再送の後）では listener を即座に drop してカーネルに `ENOSYS` で解かせる。worker の回収は通常どおり続け、`ExecOutcome::seccomp_audit` に `Lost` と集計を載せる（start 経路の「起動後の喪失で停止しない」と揃える）。受け渡し自体の失敗は #2385 の fail-closed のまま（worker を止めて回収し exec を拒否）。期限（REPAIR-5）: 記録は応答期限（既定 1 秒・最大 5 秒）で打ち切って必ず応答し、ループは反復ごとに worker の終了と exec の全体期限を確認する。

**残余（REPAIR-3。実装済みを装わない）**:

- ハブは期限超過で応答した後も recorder が記録を続ける（`late`）が、この応答者は応答期限で記録を打ち切る（`unrecorded`）。「記録 → 応答」の順序は保つ。後追いの記録をしない判断は下の「#2632 の判断」
- 通知は直列に処理するため、記録先が詰まると 1 件ごとに最大で応答期限だけ後続の通知が待つ。待ちの上限は下の「#2632 の判断」の具体値。なお洪水のトークンバケット（20 件/秒・バースト 64）は詰まりの上限にならない（詰まると 1 件が約 1 秒かかる間に 20 トークンが補充され、バケットは尽きず間引きは起きない。間引きは記録先が速いのに通知が毎秒 20 件を超えて届くときの歯止め）
- 期限の保証は `audit` が `record_until` を期限どおりに実装することに依存する（trait の既定実装は期限切れでなければ `record` に委ねる）。`run_command_with_pidfd` の `audit` の契約に反映した
- コマンドが終了した後も残る子孫（exec の子 cgroup は worker の回収後に削除される）が拒否された syscall を発行しても、listener が閉じた後は `ENOSYS` になる（`EPERM` ではない。許可には倒れない）
- 本番の呼び出し元は配線済み（下の表）。root を要する `crates/supervisor/tests/exec.rs` の実行は人間担当（#1621）
- pid の変換は start と同じ（通知の pid は親の PID namespace の TID、`/proc/<tid>/status` の `NSpid` 末尾がコンテナ内の pid。worker は `pid_for_children` だけをコンテナの PID namespace へ移す）。ワークロードが自分で追加した filter による拒否は記録対象外（9.2 と同じ契約）。`KILL_PROCESS` の 3 件は従来どおり（9.1・9.3）

**#2632 の判断（Agent の記録した判断。オーナー承認を経たものではない。SEC-4・SUP-6・REPAIR-5）**:

1. **案 C のまま残す（案 A へ移らない）**。本番の呼び出し元は次の 3 つで、いずれも単一スレッドの専用プロセスで全体期限を持ち、listener の寿命と exec の寿命が一致する。exec の既存の監査（`exec_target`・`entrypoint`・`exit_signal`）と同じ `audit` に同じプロセスから記録できる。案 A は、ハブの供給元の複数化（`attach_with` の `quiesce()` の再設計）、CLI から supervisor へ listener fd を渡す新しい `SCM_RIGHTS` 経路（peer credential・fd 種別の検証、start 経路の記録先との取り違え防止）、exec の監査が start 経路のハブの詰まりに巻き込まれる点を増やす一方、得られるのは `late` の後追いと直列の待ちの解消だけで、後者 2 つは下の 2・3 の上限と観測で扱える。分離と信頼境界の面を広げる割に合わない。再評価の条件: 本番で `seccomp_audit_unrecorded` や直列の待ちが問題として観測されたとき、ハブが別の理由で複数の供給元に対応したとき、exec の親が単一スレッドである必要（`fork_single_threaded`・`FileAuditSink` の主経路の `Threads: 1`）が無くなったとき。

   | 呼び出し元 | 全体期限 | fd 2 の集計行の行き先 |
   | ---------- | -------- | --------------------- |
   | CLI の exec（`crates/cli/src/commands/exec.rs`。#2626） | `--timeout` | 利用者の fd 2。AF_UNIX socket でなければ書かれない（`NotUnixSocket`）。`ExecOutcome::seccomp_audit` は読まない |
   | healthcheck の helper（`healthcheck/exec_helper.rs`。#2441） | healthcheck の timeout | helper の結果 fd。supervisor の `exec_probe` が `{"` で始まる行を診断行として stderr sink へ転送する（件数・長さに上限。超過は捨てる）。`seccomp_audit` は読まない |
   | CRI の stream-exec helper（`stream_exec/helper.rs`。#3760） | `--timeout-ms` | plugin-cri の diagnostics が seccomp の集計行を `Ignored` として数えるだけで転送しない（`cri6_4233_seccomp_report_line_is_ignored`）。`primary` は `seccomp_audit_unrecorded` の `isolation_fork_again` だけを受け、ほかは解釈できない行にする（`sec4_5733_primary_is_accepted_only_on_unrecorded_with_the_known_value`）。`seccomp_audit` は読まない |

2. **打ち切った記録（`unrecorded`）の後追いはしない**。単一スレッドの親は打ち切った `record_until` を続けられず、応答の後に再試行すると、打ち切った記録が実は書けていた場合に二重に記録して「1 拒否 1 件」を破り、exec の親の寿命も延びる。打ち切った分は `unrecorded` として数え、`ExecOutcome::seccomp_audit.counts` と固定語彙の構造化ログ `seccomp_audit_unrecorded` で観測する。照合する試験: `seccomp_notify::tests::repair5_2544_stuck_sink_is_answered_at_the_response_deadline`（`counts.unrecorded == 1`）、`crates/supervisor/tests/exec_seccomp_listener.rs` のシナリオ `stuck_sink_is_answered_at_the_response_deadline`（実カーネルで `ExecOutcome::seccomp_audit.counts.unrecorded == 1`・`recorded == 0`・`responder == Served`）、`sec4_2544_report_lines_are_fixed_vocabulary_without_newlines`（行の語彙）、`exec::tests::sec4_2632_exec_responder_report_reaches_fd2_as_unrecorded_line`（`respond_and_collect` が使う出力関数が、副原因なしの `{"component":"supervisor","event":"seccomp_audit_unrecorded","count":2}` と、副原因つきの `{"component":"supervisor","event":"seccomp_audit_unrecorded","count":1,"primary":"isolation_fork_again"}` を別の行で出力先へ届け、0 件では何も書かない）。プロセス数の上限で記録できなかった件数は `counts.unrecorded_fork_again`（`unrecorded` の内数）にも残る（#5733。実カーネルと実際の fd 2 での照合は `exec_seccomp_listener` の `fork_again_is_reported_on_its_own_line`）。**本番の観測の出口は弱い（残余）**: 上の表のとおり、どの呼び出し元も `seccomp_audit` を読まず、行は fd 2 が AF_UNIX socket のときだけ届く（CLI は端末だと届かない。plugin-cri は数えるだけ）。出口の整備は本 issue の範囲外。

3. **直列の待ちの上限**: 記録先が詰まったとき、キューの k 件目（1 始まり）の通知が応答されるまでの待ちは、`k × 応答期限`（既定 1 秒なら k 秒、最大 5 秒なら 5k 秒）に pid 変換（`/proc/<tid>/status` を最大 64 KiB 読む）と応答の ioctl（再送は最大 3 回で間に待ちなし）の時間を足した値以下。全体は exec の全体期限 T で頭打ちで、T に達したら `DeadlineReached` で戻り、listener を閉じて残りの通知はカーネルが `ENOSYS` で解く（許可に倒れない）。1 件の記録の期限は `min(応答期限, T)`。方式（サーキットブレーカーで詰まりを検出して記録を飛ばす等）は監査の完全性（SEC-4）を落とす変更になるため入れない。再評価の条件は上の 1 と同じ。照合する試験: `repair5_2632_record_deadline_is_the_response_deadline_clamped_to_the_overall_deadline`（記録の期限）、`repair5_2632_serial_wait_with_a_stuck_sink_is_bounded_by_position_times_the_response_deadline`（応答 4 件が `k × 50ms` 以上 `+ 500ms` 未満、`unrecorded == 4`・`suppressed == 0`）、`repair5_2632_overall_deadline_caps_the_serial_wait`（応答期限 100ms・全体期限 250ms・通知 10 件で `DeadlineReached`、応答は 3 件）。`ENOSYS` になる実カーネルの照合は `exec_seccomp_listener` の `missing_responder_fails_closed`。

## 10. セキュリティ上の論点

- USER_NOTIF の応答に `SECCOMP_USER_NOTIF_FLAG_CONTINUE` を使わない。通知の cookie を `NOTIF_ID_VALID` で検証し、`pid` の PID namespace を変換する
- listener の応答には期限を設ける（REPAIR-5）。listener 不在でも拒否が維持される（`ENOSYS`）こと
- 記録内のパスは untrusted。改行・制御文字は書き込み側（`file_writer`・カーネル監査の hex 化）のエスケープを前提にする
- 記録の件数の上限・レート制限（無制限のログによる DoS）
- プロセス内ハンドラの記録を証拠にしない。親の側で syscall を推測した記録を作らない
- カーネル監査の記録の読み取り権限と、listener fd の受け渡し（UDS）の所有者・権限の検証（PLUG-12 と同系統）
- 新規依存は不要の見込み（`sys` の薄いラッパーで足りる）。必要と判明したら承認事項として報告する

## 11. ユーザーへの確認事項と spec 側の課題

**設計の承認事項**（本リポ側）:

1. seccomp の方式の選択（4 章）と Landlock の方式の選択（5 章）
2. 100% を満たせない環境での挙動（7 章）
3. `DenyAction` と `AuditEvent` の公開 API 変更の要否（syscall 必須の制約）
4. `AuditSink` トレイトの変更の要否（現状の `record(&AuditRecord)` で足りる見込みだが未確認）

2026-10-15 にオーナーが 1〜4 を承認した（#2018）。1・2 は 4 章の組み合わせ案と 7 章の推奨を採用し、3・4 は上の方式の実装に必要な範囲で変更を認めた。

**spec 側の課題**（2026-10-15 に spec へ反映済み。fandhe-container-spec#21）:

- SEC-4 の「100% 記録」: 期待に、記録経路が利用できる環境で満たすこと、4 章の配送経路、カーネル監査を使えないホストでは記録できない拒否の種別を明示して縮退し厳格モードを opt-in で選べること（7 章）を追記した
- PoC-9 の監査ログ設計（`03-poc/security-isolation/`）: seccomp の通知に `SECCOMP_RET_TRAP` とシグナルハンドラを使う設計時点の案があった。PoC の記録として本文は残し、実装の方式（4 章）と異なる旨の追記を足した。TASK-41 の内容にも配送経路と縮退を追補した

非 Linux の記録経路（Windows の主経路の隔離・代替経路）は [audit-non-linux.md](audit-non-linux.md)（#2430。2026-11-24 に W-C・N-0 で決定）で扱う。

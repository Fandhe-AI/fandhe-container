# healthcheck の exec 専用 helper（HealthProbe の本番アダプタ）

> **位置づけ**: 採用した設計の判断記録（#2441・SUP-4・SUP-6・SEC-1・SEC-4・REPAIR-5・TASK-161 追補）。実装は `crates/supervisor/src/healthcheck/exec_{wire,helper,reaper,probe}.rs`。
> 結線（monitor / supervisor 入口への `run_periodic` と `ExecHealthProbe` の組み込み・restart での付け替え）は #2953 で実装済み（本書 12 章）。argv[0] の PATH 解決と timeout 上限は #4941 で実装した（`healthcheck-argv-timeout.md`）。

## 1. 目的と範囲

周期実行エンジン `run_periodic`（#495）と集約（#496）は実装済みだが、`HealthProbe` の本番実装が無く、コマンドは実行されなかった。本書は `HealthProbe` の本番アダプタ `ExecHealthProbe` が、exec 共通関数（`exec::run_command_with_pidfd` 系。TASK-163・SUP-6）で healthcheck コマンドを実行する方式を定める。

## 2. 方式: supervisor → reaper → helper の 3 段（`/proc/self/exe healthcheck-reaper` / `healthcheck-exec`）

- exec 共通関数は fork の直前に `Threads: 1` を強制する（`setns` が不可逆なため）。supervisor 本体は logs 捕捉スレッド等を持ち、probe は `ProbeRunner` が作る一時スレッド `healthcheck-probe` の上で呼ばれるため、本体から直接は呼べない
- probe のたびに `/proc/self/exe` を第 1 引数 `healthcheck-reaper` で exec し直した reaper を起動し、reaper が第 1 引数 `healthcheck-exec` で exec し直した helper を起動する（3 段。理由は 8 章）。前例は `netns-holder`。argv の決め方（`argv[0]` 固定・環境は空・cwd `/`）は `exec_helper::self_exe_command` で両者に共通。`main.rs` では `run_main` より前に振り分ける（`run_main` の `close_fds_from`・結果チャネルの検証は helper の契約と合わないため。特権ランチャーは `StartArgs::parse` を通った argv だけを転送するので、この分岐の入口にならない）
- 新しい `unsafe` は追加しない（`pre_exec`・`SCM_RIGHTS`・`PR_SET_PDEATHSIG` を使わない）
- reaper は fd 0〜2 を触らず、そのまま helper へ継承させる。fd 2（結果チャネルの子側）は reaper が「止める合図」の受け口としても読む（8 章）

### 却下案

| 案 | 却下理由 |
| -- | -------- |
| #2043 の quiesce 方式（常駐スレッドを止めて `Threads: 1` にする） | healthcheck は interval ごとに捕捉スレッドと並行して走る。毎回 `Threads: 1` へ落とせない。probe は一時スレッド上で呼ばれ、構造上も本体で直接呼べない |
| 常駐の zygote プロセス | 受け渡しと寿命の管理が増える |

## 3. fd の割り当て（`Stdio` だけで渡す）

| helper の fd | 中身 | 作り方 |
| --- | --- | --- |
| 0 | 起動時の pidfd の複製 | `LaunchedProcess::launch_pidfd()` の `try_clone_to_owned()` を `Stdio::from(OwnedFd)` で渡す |
| 1 | コマンドの出力（stdout・stderr を結合した 1 本）の子側 | `exec::command_output_pipe()`（mode 0222 の pipe）。親側だけ nonblocking |
| 2 | 結果行・診断行の子側 | `UnixStream::pair()`。親側は nonblocking |

- 不正な fd は fail-closed になる。core が pidfd と記録 pid を照合し、不一致を `exec_target_pidfd_mismatch` で拒否する
- fd 1 を pipe にする理由（SUP-4・SUP-6・SEC-5・#5876）: socket の fd は、コマンドが `/dev/stdout`・`/dev/stderr`・`/proc/self/fd/1` をパスで開き直すと、user namespace や uid によらず `ENXIO` になる。mode を 0222（書き込みだけ）にする理由は `crates/supervisor/src/exec/command_pipe.rs` にある
  - 読み手は止まらない: 親側を nonblocking にし、終了後の読み残しは `DRAIN_GRACE` で打ち切るので、コマンドの子孫が書き込み端を持ったまま残ってもよい。pipe の両端は別の open file description なので、`O_NONBLOCK` はコマンド側へ漏れない
  - 制限: `CAP_DAC_OVERRIDE` の効かないコマンド（root 以外と、capability を落とした root）は、`O_RDWR` や読み取りでは開けない（`EACCES`）。バッファは既定 64 KiB（コマンドが `F_SETPIPE_SZ` で `pipe-max-size` まで変えられる）で、満杯の間は書き手が待つ
- fd 2 を socketpair のままにする理由: 止める合図（8 章）も運ぶ双方向のチャネルで、core の診断出力（`emit_diagnostic_line`）が AF_UNIX の stderr にだけ出るため。コマンドへは渡さない
- helper は `env_clear`・cwd `/`・`argv[0]` 固定。コマンドは `--` の後ろの argv 配列で渡す（シェルを通さない）。コマンドは実行中のプロセス自身の `/proc/<pid>/cmdline` でも見えるため、環境変数などの別経路にはしない

## 4. helper の処理順（`exec_helper::run_health_exec_main`）

1. `close_fds_from(3)`、`set_dumpable(false)`
2. 引数の検証（`--root`・`--id`・`--expect-pid`・`--timeout-ms`・`--` 以降のコマンド。各オプションはちょうど 1 回、argv[0] は絶対パスか `/` を含まない名前、timeout は 1ms 以上 60 秒以下）。失敗は `invalid`
3. 状態を読み、記録が `Running`・pid が `expect-pid`・`supervisor_pid` が起動した supervisor（helper の親は reaper で、その親。`/proc/<reaper>/stat` の ppid。読めなければ `stale`）と一致することを確かめる。不一致は `stale` で、exec も監査もしない（restart 後の古いアダプタが違反を毎回監査させない。SUP-1）
4. launch 時の env 上書きを読む（`container_options::store::launch_env_for`。期限つきの作業スレッドで包まない: helper は単一スレッドを保つため。helper 全体の期限は exec の期限と supervisor 側の exec 子 cgroup の停止が縛る。固まった helper は保持して次の probe を `Unavailable` にする）
5. `exec::default_audit_sink` で `FileAuditSink` を作る（SEC-4。単一スレッドのため `ControlAuditRelay` を通さず、段が落ちない）
6. `run_command_with_pidfd_output`（core の `spawn_exec_command_with_stdio` を使い、コマンドの fd 1・2 を出力 fd へ付け替える）
7. 結果を 1 行（`FCHX1 ...`）にして fd 2 へ書く

## 5. 結果行（`exec_wire`）

`FCHX1 exited <0-255> <healthy|unhealthy> <audit> <exit_audit>` / `FCHX1 signaled <1-64> unhealthy ...` / `FCHX1 not_started <step|-> <CODE> <0|1> <audit>` / `FCHX1 failed <CODE> <audit>` / `FCHX1 stale` / `FCHX1 invalid`。単一スペース区切り・語数ちょうど・最大 256 バイト。復号は許可リストで、未知の語・範囲外・矛盾（`exited 0 unhealthy`）・結果行が 0 本または 2 本以上は `Internal`（`Healthy` へ倒さない）。コマンドの出力・パス・errno の文字列は運ばない。

`ExecExit::SetupFailed`（コマンドが起動していない）とコマンドの非 0 終了は区別する。失敗した段（`ExecChildStep`）は値を含めない固定文言で `Internal` のメッセージと構造化ログに載せる（REPAIR-4）。

## 6. `probe` の戻り値の写像

| 状況 | 戻り値 |
| --- | --- |
| `exited 0` | `Ok(Healthy)` |
| `exited n≠0`・`signaled` | `Ok(Unhealthy)` |
| `not_started` | `Err(Internal, "healthcheck command did not start: <段の固定文言>")` |
| `failed TIMEOUT`・supervisor 側の期限超過・cancel | `Err(Timeout)` |
| `failed FAILED_PRECONDITION`（rlimit・分離の記録なし等の実行基盤の前提） | `Err(Internal)` |
| `failed` のその他 | 同じコードの `Err`（固定文言 + コード名。core のメッセージは載せない） |
| `stale` | `Err(FailedPrecondition)`（`still_owned` が偽なら loop を正しく止める） |
| `invalid`・結果行なし / 不正 / 複数・helper の起動失敗 | `Err(Internal)`（起動の `PermissionDenied` だけ `PermissionDenied`） |
| 同時実行の 2 本目 | `Err(Unavailable)` |

`periodic.rs` は「コマンドの失敗に `FailedPrecondition` を使ってはならない」と定めているため、実行基盤の前提不成立も `Internal` へ写す。

## 7. 出力（stdout / stderr）の扱い

- 先頭 4096 バイト（`OUTPUT_CAP`。Docker の Output 上限に倣った本実装の判断）だけを `HealthExecReport::output` に保持し、超えた分は読み捨てて合計バイト数と `truncated` を数える
- `state.json` には書かない（`health` は列挙のまま。要約の追加は core の `StateRecord` のスキーマ変更が要るため範囲外）
- 構造化ログ `healthcheck_exec` はバイト数と `truncated` だけを載せ、**本文は載せない**（秘密情報・ログ注入・command の中身を出さない方針）
- 本文は `ExecHealthProbe::last_report()` で読める（後続の inspect が使う口（未実装））。表示するときは `output_escaped()`（制御文字・非 ASCII をエスケープ）を使う。`TraitError` のメッセージには本文を入れない

## 8. タイムアウトの層・cancel・子孫の回収（REPAIR-5）

### 3 段にする理由

helper の子孫（exec の worker、`FileAuditSink` が主経路のファイル I/O のために fork する使い捨ての子〔`crates/core/src/audit_log/file_sink.rs`。D 状態で回収できない子は helper が追跡する〕など）は、helper が先に終わる・殺されると再親付けされる。本番の supervisor は child subreaper（コンテナの PID 1 などを直下に持つ）で、そこへ再親付けされると回収の責任と特定の手段が子孫の種類ごとに増える。子孫ごとに通知を足す方式では収束しないため、再親付けの受け皿を専用の **reaper** だけにする。

### reaper（`exec_reaper`）

- やることは 3 つだけ: ① `PR_SET_CHILD_SUBREAPER`（core の `ChildSubreaper::enable`。立てられなければ helper を起動せず失敗）を立てて helper を起動する、② 自分の子（helper と再親付けされた孤児）を pid 指定の `waitpid(WNOHANG)` で回収し、helper を回収済みで、かつ `waitid(P_ALL, 0, .., WEXITED | WNOHANG | WNOWAIT)` が `ECHILD`（子が 1 つも無い。回収しない確認。`sys::has_any_child`）になるまで終わらない、③ 止める合図で helper に SIGKILL を送る
- ファイル I/O・監査・状態ストアには一切触れない（固まらない）。reaper の子は helper と再親付けされた孤児だけで、コンテナの PID 1 は supervisor の直下にあり reaper の子ではないので、他人の子を奪わない。`waitpid(-1)` は使わず、`/proc/<reaper>/task/<tid>/children`（無ければ `/proc` の走査）で子を列挙し、1 件ずつ pid 指定で回収する。children ファイルは凍結されていないタスクでは不正確になり得る（カーネル文書）ため、列挙の空は終了の根拠にしない。終了判定は `waitid` の `ECHILD` で行い（確かめられない・失敗は待ち続ける側）、helper の回収後に children ファイルが空のときは `/proc` の ppid 走査との和集合で孤児を拾う。回収するのは pid 指定だけで、`waitid` は `WNOWAIT` なので何も回収しない（新しい `unsafe` は `sys` の `has_any_child` に閉じる）。pidfd は回収前に開くので pid が再利用されても元の子を指す
- 終了コード: helper が成功で終わり孤児もすべて回収できれば 0、それ以外は 1（結果は helper が fd 2 に書いた行が正）

### 通常の終了

- `probe(T)` の絶対期限 `T` に対し、helper の exec の期限は `T - min(T/5, 2s)`（30s → 28s、5s → 4s、1s → 800ms）。通常は core が期限切れのコマンドを `cgroup.kill` して `Timeout` を返し、`T` より前に終わる
- supervisor は reaper の終了を待つ。reaper は helper が終わり、孤児も回収し切ってから終わる。孤児が回収できない（D 状態等）間は reaper が終わらず、結果の行を受け取っていても `T` までは `Exited` にならない（`T` を過ぎれば下の期限切れの経路）

### 期限切れ・cancel

1. 作成通知（`FCHC1`）で今回の作成を確認できた exec 子 cgroup を `cgroup.kill` して削除する（これでコマンドが止まり、worker が結果を返す）。通知が無ければ cgroup は止めない
2. reaper へ止める合図を送る。合図は結果チャネル（fd 2 の socketpair）へ **supervisor が書く 1 バイト**。専用の pipe やシグナルではなくこれにする理由: 追加の fd を渡すと `pre_exec`（`unsafe`）が要る、pid ではなく自分のチャネルへ書くので pid 再利用の影響が無い、書けなくても次の EOF の経路があるため
3. reaper は helper を SIGKILL し、すべての子孫を回収してから終わる。supervisor は reaper の終了を最大 1 秒（`REAP_TIMEOUT`）だけ待ち、`probe()` の呼び出し元へは従来どおり `Timeout` / `Cancelled` を返す
4. 待ちきれなかった reaper（孤児が D 状態で回収できない等）は `helper_reaped = false` で報告し、`Child` を `ExecHealthProbe` に最大 1 個保持する。保持している間は、次の probe の開始時に `try_wait` を行い、終わるまで新しい helper を作らず `Unavailable`（`a previous healthcheck exec helper has not been reaped`）を即座に返す。`cancel()` と drop も待たずに回収を試みる
5. adapter を作り直す（restart）ときは、drop した adapter が持っていた生きている reaper を、プロセス全体で 1 つの保持先（`GLOBAL_HELD`。`std::process::Child` の drop は終了を待たず、後で終わっても回収する経路が無いため）へ移す。保持先は probe の開始時に `try_wait` で掃除し、件数が上限 `MAX_HELD_HELPERS`（4。固まる原因はストレージの停止など共通で、複数世代で重なれば新しい helper を作っても同じ所で固まるだけのため、小さな定数にした）に達している間は、どの adapter の probe も helper を作らず `Unavailable`（`too many unreaped healthcheck exec helpers`）を返す。保持先の件数は「上限 + 同時に走る adapter 数」を超えない（SUP-4・REPAIR-5）

### supervisor が死んだ場合

`PR_SET_PDEATHSIG` は生成元のスレッドに束縛される（probe は一時スレッドから起動される）ため使わない。代わりに、止める合図の受け口が結果チャネルの socketpair（fd 2 の複製を reaper 内の専用スレッドが **ブロッキングで** 読み、1 バイト・EOF・読み取りエラーのどれでもフラグを立てる。`O_NONBLOCK` はファイル記述に付き、同じ fd 2 を継承する helper の blocking `write_all` が `WouldBlock` を返し得るため、reaper は fd 2 を non-blocking にしない。試験は `/proc/self/fdinfo` の flags で照合）なので、supervisor が死んで **supervisor 側の端が閉じる（EOF）と、reaper は合図と同じく helper を SIGKILL し、孤児を回収して終わる**。supervisor が fork した子が端を持ち続けて EOF が来ない場合に備え、reaper 自身にも期限がある（helper の exec 期限 + `REAPER_HARD_MARGIN` 10 秒。超えたら合図なしで helper を SIGKILL する）。reaper が孤児の回収で終われない場合（D 状態）は、reaper 自身が init へ再親付けされた後も、その孤児が終わるまで生き続ける（init が reaper を回収する）。

### その他

- worker とコマンドの停止は親死亡シグナルに頼らない（コマンドは `PR_SET_PDEATHSIG` を解除でき、fork した子孫には継承されないため）。helper は exec 子 cgroup の排他作成（同名は `EEXIST` で失敗）に成功した直後、worker の fork 前に、名前を作成通知（`FCHC1 <名前>`）として fd 2 へ 1 回だけ書く。supervisor は、この通知で今回の作成を確認できた cgroup だけを `cgroup.kill` して削除する。pid から名前を推定しない（以前の exec が残した同名の cgroup を誤って止めないため。SUP-6・#2441）。helper の pid は reaper の子で supervisor からは分からないため、名前の pid 部分の照合はしない（結果チャネルは helper と reaper だけが書き、コマンドの出力は別のチャネルなので偽造できない）
- `cancel()` はフラグを立てるだけですぐ戻る。probe のループが 5ms 刻みで見て、cgroup の停止と reaper の終了待ちを自分で行う
- reaper の終了後、出力と結果の EOF を 100ms だけ待つ（コマンドの子孫が書き込み端を持ち続けても待ち続けない）
- 結果ストリームは 32 KiB で打ち切る（超過は異常として `Internal`）。診断行は JSON 形（`{"` で始まり 1 KiB 以下）のものを最大 16 本だけ stderr sink へ転送し、残りは捨てて件数を数える
- 極端に短い timeout（1ms 等）は常に `Timeout` になる。下限は設けない（上限は 60 秒。#4941）

### 残余

- **代償**: 回収できない孤児（同期 I/O で D 状態になった監査 sink の子など）が居る間は reaper が終わらず、そのコンテナの healthcheck の probe は `Unavailable` のままになる（保持は adapter で 1 個・全体で上限つき。ゾンビは溜まらない）。子孫が終われば次の probe から進む。可用性より、再親付けされる子孫を無くすことを優先した（SUP-4・REPAIR-5）
- 作成通知を受ける前（cgroup の作成より前、または作成の完了から通知の書き込みまでの間）に期限切れ・cancel になると、supervisor は cgroup を止められない。ただし reaper が helper を SIGKILL するので、worker は親死亡シグナルで終わる。コマンドが worker の死亡シグナルを解除していた場合の子孫は、populated な `exec-*` の子 cgroup として残り得て、delete 前の掃除（`cgroup.kill` を含む）が回収する。次の exec 開始時の掃除が回収するのは空の cgroup だけである
- 作成通知を受けた cgroup の停止に失敗した場合（`cgroup_stop_failed = true`）も、同じく delete 前の掃除が回収する
- reaper 自体が OOM 等で異常終了した場合（`Exited(false)`）、helper は init へ再親付けされる。この経路は reaper の責務の外（reaper はファイル I/O をせず固まらないが、強制終了は防げない）
- reaper の終了判定（`has_any_child` の `waitid`）が `ECHILD` 以外で失敗し続ける環境（seccomp で `waitid` が塞がれている等）では、子の有無を確かめられないので待ち続ける側へ倒し、reaper は helper の回収後も終わらない。生き残った孤児も reaper は殺さない（孤児を止めるのは supervisor の cgroup の停止で、停止に失敗した場合〔`cgroup_stop_failed = true`〕も同じく reaper が残る）。いずれも上の代償と同じく保持の上限（`MAX_HELD_HELPERS`）で数が抑えられ、その間の probe は `Unavailable` になる（無制限には増えない）
- 実コンテナでの通し（本物の helper が実コマンドを走らせる）は実機前提の結合試験 `healthcheck_exec_real` が担う（platform-ci の ubuntu の実機前提ステップで実行する）

## 9. ambient capability（SEC-1）

rootful の supervisor は特権ランチャー由来の ambient capability で setns・cgroup join を行う。helper も同じ集合を継承する必要があるため、helper では落とさない。「子で ambient を落としてから exec する」（`privilege-separation.md` 5 章 5・10 章）は、コマンドの `execveat` の直前に満たされる: core の再適用（`reapply_restrictions`）が bounding 削除 → `PR_CAP_AMBIENT_CLEAR_ALL` → capset → 読み戻しの順で行い、`require_exec_ready`（`ExecReady`）を通らなければコマンドは起動しない。rootless の supervisor は ambient を持たない。実機での `CapAmb=0` の確認は人間担当の #539 の範囲である。

## 10. argv[0] と timeout（#4941）

`ExecHealthProbe::new` は argv[0] を `ExecRequest::new` と同じ規則で検査する（絶対パスか、`/` を含まない名前。名前はコンテナの `PATH` で探す）。`/` を含む相対パスは `InvalidArgument`（固定文言。command の中身を出さない）。timeout の上限は定義の段階（`HealthcheckDefinition::parse`）で 60 秒で、helper の `--timeout-ms` の上限も 60 秒。決定と理由は `healthcheck-argv-timeout.md`。

## 11. 再評価条件

- 60 秒超の timeout を許すとき（`healthcheck-argv-timeout.md` の 2-B）
- core が `StateRecord` に healthcheck の出力要約を持てるようになったとき（`state.json` への要約の追加）
- helper の起動コスト（interval が短い構成）が問題になったとき

## 12. monitor・restart・supervisor 入口への結線（#2953・SUP-4・SUP-3・REPAIR-5）

- **定義の受け渡し**: 起動オプション文書（`FCOPT1`、`container-options-delivery.md`）の kind `health-cmd`（argv を 1 要素ずつ）・
  `health-interval`・`health-timeout`・`health-start-period`・`health-retries`。復号のたびに `HealthcheckDefinition::parse` と
  `HealthcheckSchedule::from_definition`（timeout 60 秒以下）に通し直し、不正なら start の手順 2c から手順 4 で fail-closed に止める。
  **CLI の `create` が文書へ書く処理（`--health-cmd` 等）は未実装**で、書き手ができるまで本番の経路は動かない（定義の無いコンテナと同じ挙動）。
- **寿命**: 周期実行は monitor の 1 回の呼び出し（`monitor_with_health`）の間だけ専用スレッド `healthcheck-periodic` で回る。監視権の取得と
  `after_claim` の成功の後に起動し、終了検知・停止要求・wait の失敗の全経路で、記録の書き込みより前に止めて join する。
  `restart` は世代ごとに monitor を呼ぶので、周期実行は再 launch のたびに新しいプロセスへ付け替わる（probe は世代ごとに工場が作る。
  pidfd の複製は monitor のスレッド上で起動ハンドルから取る。SEC-1）。
- **停止**: worker 専用の停止トークンを立て、`WakeableClock`（Condvar）を起こし、`ProbeRunner::cancel_in_flight` で実行中の試行の
  `ProbeCancel` を立てる（`HealthProbe::cancel` は呼ばない）。完了を `HEALTH_STOP_LIMIT`（3 秒。cgroup.kill 1 秒 + 回収 1 秒 + 余裕。
  本実装の判断）まで待ち、cancel は待ちの間も再送する。超えたらスレッドを切り離して `health_stop` を `Timeout` で通知する。
  切り離したスレッドの書き込みは revision の CAS と「Running かつ起動 pid」「自 supervisor の所有」の検査で止まる。
- **取り残しの防止**: 監視権の取得の書き込みで `health` を `Starting` にする（前の世代の `Healthy` を残さない）。probe を作れない
  （pidfd が無い等）ときは常に失敗する probe で回し、start_period と retries の後に `Unhealthy` になる（`Healthy` にならない）。
  スレッドを作れないときは `Unhealthy` を 1 回記録して監視を続ける。
- **残余**: relaunch の `Running` 再記録から次の監視権取得までの数 ms は前の世代の `health` が見え得る。pid が再利用された場合の
  切り離しスレッドの極小の窓。停止の cancel で中断された判定が 1 回の失敗として数えられ得る。`monitor_with_capture` への組み込みは
  しない（本番は `supervise_with_restart_health`）。`last_report` の inspect への表示は未実装。実機の通し（`supervisor_bin_real`
  への healthcheck シナリオ）は CLI の書き手の後。
- **`@audit.log` の上限**: 定期 exec の拒否の記録でコンテナ起点に tmpfs が増えないよう、core が 16 MiB（`AUDIT_LOG_MAX_BYTES`）を超える追記を
  `size_limit_exceeded` として代替経路へ回す（`audit-delivery.md`）。

# init 相当機構（ゾンビ回収・シグナル転送・孤児の re-adopt / 終了）の方式（設計記録）

TASK-165.1・#510・SUP-8・SUP-5・SUP-9・CORE-1・SEC-1・PoC-17（発見事項 3・5）。

> **位置づけ**: **判断記録（D1〜D4 は 2026-12-16 窓口の決定）**。#511 以降はこの決定に従って実装する。
> 新しい依存を要する案（C）は採らない。監視プロセス独立性の実機実証（#499）は未了で、本書はその結果を前提にしない。
> 実機で確かめる点は末尾に挙げる。

## 今の main にあるもの・無いもの

| 項目 | 現状 | 箇所 |
| ---- | ---- | ---- |
| コンテナの PID 1 | 中間プロセスが `unshare(CLONE_NEWPID)` の後に fork した子が、段を終えてエントリポイントを直接 exec する。間に init は無い | `crates/core/src/exec/launch_intermediate.rs` |
| ゾンビ回収 | supervisor は child subreaper で、回収するのはコンテナの PID 1 だけ。コンテナ内の孤児は PID 1 の責務 | `crates/core/src/exec/subreaper.rs` |
| シグナル | `kill` / `stop` は制御チャネルで supervisor へ渡し、supervisor が PID 1 へ送る。転送の層は無い | `crates/supervisor/src/control/target.rs` |
| 猶予停止 | 明示 stop の意図の記録は済み（#2568）。stop-signal → 猶予 → 最後の手段（既定 SIGKILL）の部品 `stop_with_grace` は済み（#517）。CLI の stop は起動ハンドルを持たないため `graceful_stop::stop_within` を使う（#1545）。最初のシグナルは `--signal` → create の記録（`--stop-signal`、無ければイメージの `StopSignal`。annotations の予約キー `io.fandhe.container.stop-signal`）→ SIGTERM、猶予は `--timeout` → create の `--stop-timeout` の記録（`io.fandhe.container.stop-timeout`）→ 10 秒の順で決める（#5890・#5889） | `crates/supervisor/src/restart.rs`・`crates/supervisor/src/graceful_stop.rs`・`crates/cli/src/commands/stop_delete.rs` |
| 再開の判定 | 純粋関数 `evaluate_resume` は済み。呼ぶ側（re-adopt 本体）は無い | `crates/supervisor/src/restart.rs` |
| 孤児の検知・終了 | 判定 `detect_orphan`（#513）と終了 `terminate_orphan`（#514）は済み。CLI の `stop` が制御チャネルに届かないときに終了を呼ぶ。supervisor の起動時の走査は、最初の監視権の取得（`supervisor_pid` の記録）の後に専用スレッドで回す（#5510。start の報告と監視を待たせない。期限 2 秒。止めた孤児の記録の更新だけは期限を過ぎても 1 秒まで待ち、`Running` のまま残さない）。re-adopt（#5508）は無い | `crates/supervisor/src/init.rs`・`crates/cli/src/commands/stop_delete.rs` |
| 孤児の間の exec | 拒否を保つ。pidfd の取り直しの方式は判断待ち | `docs/design/exec-without-supervisor.md`（#2688） |

## 方式を縛るカーネルの事実

版は torvalds/linux の tag で確かめた（v5.14 `7d2a07b7`・v6.13 `ffd294d3`・v6.15 `0ff41df1`）。

1. **孤児の再親付け先**: 親を失ったプロセスは、同じ PID namespace の中の祖先に child subreaper
   （`PR_SET_CHILD_SUBREAPER`）がいればそこへ、いなければ既定でその namespace の init（PID 1）へ再親付けされる。
   subreaper は同じ namespace の階層の中でだけ探され、祖先の namespace へは出ない（v6.15 `kernel/exit.c` の
   `find_new_reaper`・pid_namespaces(7)）。よって **ホスト側の supervisor はコンテナ内のゾンビを回収できない**。
2. **PID 1 へのシグナル**: namespace の init では、ハンドラが `SIG_DFL` のままのシグナルは捨てられる。祖先の namespace
   から送る場合も同じで、例外は `SIGKILL` / `SIGSTOP` だけ（pid_namespaces(7)）。PoC-17 発見事項 5 はこの再現である。
   ブロック中のシグナルは捨てられずキューに残る。B の init は `sigprocmask` でブロックして `sigtimedwait` で受けるので、
   これに頼る。
3. **親でないプロセスの終了コード**: `waitid` / `waitpid` は自分の子にしか使えない。Linux 6.15 以降は
   `PIDFD_GET_INFO`（6.13 で追加）の `PIDFD_INFO_EXIT` で、親でなくても終了コードを読める。条件は、対象が回収される時点で
   その pidfd が開かれていること（回収の `release_task` が `pidfs_exit` で記録する）と、呼び出し元が祖先の namespace に
   いること（v6.15 `fs/pidfs.c`）。supervisor が死ぬと PID 1 は別の親（祖先の subreaper かホストの init）へ移り、終了すれば
   すぐ回収されるので、re-adopt で終了コードを得るには終了の前に pidfd を開いておく必要がある。6.15 未満では得られない。
4. **出力 pipe の読み手**: コンテナの stdout / stderr は supervisor が読む pipe である（`crates/supervisor/src/log_pipeline.rs`）。
   supervisor が死んで読み端がすべて閉じると、書き込みは `EPIPE` になり、書いたプロセスに `SIGPIPE` が送られる。
   `SIGPIPE` で死ぬのは PID 1 以外のプロセスで、ハンドラの無い PID 1 には `SIGPIPE` も届かず（事実 2）`write` が
   `EPIPE` を返すだけになる。読み端が他のプロセスに残っていれば `SIGPIPE` は来ず、pipe が満杯になった時点で書き込みが
   止まる。どれになるかで SUP-5 の「稼働は継続する」の成り立つ範囲が変わる（実機で確かめる）。新しい supervisor は
   pipe の読み手を取り戻せない（受け渡す元が無い）。

## 候補方式

| 案 | 内容 | ゾンビ回収 | TERM の到達 | 孤児の扱い |
| -- | ---- | ---------- | ----------- | ---------- |
| A | supervisor 内蔵（ホスト側で完結）。subreaper・制御チャネル・cgroup で扱う | 不可（事実 1） | 不可（事実 2）。猶予後の SIGKILL は可 | 可（検知・終了・re-adopt） |
| B | 自前の最小 init を PID 1 に置く（tini 型）。PID 1 が exec せずに残り、ワークロードを子として fork する | 可 | 可（PID 1 が受けて子へ転送） | 対象外（A と組む） |
| C | 外部の init（tini・catatonit 等）の静的バイナリを rootfs へ bind し PID 1 にする | 可 | 可 | 対象外（A と組む） |
| D | 何もしない。init はイメージ側に任せる（Docker・runc の既定と同じ） | イメージ次第 | イメージ次第。SUP-9 の SIGKILL で止まる | 対象外（A と組む） |

### 利点・欠点・実装コスト

| 案 | 利点 | 欠点 | 実装コスト | 新しい依存 |
| -- | ---- | ---- | ---------- | ---------- |
| A | 既存の部品（subreaper・制御チャネル・`evaluate_resume`・cgroup の scope）の延長。コンテナ内に何も足さない | ゾンビ回収とハンドラなしの PID 1 への TERM は原理的にできない。re-adopt 後はログを失い、6.15 未満では終了コードも失う（事実 3・4） | 検知 0.5 人日・終了ポリシー 0.5 人日・re-adopt 1 人日以上（同一性の証跡は #2688 の判断次第） | なし |
| B | ゾンビ回収と TERM の転送を両方満たす。fork 後の PID 1 がそのまま残るため rootfs にファイルを注入しない。exec で入ったプロセスの孤児も回収される | PID 1 が 1 つ常駐する（PSS の増分は CORE-7・SUP-2 の目標に載る）。ワークロードが PID 1 でなくなる（systemd 等を PID 1 に置くイメージと合わない）。終了コードの意味が変わる（下記「B の帰結」）。PID 1 は runtime のメモリと fd の写しを持つので封じ込めが要る（下記「B の封じ込め」） | 回収ループ 0.5 人日・転送 0.5 人日・core の段の組み替え（seccomp listener の受け渡し・状態 pipe の `R`/`E` を子の側へ移す）0.5〜1 人日 | なし |
| C | 実績のある実装をそのまま使える | バイナリの配布・版の固定・ライセンス（catatonit は GPL-3.0）・署名と更新の運用が増える。rootfs への bind はマウントの検査（SEC-1）の対象が増える。フルスクラッチ方針（`docs/design/from-scratch-policy.md`）と合わない | 配線 0.5 人日＋配布の運用 | 要る（承認事項） |
| D | 実装なし。Docker の既定と同じ挙動 | ゾンビが溜まるイメージを救えない。ハンドラなしの PID 1 は猶予の全時間を待ってから SIGKILL で止まる | なし（SUP-9 は別に要る） | なし |

## 決定（2026-12-16 窓口の決定）

| # | 論点 | 決定 | 理由・帰結 |
| - | ---- | ---- | ---------- |
| D1 | 方式 | A ＋ B。C は採らない | A だけではゾンビ回収と TERM の到達がカーネルの仕様上できない（事実 1・2）。B は新しい依存なしでその 2 点を埋め、C の配布・ライセンスの運用を持ち込まない |
| D2 | B の既定 | 無効（`--init` 相当の opt-in。Docker・runc と同じ） | 有効にすると PID 1 を前提とするイメージが動かず、終了コードの分類が変わる（子の `exit(143)` と SIGTERM による死は回収の要約が届かないと区別できず、restart の分類 SUP-3 の `Signaled` が `Failure` になる。下記「B の帰結」） |
| D3 | 孤児の既定ポリシー | 終了。ただし supervisor が居ない間は止めない | 止める契機は、supervisor の起動時の走査か CLI での検知の時点に限る。孤児になっただけでは何もしないので、SUP-5 の稼働継続（`scripts/verify-supervisor-independence.sh` の判定 (d)）を損なわない。SUP-8 の「明示的に終了する」はこの契機で満たす |
| D3 | 終了の手順 | stop-signal → 猶予 → `cgroup.kill`（#517 の部品を使う。SIGKILL だけにしない） | `cgroup.kill` は記録済みの scope を検証してから書く（記録 pid へ `kill(2)` を送らない。SEC-1）。stop-signal の宛先の同一性は #2688（`docs/design/exec-without-supervisor.md` 案 (iii)）の照合に従い、照合できないときの扱いは #514 の計画で決める |
| D4 | re-adopt 後の終了の扱い | 終了コードを取れないときだけ異常終了として `evaluate_resume` に渡す | 6.15 以降で終了前に pidfd を開いていれば終了コードを読める（事実 3）。取れたときはその値で通常の分類に乗せる |

決定（#514。照合できないとき）: PID 1 の同一性の証跡（exec-without-supervisor.md 案 (iii)）はまだ無いので、孤児の終了は
stop-signal と猶予を省き、記録済みの scope の `fc-<id>@<instance>` へ `cgroup.kill` を書いて空を待つ（記録 pid へは送らない）。
scope の記録が無い孤児は止めずに `FailedPrecondition`。止めた記録は明示 stop 済み（unless-stopped で再開しない。SUP-9）。
CLI の `stop` は、制御チャネルが `UNAVAILABLE` のときと、`Stopped` の記録で取り消しの相手が居ないとき（バックオフ中に落ちた）に呼ぶ。
証跡が入れば、照合を通った PID 1 へ `stop_with_grace` で stop-signal を送る。

re-adopt は終了ポリシーの後に回し、`always` / `unless-stopped` に限って `evaluate_resume` で判定する。PID 1 の同一性の
証跡は #2688 の判断に従う。spec の SUP-5（孤児化しても稼働は継続する）・SUP-8（再監視下に戻る、または明示的に終了する）
の文言と D3 は食い違わない。

決定（2026-12-16 窓口の決定。#511 の 2 本目）:

- `SIGCHLD` は fork の後に PID 1 側でブロックし、新しい `unsafe` を足さない。fork の前にブロックするとマスクが exec を
  越えてエントリポイントへ漏れ、子で戻すには新しい `unsafe` が要る。fork の後のブロックでも取りこぼさないのは、待つ前に
  `WNOHANG` で走査し、さらに 50ms ごとに走査し直すため。転送するシグナルも同じ理由で fork の後にブロックする
- 終了コードの写像は、PID 1 では正常終了はその値、シグナル死は `128 + n` とし、ホストで要約により読み替える（下記「B の帰結」）。
  PID 1 は stderr へ書かない（読み手の止まった pipe や pty で書き込みが止まり、init が終われなくなるため）。
  失敗を含む回収の要約（成否・回収した孤児の数・経過・主の子の終わり方）は、下の「回収の要約」の道でホストへ渡す

### `cgroup.kill` が無いカーネル

`cgroup.kill` は Linux 5.14 以降（v5.14 `kernel/cgroup/cgroup.c` の `cgroup_kill_write`）。core の `kill` と exec は 5.14 未満を
`Unimplemented` で拒否している（`crates/core/src/oci_runtime/kill.rs`・`crates/core/src/cgroups/exec_kill.rs`・
`docs/design/cgroups.md`）。孤児の終了も同じく拒否する。対応する最低カーネルを 5.14 未満へ下げる場合の代わりの手は、
`cgroup.freeze` に 1 を書いて凍結を確かめ、`cgroup.procs` の各プロセスへ pidfd で `SIGKILL` を送り、凍結を解いて空を
確かめる順である（凍結中のプロセスも致命的なシグナルでは死ぬ。v6.15 `Documentation/admin-guide/cgroup-v2.rst`）。

## B の設計

### 動き

実装は `crates/core/src/exec/process.rs` の `fork_init_then` と `crates/core/src/exec/init_reaper.rs` の `run_as_init`。

1. PID 1 は全段（namespace・rootfs・capability・Landlock・seccomp）を通した後に fork する。子は状態 pipe へ `R` を書いて
   エントリポイントを exec する。fork に失敗すれば `R` は書かれず、親は未起動と判定する
2. PID 1 は fork の後に `SIGCHLD` と転送するシグナル（1〜64 のうち `SIGPIPE` 以外）をブロックし、`waitpid(-1, WNOHANG)` で
   回収を回す（namespace の init なので回収の対象はコンテナ内の子孫だけ）。ブロックしたシグナルはハンドラが無くても
   保留される（v6.15 `kernel/signal.c` の `sig_ignored`）ので、`rt_sigtimedwait` で受けて主の子へ `kill(2)` で送る（#512）。
   主の子を回収した後に届いたものは捨てる。fork からブロックまでの間に届いたものは捨てられ、止める道は猶予の後の
   SIGKILL で終わる。転送の失敗は回収の失敗と同じく主の子を `SIGKILL` して要約で報告する
3. 子が終われば、その終了コード（シグナル死は `128 + n`）で PID 1 も `_exit` で終わる
4. fork と終了のどちらでも、supervisor から引き継いだ stdout のバッファを flush しない。flush すると満杯の pipe・pty で
   止まり、端末の付け替え後はホストの出力がコンテナへ流れる（REPAIR-5・SEC-1・#5519）

### 回収の要約

実装は `crates/core/src/exec/init_report.rs`。

- supervisor（C）は中間プロセス（I）を fork する前に AF_UNIX の SOCK_STREAM の組を作り、init 側の端を I 経由で PID 1 へ渡す。
  C と I は fork の後に自分の写しの init 側を閉じる。どちらかが持ち続けると、報告せずに死んだ init でも EOF が来ず、
  読みは期限切れで終わるため
- PID 1 は fd 3 以上を閉じるときに init 側の端だけを残す（close-on-exec なのでエントリポイントへは渡らない）。
  回収ループの終わりに、成功・失敗のどちらでも要約を 1 行だけ書く。書けなくても終了コードは変えない
- 行は `I <outcome> <others> <elapsed_us> <errno|-> <main|->` と LF。`main` は主の子の終わり方で、exit は `x<code>`
  （0〜255）、シグナルは `s<n>`（1〜127）。回収できたとき（`ok`）だけ持つ
- ホストは PID 1 を回収した後に要約を読み（期限 1 秒）、`{"event":"init_reap",...}` の 1 行を診断ログへ出す。
  報告が無い・壊れている・期限切れも同じ形の 1 行で出す
- 主の子が SIGSYS で終わった要約なら、ホストは `--init` なしと同じ補助の監査記録（`exit_signal`）を残す。init の終了
  コード `128 + 31` では `exit(159)` と区別できないため。要約の端は non-dumpable の init だけが持つ

### B の封じ込め

- **exec しない**: non-dumpable の守りは、ptrace の検査が対象の mm の user namespace で `CAP_SYS_PTRACE` を見ることに
  拠る（v6.15 `kernel/ptrace.c`）。fork は親の mm の user namespace を引き継ぎ、exec は呼び出し時の user namespace で
  作り直す（v6.15 `kernel/fork.c`）。PID 1 が fork のまま残ればホスト側の user namespace に属し、コンテナ内からは外せない。
  コンテナの user namespace で exec した後の init（とその fork）では、コンテナ root が `CAP_SYS_PTRACE` を持てば
  non-dumpable が効かない。よって B の init は exec せず、`PR_SET_DUMPABLE` を 0 にする
- **runtime の fd を閉じる**: PID 1 は状態 pipe・seccomp listener の端・ホストの dirfd（rootfs・cgroup・状態ルート）を
  持っている。漏れた fd は `/proc/<pid>/fd` や継承でコンテナからホストへ届く（CVE-2024-21626 型）。init は子を fork した
  後、0〜2 を除く fd を `close_range`（Linux 5.9 以降）で閉じ、子は exec の前に自分の受け渡し用の fd を閉じるか
  close-on-exec にする。実行時の `/proc/self/fd` の照合はせず、`close_range` の成功を拠り所にする（0〜2 だけが残ることは
  結合試験 `crates/core/tests/init_reaper.rs` で照合する）。閉じた fd の所有者を drop させないよう、init は呼び出し元へ戻らない
- **同じ制限を掛ける**: 全段の後に fork するので、init にも子と同じ seccomp / Landlock が掛かる
- **fork の前に掛ける**: `PR_SET_DUMPABLE` を 0 にするのと `PR_SET_CHILD_SUBREAPER` は fork の前に掛ける。子の exec 後に
  コンテナのコードが init へ届く窓を作らない
- **新しい pid ns に限る**: 既存の pid ns へ参加する起動（pod の共有・TARGET）では init が PID 1 にならず、init の終了後も
  子孫が残る。launch が fork の前に `InvalidArgument` で断る
- **端末つき起動**: pty の master の送信と slave の付け替えは fork の前に PID 1 で済ませる。受信側は送り手を PID 1 と
  照合し、子は master を継承せず slave の fd 0〜2 だけを持つ（CRI-6・SEC-1）

### B の帰結

- 子の `exit(143)` と SIGTERM による死は、init の終了コードではどちらも `143` になる。ホストは要約の主の子の終わり方で
  読み替え、init の `exit(128 + n)` と要約の `s<n>` が合うときだけ `Signaled(n)` として supervisor へ返す（#512。
  `crates/core/src/oci_runtime/launch.rs` の `init_exit_as_main`）。restart の分類（SUP-3）と記録は `--init` なしと同じになる。
  要約が届かないときは `Exited(128 + n)` のままで、シグナル死を見る判定（明示 stop との照合・OOM による SIGKILL の識別）は
  区別を失う。D2 で既定を無効にした理由の 1 つ
- 端末から送られるシグナル（`SIGINT` など）は、前景のプロセスグループの init と主の子の両方へ届き、init の転送で主の子は
  2 回受け得る（主の子を別のプロセスグループに分けていない）
- exec（`setns`）で入ったプロセスの孤児も init が回収する（D と違ってゾンビが溜まらない）

## 実機で確かめること（#499 と合わせて）

- supervisor を kill した後、stdout へ書き続けるワークロードがどうなるか（事実 4。PID 1 のワークロードは `EPIPE` を受けて
  続けるか、PID 1 以外の書き手が `SIGPIPE` で死ぬか、読み端が他に残って pipe が満杯で止まるか）。SUP-5 の前提に関わる
- `systemd-run --user --scope` の下で supervisor が死んだとき、PID 1 がどのプロセスへ再親付けされるか（事実 1・3）
- ハンドラなしの PID 1 に祖先の namespace から `SIGTERM` を送っても止まらないこと（PoC-17 発見事項 5 の再現）と、B で止まること
- 6.15 以降で、re-adopt 側が開いた pidfd から `PIDFD_INFO_EXIT` で終了コードを読めること
- B の PID 1 の常駐 PSS（CORE-7・SUP-2 の目標との比較）
- B の PID 1 へコンテナ内から ptrace できず、`/proc/1/mem` を読めず、`/proc/1/fd` を辿れないこと（SEC-1）

## 実装の分け方（#511 以降）

各本は目安 +300 行前後。B の本体は core（`crates/core/src/exec/`）に入り、issue の「主な対象ファイル」
（`crates/supervisor/src/init.rs`）とは異なる。

| 順 | issue | 中身 | 見込み |
| -- | ----- | ---- | ------ |
| 1 | #517 | 猶予停止（stop-signal → 猶予 → SIGKILL）。B と独立で、A の上で先に進められる。D3 の終了の手順も使う | supervisor ＋ 試験で 1 本 |
| 2 | #513 | 孤児の検知（制御ソケットの不在と記録の照合。CLI と supervisor の起動時の走査で判定する） | 1 本 |
| 3 | #514・#5508 | 終了ポリシー（D3 の契機と手順。#514）。re-adopt は #2688 の判断の後の別の本（#5508） | 1 本＋re-adopt 1〜2 本 |
| 4 | #511 | B の回収ループ（`--init` の受け付け・PID 1 の fork・封じ込め・回収）。回収ループの部品（`crates/core/src/exec/init_reaper.rs`）が 1 本目、core の fork・封じ込め・配線（`LaunchOptions::with_init`）が 2 本目、CLI の `--init` と supervisor への受け渡しが 3 本目 | core で 2 本・cli と supervisor で 1 本 |
| 5 | #512 | B のシグナル転送と終了コードの写像（supervisor の分類の更新を含む） | 1 本 |
| 6 | #515・#518 | 結合試験（孤児化からの終了・re-adopt、猶予停止と restart） | 各 1 本。一部は実機前提 |

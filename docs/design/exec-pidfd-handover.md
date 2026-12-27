# exec 用 pidfd の受け渡し（supervisor の制御チャネルから CLI の exec へ）の判断記録

CLI の `exec` コマンドが `run_command_with_pidfd` を呼ぶために必要な「起動時 pidfd」を、どの経路で CLI プロセスへ渡すかを記録する。

> 位置づけ: **判断記録（案 A はオーナー承認済み）**。#2626 の実装で案 A を採用し（既存の uid 照合・同一性照合を保ち、プロトコルの作り直しや専用 bin を足さない安全側）、2026-11-03 にオーナーが案 A を承認した（[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6595741383) の 4 番目の項。SUP-6・SEC-4）。同じコメントで、CRI の exec（#3726 の分解、#3752〜#3761）の設計記録 #3752 は、この経路を再利用できるかを先に確かめることとされた。§6 の 2 点目（観測名の語彙）は 2026-11-12 に決定済み（kind 6 は `control_exec`。#4573）。

- CRI の exec（ストリーミング）での再利用の確認結果は [cri-streaming-server.md](cri-streaming-server.md) の「本番 backend の設計」にあり、kind 6 / 7 は変更なしで再利用する（#3752）
- 対象ビヘイビア: SUP-6・SEC-4・CLI-1（関連: SEC-1・CORE-1・REPAIR-2・REPAIR-5・REPAIR-3）
- タスク: TASK-163 追補（exec の入口。#1461・#1617・#1465・#1594）
- 関連 issue: #2626（本件）・#2441（healthcheck の配線）・#2688（supervisor 不在時の exec）・#1869（非 Linux の plugin 経路）
- 作成日: 2026-10-24（2026-11-03 にオーナー承認を反映）

## 1. 背景

- `exec::run_command_with_pidfd(record, pidfd, request, timeout, audit)` は、コンテナの起動時（fork 直後・回収前）に取った pidfd を必須の引数に取る（pid 再利用に対する SEC-1 の恒久策）。記録上の pid からの `pidfd_open` は縮退経路で、本番の通しの入口には存在しない。
- 起動時の pidfd を持つのは、稼働中の supervisor の監視スレッドにある `ControlledProcess` だけ。
- `run_command_with_pidfd` を呼ぶプロセスは単一スレッドでなければならない（`setns` が多スレッドを拒否し、core の `fork_single_threaded` が実行時にも強制する）。supervisor 本体はログ捕捉スレッドと制御チャネルのスレッドを持つため、呼び出し元になれない。
- 制御チャネルの frame は固定長（payload 上限 64 バイト）で 1 接続 1 要求。接続の両側で `SO_PEERCRED` の uid を照合する。
- したがって「sink を渡す 1 行を足す」だけでは本番で動かず、pidfd の受け渡し（1 段目）が要る。

## 2. 案の比較

| 案 | 内容 | 利点 | 欠点 |
| -- | ---- | ---- | ---- |
| A（採用） | 制御チャネルに ExecHandoverRequest（kind 6）を足し、supervisor が起動時 pidfd の複製を `SCM_RIGHTS` で返す。単一スレッドの CLI プロセス自身が `run_command_with_pidfd` を呼ぶ | argv・env・期限・sink が CLI 側にあるので固定長プロトコルを作り直さない。専用 bin 不要。既存の uid 照合と同一性照合を使う | supervisor の `sys` に `sendmsg` / `recvmsg` の `unsafe` を足す（事前承認の範囲の薄いラッパー） |
| B | supervisor 側で exec を実行する | CLI は結果を受けるだけ | argv・env を 64 バイトの frame で運べず、可変長への作り直しが要る（REPAIR-2 の対象が広がる）。supervisor 本体は多スレッドなので単一スレッドの helper bin も要る |
| C | CLI が記録上の pid に `pidfd_open` する | 実装が最小 | pid 再利用に弱い縮退経路そのもの。本番では禁止（SEC-1・#1617） |

## 3. 採用案 A の仕様

### 3.1 frame

| 項目 | 値 |
| ---- | -- |
| 要求 | kind 6、payload は pid `u32`・deadline_ns `u64`（12 バイト、全長 20）。pid 0・deadline 0 は表現できない |
| 応答 | 通常の Response frame（9 バイト）。成功のときだけ、同じ `sendmsg` に `SCM_RIGHTS` で pidfd の複製を 1 本添える。拒否には fd を添えない |
| 版 | `VERSION` は 1 のまま。古い supervisor は kind 6 を `Malformed` で断り、CLI は exec せずに `INVALID_ARGUMENT` で失敗する（fail-closed。kind 4・5 と同じ互換の方針） |

### 3.2 supervisor 側の判定（`SignalSlot::handover_pidfd`）

| スロットの状態 | 結果 |
| -------------- | ---- |
| `Active` かつ要求 pid が記録 pid と一致かつ複製あり | `Ok` + fd 1 本 |
| `Active` かつ pid 不一致 | `PidMismatch` |
| `Active` かつ複製なし（pidfd 非対応のカーネル・起動ハンドルが pidfd を持たない） | `NoHandle` |
| `Exited`（pid 一致） | `ContainerExited`（複製は落ちている） |
| `Exited`（pid 不一致） | `PidMismatch` |
| `Empty` | `NoHandle` |

複製は `ControlledProcess::new` が `launch_pidfd` から `F_DUPFD_CLOEXEC` で作り（std の `try_clone_to_owned`）、`Exited` / `Empty` への遷移や再起動による世代交代で落ちる。古い世代の複製は新しい世代の pid では渡らない。

### 3.3 CLI 側の順序（`commands/exec.rs`）

1. 要求の構築（`ExecRequest`: パスの形〔絶対パスか名前。#4941〕・argv・`--env` の上限検証）
2. 状態ストアを開き、記録が `Running` で pid を持つことを確かめる。続けて create の起動オプション文書の launch 時 env を状態記録の世代と照合して読む（`container_options::store::launch_env_for`。SUP-12・#2713。欠落・世代不一致は exec しない）
3. 監査の記録先を `default_audit_sink(Some(host_state_root))` で作る。**作れなければ exec しない**（監査なしで実行する経路は無い）。supervisor へ接続する前に作るのは、監査できない exec のために pidfd を複製させないため
4. 制御チャネルから pidfd の複製を受け取る（`SCM_RIGHTS`。受け取る fd はちょうど 1 本で、`MSG_CTRUNC`・2 本以上・Ok なのに 0 本はすべて閉じて失敗）
5. `run_command_with_pidfd_output_notify` を呼ぶ（cgroup の作成直後の通知は 3.5。env は `config.json` の `process.env` の上に launch 時 env、その上に `--env` を重ねる。healthcheck と同じ規則）。受け取った fd は信用せず、`identify_pid1_with_pidfd` が fdinfo の `Pid:` を記録 pid と照合する

### 3.4 終了コードと期限

- コマンドが起動した場合は子の終了状態（`Exited(n)` は `n`、`Signaled(s)` は `128 + s`）。起動前に子が失敗した場合（`SetupFailed`）も子の終了状態（通常 125 / 126 / 127。子が状態を書かずに 0 で終わったときは 125）で、加えて失敗した段を示す構造化エラー 1 行（`exec stage <段名>: <段の固定文>`）を stderr の最後に出す（ERR-1・#5865）。コマンド自身の 125〜127 ではこの行を出さない。
- 拒否・期限超過・到達不能は ERR-2 の `OCI_EXIT_*`（1〜10）と stderr の構造化エラー 1 行。コマンド自身の 1〜10 と重なるため、見分けは stderr の行の有無（docker exec と同じ考え方）。
- 全体の既定は 60 秒、`--tty` のときは上限の 3600 秒（#5863）。`--timeout` で上書き（1〜3600 秒）。`--tty` でも時間切れなしにはならず、1 時間で切れる（下の保持期限 `MAX_EXEC_HOLD_SECS` が同じ長さのため）。端末が外側の CLI へ渡るまでは、`--timeout` と 60 秒の短い方で打ち切る。pidfd の受け渡しは全体の期限の内側で 5 秒を上限にする。残りが `run_command_with_pidfd` の `timeout` になる（REPAIR-5）。

### 3.5 子孫の回収（接続の保持と作成通知。codex P1・SUP-6・REPAIR-5・#2626）

**問題**: `PR_SET_PDEATHSIG` は「内側の CLI → worker → 直接のコマンド」の 1 段にしか効かず、コマンドが作った子孫へは継承されない（core の `exec_command.rs` に明記の制限）。子孫は既にコンテナ側の `exec-*` cgroup にいて、cgroup を掃除する CLI 自身も SIGKILL され得るため、CLI 側だけでは `--timeout` を超えた残留を止められない。systemd の委譲スコープの停止でも回収できない（子孫はコンテナ側 cgroup）。

**方式**: 回収役を、生存する supervisor 側に置く。healthcheck の前例（helper が `FCHC1 <name>` を通知し、supervisor が `remove_exec_child_cgroup` で止める）と同じ考え方を、制御チャネルの接続に載せる。

1. pidfd を渡した接続を supervisor は **閉じずに** 専用の「ガード」スレッドへ預ける（accept ループは先へ進むため、Signal・Stop の処理を止めない）。クライアント（`ExecHandover`）も接続を保持し、`run` が戻って CLI の後始末が済むまで drop しない
2. CLI は exec 子 cgroup の排他作成に成功した直後（worker の fork 前）に、同じ接続で **ExecCgroupNotify**（kind 7: 保持期限 `u64` + `ExecCgroupName`）を送り、ack（`Response(Ok)`）を待つ。ack を受けてから worker を fork する＝登録が先に確定する。通知に失敗したら cgroup を消して exec しない（`on_created` が `Result` を返す fail-closed）
3. ガードは名前を `ExecCgroupName::new` で検証し、**名前を接続の所有と結びつけてから**（SEC-1・#3808。名前 `exec-<pid>-<seq>` の pid が接続の `SO_PEERCRED` の pid と一致すること、生きている別のガードが同じ名前を既に持っていないこと。どちらも ack の前に判定し、違反は `Malformed` で拒否して何も回収しない。名前を作る `ExecCgroupName::unique` は呼び出しプロセスの pid を使い、通知する CLI の内側と stream-exec helper は接続と名前の生成が同じプロセスで間に fork が無い。supervisor と同じ pid namespace が前提）保持し、接続の切断（CLI の正常終了・SIGKILL を含む消滅）か保持期限（通知の期限 + 猶予 30 秒。上限 `MAX_EXEC_HOLD_SECS` = 3600 = `--timeout` の上限）まで待ち、`ExecCgroupReclaimer`（本番は `StoreExecReclaimer`: 回収の時点で自分のコンテナの状態記録を読み、記録の cgroup 配置から `remove_exec_child_cgroup` を呼ぶ）で `cgroup.kill` と削除を行う。冪等で、通常終了では CLI が先に消していて `Absent`
4. 資源は固定: 同時のガードは 16（`ExecGuardLimits::max_guards`）。超えたら **pidfd を渡す前** に `ExecGuardExhausted`（`RESOURCE_EXHAUSTED`）で断る。通知の待ちは 10 秒。回収役が結線されていない supervisor は `ExecReclaimUnavailable` で断る（fail-closed。本番の `start_entry` は必ず配線する）
5. 結果は構造化ログ `exec_cgroup_reclaim`（`trigger`: disconnect / deadline / protocol、`outcome`: removed / absent / failed）と `OpRecorder` へ集計する（REPAIR-4）
6. **再 launch の前にガードも止める**（codex P1・SUP-3・#2043）。ガードのスレッドは `PausableServer::pause` の対象外だと、exec の CLI が停止中（SIGSTOP）などで接続を保持している間に PID 1 が終わって restart が再 launch すると、core の `Threads: 1` 検査が失敗する。そこでプール（`ExecGuardPool`。`PausableServer` が保持）は各ガードの接続の複製（close-on-exec の `try_clone`）と `JoinHandle` を持ち、`pause` が accept ループを止めた後に `shutdown_all(残り時間)` を呼ぶ。各接続を `shutdown(Both)` して読み取りを EOF で起こし、通知済みのガードは旧世代の exec 子 cgroup を回収（`trigger=relaunch`。PID 1 が終わった旧世代の exec は意味を失う）して終わり、通知前のガードは何も回収せず終わる。全スレッドを期限内に join できなければ `Timeout` で `pause` が失敗し、再 launch は行われない（fail-closed。単一スレッド検査は弱めない）。停止要求の後は `resume` が `reopen` するまで新しいガードを受けない（pause 中は accept 自体が止まる）。`ControlledRelauncher` の pause の上限は 2 秒から 6 秒へ。ガードに 3 秒（回収の待ち 2 秒 + 余裕）、accept に残りを割り当てる。止まらなかったガードはプールに残り、次の pause が再び join する。複製 fd は `CLOEXEC` で、ガードが終わるときに手放す。

**残る窓**: (a) 通知の ack より前に CLI が消えた窓（作成から通知まで）は回収されない。cgroup は空なので exec 開始時の掃除（`sweep_before_create`）・delete 前の掃除（KillAll）が回収する。(b) supervisor 自身が消えた場合は回収されない（コンテナ cgroup ごと delete 前の掃除が回収する）。(c) 通知から回収までの間にコンテナが再 launch されて配置（instance）が変わった場合、旧 instance の cgroup は旧コンテナとともに消えるため `Absent` / `Failed` になる。(d) 新しい CLI と古い supervisor の組は、kind 6 の応答で pidfd が渡る一方、kind 7 を `Malformed` として閉じるため通知に失敗し、exec しない（fail-closed）。古い CLI と新しい supervisor の組は、通知なしで接続が切れるだけで何も回収せず従来どおり動く。(e) ガードスレッドは accept ループとは別のスレッドで、cgroup の `cgroup.kill` の待ち（最大 2 秒）は他の要求を止めない。(f) 〔P2-2・REPAIR-5・#3808〕同じ UID のクライアントはガードの 16 枠を最大で保持期限（3600 秒）+ 猶予（30 秒）のあいだ占有でき、その間ほかの exec は `ExecGuardExhausted` で断られる。同じ UID は元からコンテナのプロセスへシグナルを送れる同じ信頼境界の中にいるため許容する。(g) 〔P2-4・REPAIR-5・#3808〕worker が接続の複製を `close_range` で閉じる前に CLI が SIGKILL されると、切断の検出は worker の exec か終了まで遅れる（遅れは保持期限 + 猶予で有界）。(h) 〔P2-3・#3808〕回収の結果が `Failed` のときは構造化ログ `exec_cgroup_reclaim outcome=failed` と `OpRecorder` の集計だけで再試行しない。残骸は次の exec の開始時の掃除（`sweep_before_create`）か delete 前の KillAll が回収する。(i) 〔SEC-1・#3808〕名前の所有の照合は pid namespace が supervisor と同じ前提で、別 namespace の呼び出し元は名前の pid がずれて拒否される（fail-closed）。同じ UID の別プロセスが、自分の pid を含む名前で自分の `exec-*` を通知することはできるが、他者の cgroup の名前は通知できない。

**接続の複製が残らないことの確認**: 接続は `SOCK_CLOEXEC` で作られ（`sys` の `connect_bytes`）、CLI が fork する監査 sink の子と exec のコマンドの子は `close_range` で fd 3 以上を閉じる。fork のみで exec しない worker は接続の複製を持つが、PDEATHSIG で CLI と同時に終わる。ただし worker が複製を閉じる（`close_range` を経てコマンドを exec する）前の窓で CLI が SIGKILL された場合、PDEATHSIG は worker を止めるが、コマンドが既に exec 済みなら複製は閉じられている。窓の中で worker が終わるまでの間だけ検出が遅れる（上の (g)）。したがって CLI の消滅後に複製が残って切断の検出を遅らせることは通常無い。万一残っても検出は保持期限（`--timeout` + 猶予）で有界。

**却下案**: `PR_SET_PDEATHSIG` を `SIGTERM` に替えて内側の CLI が捕捉し子孫を止める案は、内側の CLI 自身が SIGKILL されると救えず、codex の要求（CLI 消滅時の回収）を満たさないため採らない。CLI が systemd のスコープを使って子孫ごと止める案は、子孫が既にコンテナ側の cgroup へ移っているため回収できない。supervisor が定期的に `exec-*` を走査して持ち主の無い cgroup を止める案は、持ち主の判定（pid の再利用）が曖昧で、走査間隔の分だけ `--timeout` を超えるため採らない。

### 3.6 利用者: pid namespace の TARGET の解決（#4819）

- 利用者は supervisor の `resolve_pid_target`（`crates/supervisor/src/start_entry.rs`）。新コンテナの supervisor が、対象コンテナの supervisor へ kind 6 を送って launch pidfd を受け取り、対象の pid ns の素性を固定する（CRI-2・CORE-3・SEC-1）
- 呼び出し元は plugin-cri の Start（`--pid-target <ID>` を付けた supervisor の start。#4820）。CRI の debug コンテナ（pid `TARGET`）がこの経路を通る。
- 予算は 2 秒（`PID_TARGET_OBTAIN_BUDGET`）。受け取った後は接続をすぐ閉じる。3.5 の作成通知（exec 子 cgroup の通知）は行わない
- 対象の supervisor がいない・pidfd を得られないときは `Unavailable` で拒否する（記録から pid を開く縮退経路は作らない。SEC-1）。固定エラーの語彙は [pod-namespace-holder.md](pod-namespace-holder.md) の「実装（T1・#4819）」

### 3.7 拒否理由の区別（`ControlReason` を足さない判断。#4649・SUP-6・SEC-1・REPAIR-4）

**判断**: exec の拒否理由を区別する新しい `ControlReason` は足さない。今の理由コードと supervisor のログの固定語彙で見分ける。

issue #4649 が例に挙げた 3 つの扱い:

| 例 | 今の扱い |
| -- | -------- |
| 不正な pidfd | 渡す前の拒否は区別済み: pid の不一致は `PidMismatch`、終了済みは `ContainerExited`、起動ハンドルか複製が無ければ `NoHandle`（3.2）。渡した後の照合は受け手側の `identify_pid1_with_pidfd` が行い、制御チャネルの応答には現れない |
| 期限切れ | 区別済み: kind 6・7 とも、期限を過ぎた要求は `Timeout`。期限 0 と上限超は、値域の違反として `Malformed` |
| mask の不一致 | `ControlReason` の対象外: stdio の mask は plugin-cri と stream-exec helper の間のチャネルで照合し（`ChannelError::MaskMismatch`）、制御チャネルを通らない。helper の診断行は段 `helper_stdio_handover` と `code` を出す |

`Malformed` には frame の形・値域の違反のほかに、意味の違う拒否が 2 つ混ざる。どちらも kind 7（作成通知）の名前の所有の照合（3.5 の 3）で、`control_request_rejected`（`reason` は `malformed`）の直前に出る固定語彙のログで見分ける。

| 拒否 | ログの `event` |
| ---- | -------------- |
| 名前の pid が接続元の pid と違う | `exec_notify_peer_pid_mismatch` |
| 生きている別のガードが同じ名前を通知済み | `exec_notify_duplicate_name` |

根拠:

- 受け手の動きが変わらない。CLI の exec と stream-exec helper は、kind 6・7 のどの拒否でも exec を中止する。plugin-cri は `code` を CRI のエラーへ写すだけで、理由では分岐しない
- 正規のクライアントは、接続した本人の pid と連番で名前を作るので、2 つの拒否を起こさない。起こすのは pid namespace が違う呼び出し元か、同じ UID の別のプログラムで、原因を調べるのは supervisor のログを読む運用者になる
- 足すと、旧クライアントの表示が悪くなる。未知の値は `ResponseFrame::decode_payload` が `Internal` に倒すため、exec を中止する点は同じでも、`code` が `INVALID_ARGUMENT` から `INTERNAL` に変わり、文言は「the supervisor failed to deliver the signal」になる

見直す条件: 受け手がこの 2 つを区別して動きを変える必要が出たとき（例: 理由ごとに再試行や利用者への案内を変える）。そのときも `VERSION` は上げずに理由コードを足し、旧クライアントが `Internal` に倒す互換と、全理由の具体値を試験で固定する。

### 3.8 `--user` の名前の解決（SEC-1・SEC-5・#5864）

- 内側の CLI が、実行役を呼ぶ直前に `/proc/<pid>/root` を開き、その後で pidfd の照合（`identify_pid1_with_pidfd`）をしてから、開いた fd を起点に `/etc/passwd`・`/etc/group` を読む。照合に失敗したら解決せず、どの ID 写像にも入らない ID のまま実行役へ渡す（実行役が同じ照合で拒否し、違反を監査に残す。SEC-4）
- rootfs の中身は信用しない。読み方は oci の `rootfs_user`（symlink をたどらない・マウントを越えない・大きさと行数の上限）
- 拒否の終了コード（どれもコマンドは起動しない）: 形に合わない・名前が無い・ID 写像の外は 2、symlink・上限超えなどで読めなければ 5
- 解決にかかった時間は `--timeout` に含める
- Docker との違い: 数値だけの `--user <UID>` は passwd を読まず GID 0（Docker は passwd の主グループ）。補助グループは付けない（Docker は `/etc/group` で属するものを付ける）
- 限界: 読むのは PID 1 の今の根なので、PID 1 が自分で chroot していればその中の passwd になる。CLI の UID で読めない passwd と、passwd だけを bind マウントしたものは 5 で断る

## 4. 信頼境界の評価

- 渡す相手は、コンテナごとの 0700 のディレクトリの 0600 のソケットに、`SO_PEERCRED` の uid が supervisor の実効 uid と一致する接続だけ（サーバ側の既存の uid ゲートの後。クライアントも listen 側の uid を照合する）。
- 同じ uid のプロセスは元からコンテナのプロセスへシグナルを送れる（rootless では同じ uid）。pidfd が渡ることで増える能力は `pidfd_send_signal` と `setns` の起点になることで、同じ uid の権限の範囲に収まる。root で動かす構成（rootful）は `start` が未対応のため対象外。
- 渡すのは複製（close-on-exec）で、受け取った CLI は `OwnedFd` で持ち、関数を抜けると閉じる。コマンドへは core が `execveat` の前に `close_range` で閉じて渡らない。
- fd の漏れ: クライアントは `recvmsg` の制御バッファを fd 4 本分に限り、溢れた分はカーネルが閉じる。想定外の本数はすべて drop で閉じる。拒否の応答に fd が添えられていても閉じる。
- 新しい `unsafe` は `crates/supervisor/src/sys/linux.rs` の `sendmsg` / `recvmsg` の薄いラッパーだけ（coding-rust.md の事前承認の範囲）。cmsg の解析は純関数（`parse_rights`）に分け、添字アクセスをしない。構造体の大きさと定数は単体テストとコンパイル時の `assert!` で固定する。
- `--env KEY=VALUE` の値の argv 露出（SEC-1・#3805）: 値は元の CLI の argv に載り、委譲スコープでの再実行でさらに `systemd-run` とその子の argv にも載る（`/proc/<pid>/cmdline` で見えるプロセスが 1 つ増える）。露出の範囲は元の CLI の argv と同じで、生存期間が重なるだけ（docker の `exec -e` と同じ性質）。秘密は `--env` でなく `--env-file <path>` で渡す。再実行の argv だけを stdin や 0600 の一時ファイルに替えても、元の argv が同じ値を持つため露出は実質的に減らず、その恒久策は採らない。実質的な対策は値を argv に載せない `exec --env-file <path>`（#4639）で、親と再実行した内側の argv に載るのはパスだけになる（検査の規則は container-options-delivery.md「`--env-file` の検査」）。

## 5. 範囲外（未実装。REPAIR-3）

| 項目 | 担当 |
| ---- | ---- |
| supervisor 不在（孤児化・再起動後）の exec | #2688 |
| healthcheck の sink の配線 | #2441 で実装済み（exec 専用 helper が `FileAuditSink` を直接使い、pidfd の複製は helper の stdin へ execve 越しに渡す） |
| 非 Linux の exec（plugin 経由） | #1869 の設計・TASK-125 |
| CLI の exec での execve 越しの継承（supervisor が専用の exec プロセスを起動する方式） | 採らない（healthcheck は supervisor 自身が呼び出し元のため、この方式で #2441 が実装済み） |
| 実 pidfd・実コンテナでの通し試験（root 不要の rootless 環境での実行と記録） | 子孫の回収（helper の SIGKILL 後に子孫と `exec-*` が消えること）は CI の `stream_exec_real` の `descendant_reclaim` が担う（#3808）。CLI と supervisor の実バイナリの組（`fandhe-container exec` の SIGKILL）の通しは人間担当（実機前提。#1621 の系列） |

## 6. 確認が必要な点（オーナー判断）

- ~~案 A の採否（不採用なら案 B の可変長プロトコルと helper bin の設計から）。~~ **決定済み**: 2026-11-03 にオーナーが案 A を承認した（[#4 のコメント](https://github.com/Fandhe-AI/fandhe-container/issues/4#issuecomment-6595741383) の 4 番目の項）。
- ~~制御チャネルの観測名 `control_signal` を exec の受け渡しにも使っている点（集計の語彙を分けるか）~~。**決定済み**: 2026-11-12 のオーナー判断（[#4116 の項目 3](https://github.com/Fandhe-AI/fandhe-container/issues/4116#issuecomment-6818265484)）で、kind 6 は `control_exec` で数える。kind 7 は数えず、回収の結果は `exec_cgroup_reclaim` に数える（#4573）。

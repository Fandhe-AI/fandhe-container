//! exec の入口: 稼働中コンテナの pid1 を特定し、その namespace と cgroup へ参加して制限を再適用し、コマンドを実行する（SUP-6・TASK-163.1〜163.4・#500〜#503・MS-9）。
//!
//! # 役割と呼び出し文脈
//!
//! `state.json` のレコードから対象を決め、`fandhe_container_core::exec` の安全 API（`Pid1Target` /
//! `join_namespaces` / `prepare_cgroup_join` / `join_cgroup` / `prepare_exec_restrictions` /
//! `reapply_restrictions`）へ配線するだけの薄い層で、`unsafe` も OS 分岐も持たない（OS 局所化は core。CLI-1）。
//! 本番の通しの入口は [`run_command_with_pidfd`] だけ（#503・#1617。縮退経路の `run_command` は `exec-test-support` の試験専用で、
//! 既定ビルドに存在しない）。exec 専用プロセスと TASK-161（SUP-4）の healthcheck が同じ関数を使う
//! （`health.rs` の `HealthProbe` が期待する共通コードパス）。
//!
//! # 契約
//!
//! - 記録上の pid は **候補** にすぎず、シグナル送信・回収・`/proc` の宛先にそのまま使わない
//!   （pid 再利用対策。SEC-1）。core の `Pid1Target::open` が pidfd 固定のうえで pid1 であることを検証し、
//!   通ったものだけを [`ExecTarget`] にする。さらに pid が別コンテナに再利用されていないことを、
//!   記録した cgroup 配置（委譲スコープと instance）から core が導くコンテナ固有の cgroup パス
//!   `<scope>/fc-<id>@<instance>` と対象の所属 cgroup の完全一致で確認する（SEC-1）。instance は
//!   ストア全体で再利用されないため、`state.json` へプロセス識別情報（開始時刻等）を追加せずに
//!   「記録したコンテナのプロセスであること」を照合できる（スキーマ変更なし）。この照合が依存する前提
//!   （コンテナから cgroupfs に書けないこと）と見直しの条件は core の `exec/setns.rs` のモジュール doc を参照
//! - 既定のビルドの公開 API に、期待 cgroup パスを文字列で受ける入口は無い（core・supervisor とも
//!   `exec-test-support` feature を付けたビルドに限る）。worker 機構を任意の処理で直接呼ぶ試験専用の入口
//!   （`run_in_worker_for_test`）と core の観測用の入口も同じ feature の下に置き、**リリースビルドでこの feature が
//!   有効だとコンパイルが止まる**（`src/lib.rs` の `compile_error!`。期待 cgroup パスを呼び出し側から渡せると
//!   SEC-1 の同一性照合を迂回できるため。TASK-163 追補・#1460）。supervisor 自身のテストでは dev-dependency の
//!   自己参照で有効になり、試験専用の入口を使う結合試験は既定のテスト集合に残る
//! - [`enter_namespaces`] は呼び出しスレッドの namespace を不可逆に変える。単一スレッドのプロセスから
//!   のみ呼べる。logs 捕捉スレッドを持つ supervisor 本体からは呼ばず、exec 専用プロセスから呼ぶ（[`run_command_with_pidfd`]。#503）
//! - 順序: [`prepare_cgroup_join`]（cgroup.procs の fd 確保。#501）は [`enter_namespaces`] の **前**、
//!   [`join_cgroup`] は準備の後・[`enter_namespaces`] の **前**（[`run_command_with_pidfd`] が固定する）。
//!   mount namespace に居る worker を必ず cgroup に載せ、delete の空の確認に見えるようにするため（OCI-2・SEC-1）
//! - 制限の再適用（#502・#503）: [`prepare_restrictions`]（ホスト側の `config.json` を読み、
//!   コンテナの rootfs を固定し、自プロセスの `/proc/self/status` の fd を確保）は [`enter_namespaces`] の **前**、
//!   [`reapply_restrictions`] は [`enter_namespaces`] と [`join_cgroup`] の **後**（seccomp が `setns` を
//!   拒否するため）。**準備したプロセス自身** が単一スレッドで呼ぶ（fork した子から呼ぶと別プロセスの
//!   スレッド数を読むため、core が準備時の pid との不一致を拒否する）。適用は不可逆で、失敗時は制限が
//!   部分的に載った不定状態のため、呼び出し側は続行せず終了する。「適用 → fork → execve」の順にする
//!   （制限は fork / execve を越えて継承される）。準備は不可逆な補助グループ消去を含むため、core の
//!   `spawn_exec_worker` の worker の中でしか得られない証跡 `ExecWorkerProof` を要求する（常駐側から呼べない。#1532）。順序の全体:
//!   `identify_pid1` → `prepare_cgroup_join` → 子 cgroup の作成 → `prepare_restrictions` → `join_cgroup` → `enter_namespaces` →
//!   `reapply_restrictions` → `require_exec_ready` → `spawn_exec_command`
//!   （seccomp の listener の受け渡し・SEC-4・SUP-6・#2385: `reapply_restrictions` の最後の seccomp の段で、worker が
//!   `NEW_LISTENER` 付きの filter を載せて listener を親へ渡し ACK を待つ。親は worker の終了を待つ **前** に受信・検証して
//!   ACK を返す〔`ExecOutcome::seccomp_listener` が証跡〕。失敗・不着・ACK 無しの成功は fail-closed で exec を拒否する。
//!   filter は `USER_NOTIF` 版で載り、応答者は **この親**（#2544。[`ExecResponder`]。受け取った後、worker の終了までの間に
//!   単一スレッドで通知ごとに期限つきで記録して `-EPERM` で応答する。応答者を続けられなくなったら listener を閉じて
//!   カーネルに `ENOSYS` で解かせる〔許可に倒れない〕。判断は `docs/design/audit-delivery.md` 9.4。集計は
//!   `ExecOutcome::seccomp_audit`））
//! - 再適用は、参加後の自プロセスの `/` が **launch 時に記録したコンテナの `/`**（[`identify_pid1`] に渡した記録の
//!   `launch_isolation` の `st_dev`・`st_ino`。ホスト側の bundle ディレクトリではなく launch の pivot 後の `/`）
//!   であることを照合してから適用する。不一致（pivot していない対象・`/` へ別のマウントが重ねられた対象・restart で
//!   記録し直していない対象）は違反 `exec_root_not_container_rootfs` で拒否し、何も適用しない（SEC-1。根拠は core の
//!   `exec/reapply.rs` のモジュール doc）。bundle は [`ExecTarget`] が特定時の記録から保持するため、別の記録の
//!   `config.json`・rootfs を取り違えない（bundle の rootfs はホスト側の固定と監査のために使い、`/` の照合の基準にしない）
//! - **完了は型で表す**: 再適用は rlimit（launch 時の記録）・capability 削減（OCI 既定集合）・`NO_NEW_PRIVS`・
//!   Landlock・seccomp を載せる（launch 経路と同じ順序。#503）。`ExecRestrictionReport` のフィールドは非公開で、
//!   crate の外から未適用の一覧を書き換えたり値を構築したりできない。exec へ進んでよいことの証跡は core の
//!   `ExecReady` で、[`require_exec_ready`]（core の `ExecRestrictionReport::into_complete`）だけが作る。
//!   core の `spawn_exec_command`（fork → `close_range` → `execveat`）は `ExecReady` を値で受け取り、
//!   `ExecRestrictionReport`・真偽値を受け取る入口はない（SEC-1）
//! - **コマンドの環境と補助グループ**（SEC-1・SEC-5・TASK-163 追補・#1457）: [`run_command_with_pidfd`] はコマンドを
//!   [`ExecRequest`]（コンテナ内の絶対パスか名前・argv・明示の環境変数）で受け取る。**環境変数の基底は呼び出し側から
//!   渡せず**、worker が対象の bundle の `config.json` の `process.env`（コンテナ定義。launch がエントリポイントへ
//!   渡すのと同じ出所）から組み立てる。呼び出し側が足せるのは、利用者がその exec に対して明示した値
//!   （`ExecRequest::with_env`。検証済みの `EnvVar`）だけで、`execveat` の envp はこの 2 つだけから作る。exec を
//!   起動したプロセス（CLI・supervisor）の環境は 1 つも渡らず、既定値の補完は端末の `TERM` だけ
//!   （`ExecRequest::with_terminal`。入口が `std::env::vars()` を渡す形は型で書けない。core の `exec/container_env.rs`）。補助グループは launch と同じく空にする（core の
//!   capability 削減が `setgroups(0)` を呼ぶ。exec を起動したプロセスのホスト側の補助グループを持ち越さない）。
//!   **消去は namespace へ参加する前にも行う**（[`prepare_restrictions`]・[`run_command_with_pidfd`] の準備の最後。不可逆。
//!   worker の証跡 `ExecWorkerProof` がなければ呼べない。#1532）:
//!   対象の user namespace へ入った後は `setgroups` が `deny` で消せなくなり、exec を起動したプロセス（root・
//!   `sudo` 経由・別のグループ集合のセッション）のグループをコンテナへ持ち込むため。消去できず `deny` も確認
//!   できなければ、参加せずに拒否する。起動者自身が既に `setgroups` を禁じた user namespace の中にいる場合
//!   （rootless）だけは残し、[`ExecOutcome`] の `supplementary_groups` に記録する（残るのは **exec を起動した
//!   プロセスの** 補助グループで、user namespace の作成者と同じとは限らない）。補助グループを持つ非特権の起動者が
//!   コンテナの所有者自身の場合に限り、参加前の消去は参加後へ回る（初期 user namespace で `CAP_SETGID` を持たないため。
//!   core の `exec/reapply.rs`。#1462）。別の user namespace へ参加したときは、補助グループの後・capability 削減の
//!   前に gid → uid を `process.user` の値へ揃えて読み戻す（rootless の exec。同じ user namespace では uid / gid を
//!   変更しない。launch は `uid_map` の結果として既に root）。`process.user` の非 root と `additionalGids` は
//!   対象の写像と照合して受け（core の `exec_user_from_config`。写像の外は `InvalidArgument`。#2770）、指定した
//!   補助グループを持たせた場合は結果が `applied`。[`ExecRequest::with_user`] の指定は `process.user` より優先し、
//!   同じ照合を通る（`additionalGids` は引き継がない。#2712）
//! - **`execve` 前の失敗とコマンドの終了を区別する**（REPAIR-3・TASK-163 追補・#1460）: [`ExecOutcome`] の `exit` は
//!   core の `ExecExit` で、`Command`（コマンドが起動して終了した）と `SetupFailed`（コマンドは起動していない。
//!   子が `execve` より前の手順か `execve` 自体で失敗した）を分ける。子の終了コード 125 / 126 / 127 は実行された
//!   コマンド自身も返し得るため、終了コードでは判定しない。子が close-on-exec の pipe で親へ知らせた内容で
//!   判定する（core の `exec/exec_command.rs`）。分離違反による拒否（ランタイム自身のバイナリ・インタープリタ経由・
//!   `/dev/null` の差し替え）は理由コードを持ち、呼び出し側が違反として記録できる（SEC-4。監査ログへの保存は
//!   下記「未実装」）。`SetupFailed` は子が報告した失敗の分類 `code`（ERR-1 コード。`execve` の後の失敗は errno を
//!   launch と同じ写像で分類したもの）も持つ。違反でない失敗（`violation: None`）は監査に記録しない（#2763）。
//!   子が失敗した手順の段 `step`（core の `ExecChildStep`。固定語彙）も持ち、worker の結果行では core の語彙で
//!   引き直す（未知の段は壊れた行）。段が分からない場合は `None`。メッセージは子から運ばず、段から固定の英文を引く
//!   （`ExecChildStep::message`）。fork の前の失敗（worker 側の `setns`・制限の再適用など）は `err` 行の
//!   `TraitError`（`exec stage <段名>: <message>`）で届き、`SetupFailed` には載らない（#2822）
//! - **rlimit は launch 時の記録を適用し、記録が無ければ拒否する**（SUP-12・SUP-6・TASK-169 追補・#1467・#1455）:
//!   launch は `--ulimit` の指定値に、指定の無い種別は launch 時点の実効値を足した全 16 種を `state.json` へ記録する
//!   （`StateRecord::rlimits`。トレイト契約 11。作る関数は core の `launch_rlimits_from_self`）。[`identify_pid1`] 系は
//!   記録が無い・全 16 種そろっていない場合を、pidfd を開く前に `FailedPrecondition`
//!   （`container has no recorded launch rlimits; refusing to exec`）で拒否する（分離違反ではなく前提条件の不備のため
//!   監査の違反としては記録しない。cgroup 配置が無いときと同じ扱い）。pid1 の現在の値（`/proc/<pid>/limits`）への
//!   縮退はしない。記録を [`ExecTarget`] が保持し、core の `prepare_exec_restrictions` へ渡す（別の記録の値と取り違えない）。
//!   pid1 が後から soft を上げ下げしても exec は記録の値で動く。core は適用を省かず、空・不完全な集合も拒否する（#1460）
//! - **launch 時の分離の記録を要求し、無ければ拒否する**（SUP-6・CORE-5・SEC-1・TASK-163 追補・#1468）: launch は
//!   コンテナの `/` の同一性と実際に適用した Landlock ルール（handled access・パスごとの許可）を 1 つの
//!   `LaunchIsolationRecord` にして `state.json` へ残す（`StateRecord::launch_isolation`。トレイト契約 12）。
//!   [`identify_pid1`] 系は記録が無い場合を、rlimit の記録の検査と同じ位置（pidfd を開く前）で `FailedPrecondition`
//!   （`container has no recorded launch isolation; refusing to exec`）で拒否する。壊れた記録は `FileStateStore` が
//!   読み込みの時点で `Internal` にする。記録を [`ExecTarget`] が保持し、core の `prepare_exec_restrictions` へ渡す。
//!   exec の Landlock は記録のルールだけから作り、launch の後に変わりうる `config.json` から導き直さない
//! - **コンテナから見える窓を閉じる**: exec の子は fork した時点でコンテナの PID namespace に入り、
//!   `close_range` までの間コンテナの procfs から見える。worker は開始時に自分を non-dumpable にし（core の
//!   `spawn_exec_worker`）、core の `spawn_exec_command` は non-dumpable でないプロセスからの fork を拒否する。
//!   同じ uid のコンテナ内プロセスが `/proc/<pid>/fd` 等からホスト側の fd へ届く経路を作らない
//!   （CVE-2016-9962 型の対策。SEC-1。詳細は core の `exec/exec_command.rs`）
//! - **制限は対象へ束縛される**: [`prepare_restrictions`] が対象 pid1 の mount namespace の識別子を記録し、
//!   [`reapply_restrictions`] が参加後の自プロセスのものと照合する。同じ rootfs を共有する別コンテナへ参加した
//!   場合は違反 `exec_joined_namespace_mismatch` で拒否し、何も適用しない（`/` の照合だけでは検出できない）
//! - **全体の上限時間**: [`run_command_with_pidfd`] は対象の特定から終了待ちまでの全体に上限時間を課す（REPAIR-5）。
//!   `setns`・cgroup join・制限の再適用・procfs / cgroupfs の読み書きは単一スレッドでブロックし得るため、
//!   同一プロセス内の期限確認では途中のハングを止められない。そこで **準備から実行までを worker プロセスへ
//!   隔離** する: 呼び出しプロセス（単一スレッド）が core の `spawn_exec_worker` で worker を fork し、全体の
//!   期限（worker 内の段の間の確認・fork 後の `wait_timeout` が使う期限と同じ）に猶予を足した時間で worker の
//!   終了を待つ。超過したら worker を `SIGKILL` して回収し、構造化された `Timeout` を返す。worker の結果
//!   （終了状態・適用件数、または `code` / `message`）は pipe の 1 行で返す。worker は `setns` 等で不可逆に
//!   状態を変えるが、変わるのは使い捨ての worker だけで、呼び出しプロセスの namespace・cgroup・制限は変わらない
//!   （コマンドは worker の子として実行される）。worker が起動後のコマンドを待つ間に強制終了された場合に
//!   コマンドを孤児として残さないよう、worker とコマンドはそれぞれ親の死亡シグナル（`SIGKILL`）を設定し、
//!   設定の後に親の生存を親の pidfd で確かめる（core の `spawn_exec_worker` / `spawn_exec_command`）。呼び出し
//!   プロセスの終了 → worker の停止 → コマンドの停止が連鎖する。**限界**: 実行されたコマンド自身は親の死亡
//!   シグナルを `prctl` で解除でき、コマンドがコンテナ内で作った子孫には届かない。そのため停止は下の
//!   「exec 用の子 cgroup」の `cgroup.kill` で行う（親死亡シグナルは多層防御として残す）
//! - **exec 用の子 cgroup と `cgroup.kill`**（SUP-6・SUP-4・REPAIR-5・CORE-4・TASK-163 追補・#1466）: コマンドだけを
//!   コンテナ cgroup 直下の子 cgroup（`exec-<nonce>`。nonce は呼び出しプロセスが exec ごとに生成）へ入れて実行し、
//!   期限切れ・中断・worker 異常終了のいずれでも `cgroup.kill` で子孫ごと止めて削除する。worker はコンテナ cgroup に
//!   留まる（`cgroup.kill` が worker を巻き込まず、期限切れを `Timeout` で返せる）。子 cgroup は
//!   [`prepare_cgroup_join`] の直後（`enter_namespaces` と再適用の前。再適用後の worker は Landlock で cgroupfs を
//!   開けない）に作り、fork した子が `execve` の前に自分を移す。親 cgroup の `memory.max`・`pids.max` 等は階層的に
//!   子孫へ掛かる（controller は子 cgroup に有効化しない）。`cgroup.kill`（Linux 5.14 以降）が使えなければ exec を
//!   拒否する（fail-closed）。**停止は 2 段**: worker は保持 fd への write で `cgroup.kill` する（コマンドの終了後・
//!   期限切れの停止。正常終了後も子孫を止める＝exec の終了後にコマンドの子孫を残さない。`sh -c 'daemon &'` 型の
//!   バックグラウンド化は exec の終了で止まる）。**削除と最終の停止は呼び出しプロセス**が、worker の終了後（どの
//!   経路でも）に記録から導いたコンテナ cgroup を開き直して行う（core の `remove_exec_child_cgroup`。冪等。
//!   待機は 5 秒の上限つき）。後始末の失敗は元のエラーへ併記し、成功を装わない。**限界と掃除**（#1596）: 呼び出し
//!   プロセス自身が `SIGKILL` された場合・後始末が上限を超えた場合は子 cgroup が残り得る。残骸は 2 つの時機で
//!   掃除する。**exec 開始時**（自分の子 cgroup を作る前。core の `sweep_stale_exec_child_cgroups`）は、プロセスの居ない
//!   空の `exec-*` のうち名前の pid の持ち主が居ないものだけを消し、プロセスの居るもの・持ち主が生きているものには
//!   触れない（並行する別の exec を壊さないため。割り切り）。**delete 前**（core の `ContainerCgroupRemover`）は
//!   コンテナが停止済みなので、直下の `exec-*` すべてを `cgroup.kill` で止めて消す（残るとコンテナ cgroup の
//!   `rmdir` が `EBUSY` になるため）。開始時の掃除の結果は `ExecOutcome::stale_exec_cgroups` に載せ、失敗は exec を
//!   止めずに記録する（exec 自体が失敗したときはエラーのメッセージへ併記する）
//! - 再適用の Landlock ルールは launch 時の記録から組み直す（上記。`config.json` から導き直さない）。記録の
//!   mount destination が稼働中の rootfs に無ければ Landlock の適用が失敗し、exec は拒否される（fail-closed）
//! - [`join_cgroup`] は呼び出しプロセスをコンテナの cgroup へ移す（`cgroup.procs` はスレッドグループ全体を
//!   移す）。supervisor 本体から呼ばず、委譲スコープの内側で動く exec 専用プロセスからのみ呼ぶ。
//!   失敗時は所属が不定のため、呼び出し側は続行せず終了する（fail-closed）。保持 fd は子が `execve` の前に
//!   `close_range` で閉じる（core の `exec/process.rs`）
//!
//! - **本番の記録先**（SEC-4・SUP-6・TASK-163 追補・#1594）: [`default_audit_sink`] が状態ルート（`StateRoot::resolve` の規則）
//!   を開き、`<状態ルート>/@audit.log` へ追記する core の `FileAuditSink`（主経路: ファイル、代替: カーネル監査）を返す。
//!   両経路が失敗したときの固定スキーマ 1 行の stderr 通知は sink が 1 回だけ出す責務を持ち、呼び出し側は
//!   `AuditDelivery::SinkFailed` を受けても二重に出さない。拒否は覆らない
//! - **`entrypoint_mode` の縮退は監査ログに残さない**（#1594 の判断）: 監査ログは分離違反の **試行** の記録で、
//!   現行方式への縮退は実行環境による方式の選択であり違反ではない。`AuditEvent::ExecTarget` は拒否専用で、載せるには
//!   層・ワイヤー DTO の変更が要る（#652 の共通ログ型と合わせて決める）。縮退の事実は worker の構造化ログ
//!   （`supervisor.exec` / `entrypoint_mode`。stderr が AF_UNIX socket のときだけ届く。#1698）と
//!   [`ExecOutcome::entrypoint_mode`]（確かな観測口）で観測できる。worker で sink の I/O を
//!   しない契約にも反する。entrypoint 種別の違反の記録は #1595
//! - **監査記録**（SEC-4・SUP-6・TASK-163 追補・#1465）: [`run_command_with_pidfd`] は監査の記録先 [`AuditSink`] を必須の
//!   引数に取り、exec の対象の拒否（種別 `exec_target`。理由 `exec_target_*`・`exec_root_not_container_rootfs`・
//!   `exec_joined_*`・`exec_target_pidfd_mismatch` の 10 種）を層 `exec_target` のレコードとして **1 拒否につき 1 件**
//!   記録する。worker の制限の準備で生じる rootfs の拒否（種別 `rootfs_pivot` の `rootfs_is_host_root`。worker 自身の
//!   `/` が bundle の rootfs と同じディレクトリ。SEC-1）も、core の `IsolationViolation::mount_audit_event` と同じ写像で
//!   層 `mount` のレコード（パスなし・理由コード `rootfs_is_host_root` つき。#1701）として
//!   1 拒否につき 1 件記録する（#1614 の事後監査の P2）。worker の `err` 行が運ぶ理由はこの 16 種（core の
//!   `ViolationReason::EXEC_WORKER_REASONS`）だけで、一覧と worker の経路のソースの一致は core の単体テストが固定する。
//!   `execve` 前の子の拒否（`ExecExit::SetupFailed` の `violation`。種別 `entrypoint` の 8 理由）も
//!   層 `entrypoint` のレコードとして 1 拒否につき 1 件記録し（#1595。worker の結果行で届いた `step` があれば
//!   `ExecChildStep::stage` で写した拒否の段を `stage` に載せる。無ければ載せない。#3209）、結果は [`AuditedOutcome::audit`] で返す
//!   （`SetupFailed` は `Err` ではなく `Ok` のまま返り、拒否は変わらない）。監査なしで通す入口は無い。記録点は worker の結果を復号した直後の **親プロセス（exec を起動したプロセス）** の 1 箇所で、
//!   worker の中では記録しない（worker は `setns` 後にコンテナの mount namespace と cgroup に入っており、そこで
//!   sink の I/O やロックを走らせると、ホストの監査ファイルのロックをコンテナの cgroup 内のプロセスが保持し得る
//!   ため）。記録の PID は記録を行った親プロセスのもの、時刻は親が worker の結果を受け取った時点（拒否から最大で
//!   exec の上限時間ぶん遅れ得る）。**載せるのは層・理由コード（静的トークン）・時刻・PID だけ** で、ホスト側
//!   パス・期待 cgroup パス・namespace 識別子・bundle パスは載せない（`AuditEvent::ExecTarget` がパスを持たない
//!   型）。worker から親へ渡す理由コードは許可リストで引き直した静的値だけを記録へ入れる（ログ注入の経路を作らない）。
//!   記録の成否で拒否は覆らない（fail-closed）。結果は [`AuditedRejection::delivery`] で返し、黙って捨てない。
//!   段単位の公開関数（[`identify_pid1`]・[`enter_namespaces`]・[`join_cgroup`]・[`reapply_restrictions`] 等）は
//!   単体では記録せず、記録するのは通しの入口だけ
//!
//! # `execve` を結線する前の 5 条件（#502 が残し、#503 で満たした）
//!
//! 1. 完了を型で強制する: core の `spawn_exec_command` は `ExecReady` だけを値で受け取る
//! 2. capability 削減と rlimit 適用を実装し、未適用の一覧は空
//! 3. 制限を exec の対象へ束縛する（mount namespace・子が入る PID namespace・所属 cgroup の照合）
//! 4. `setns` を伴う通し試験: `tests/exec.rs`（実機前提。AGENTS.md。rootful は root を要し、rootless〔`--rootless`。
//!    非 root・委譲 cgroup・Landlock ABI 6+。#1887〕と併せて、CI ではビルドのみで実行していない）。pivot 済みの対象へ参加した後の `/` が記録した `/` と一致することだけは、CI で実行する
//!    `tests/exec_setns_join.rs` が非特権の user namespace で照合する（bundle の rootfs と一致しない
//!    mount namespace 内で組み立てた rootfs の場合を含む）
//!    （既定の入口 [`identify_pid1`] が実 cgroup の記録から成功すること・別 instance と特定後の cgroup 移動を拒否
//!    することは、委譲 cgroup を要する実機前提の `tests/exec_identify_cgroup.rs` が照合する。#1464）
//! 5. exec 専用プロセス全体のタイムアウトと、`execve` 前の `close_range`（[`run_command_with_pidfd`] と core の
//!    `exec/exec_command.rs`）
//!
//! # 対象の固定: 起動時の pidfd と縮退経路（#1461）
//!
//! - **恒久策**: [`identify_pid1_with_pidfd`] / [`run_command_with_pidfd`] は、supervisor（起動ハンドル）が
//!   起動時（fork 直後・回収前）から保持する pidfd（`LaunchedProcess::launch_pidfd`）で対象を固定し、同一性を
//!   記録 pid との一致で確かめる。cgroup の所属に依存しないため、コンテナ内から cgroupfs に書ける構成でも
//!   兄弟コンテナの cgroup への偽装で別コンテナを対象にされない（SEC-1）。pidfd が得られない
//!   （未対応カーネル・seccomp・起動ハンドルなし）場合、この入口の内部では記録 pid へ縮退せず拒否する
//! - **縮退経路**: [`identify_pid1`]（段単位の API）と試験専用の通しの入口 `run_command`（`exec-test-support` feature の下だけ。
//!   既定ビルドには無く、呼ぶとコンパイルが通らない。#1617）は記録 pid から開き、cgroup の所属で同一性を照合する。
//!   本番の通しの入口は [`run_command_with_pidfd`] だけなので、supervisor 不在（孤児化・再起動後で起動時の pidfd を失った）
//!   場合の exec は現状拒否される（fail-closed）。この場合の方式の判断記録は `docs/design/exec-without-supervisor.md`（#2688・REPAIR-3。オーナー承認待ち。推奨は re-adopt で起動時の同一性の証跡と照合して pidfd を取り直し、それまでは拒否）。#514（TASK-165.5）は re-adopt・終了ポリシーだけを扱い、監視を引き継いだ supervisor が起動ハンドル（pidfd）を取り直すという前提を与えるにとどまる。healthcheck（#2441。`healthcheck::ExecHealthProbe` が exec 専用 helper 経由で呼ぶ）・CLI の exec（#2626）は supervisor が居る経路の本番の呼び出し元。この縮退経路は、「コンテナの中から
//!   cgroupfs に書けない」前提（core の `exec/setns.rs` のモジュール doc）が成り立つ間だけ使う。cgroupfs の
//!   マウント・cgroup namespace・`/sys/fs/cgroup` の bind mount を導入する変更は、この縮退経路を拒否へ切り替える
//!   こと
//!
//! - **記録 pid の意味（#1463）**: `LaunchedProcess::pid` / `launch_pidfd` はコンテナの PID 1 を指す契約で、
//!   中間プロセス（fork 親・rootless の代役 init 等）が記録された場合は `exec_target_not_nested_pid1` で拒否する。
//!   祖先の procfs を共有する構成は前提エラーで拒否する（根拠は core の `exec/setns.rs` のモジュール doc）
//!
//! # 未実装（REPAIR-3）
//!
//! - supervisor から別プロセスの exec 専用プロセスへ pidfd を渡す 1 段目は、2 つの呼び出し元とも実装済み。healthcheck は
//!   execve 越しの継承（helper の stdin へ pidfd の複製を渡す）で実装済み（#2441）。外部 CLI への `SCM_RIGHTS` も
//!   実装済み（#2626）: CLI の `exec` が supervisor の制御チャネルの ExecHandoverRequest（`control::protocol` の kind 6。
//!   接続元の uid の照合つき）で起動時 pidfd の複製を受け取り、単一スレッドの CLI プロセス自身が
//!   [`run_command_with_pidfd`] を呼ぶ（判断記録は `docs/design/exec-pidfd-handover.md`。案 A を 2026-11-03 にオーナーが承認）。
//!   CLI の exec では execve 越しの継承（専用の exec プロセスを supervisor が起動する方式）は採らない。fork 継承
//!   （[`run_command_with_pidfd`]）は pidfd を保持する単一スレッドのプロセスが呼ぶ場合に限り成立し、logs 捕捉スレッドを持つ
//!   supervisor 本体は直接呼べない（`setns` が拒否する）。**未実装**: 非 Linux の exec（plugin 経由。#1869 の設計・TASK-125）と、
//!   受け渡しの経路を実 pidfd・実コンテナで通す試験の実機での記録（人間担当。#1621 の系列）
//! - rootless の exec の通しの確認。user namespace への参加（[`enter_namespaces`] が、対象が別の user namespace に
//!   いるときだけ 5 種に先立って参加する。#1462）と参加後の資格情報は `tests/exec_setns_join.rs` が非特権の
//!   user namespace で照合する。制限の再適用を含む通し（Landlock ABI 6+）は実機前提の `tests/exec.rs` の
//!   rootless の場面（`--ignored --rootless`。#1887）が担うが、実機での実行結果の記録は人間担当の issue（#1621）で
//!   行う（記録が済むまで rootless での通しは未確認）
//! - コマンドの標準入出力の受け渡し。stdin・stdout・stderr の個別指定は実装済み（[`ExecStdio`]。#3757・SUP-6・CRI-6）で、
//!   healthcheck の出力取得は stdout / stderr を結合した 1 本の fd へ付け替える形（[`run_command_with_pidfd_output`]。#2441）。
//!   指定のない番号は `/dev/null`。pty（tty=true）は [`ExecLaunchIo::pty`] で対応（#4416。worker が再適用の後にコンテナの devpts から割り当て、親は応答者の刻みで master を非ブロッキングに受ける）。CLI の exec は pipe で渡し、`--tty` のときだけ端末を使う（#5863）。cwd は `config.json` の `process.cwd` で、[`ExecRequest::with_cwd`] で上書きできる（CLI は `--cwd`。#2712）。ユーザーは `config.json` の
//!   `process.user`（非 root と `additionalGids` を含む）を対象の写像と照合して受け（#2770）、[`ExecRequest::with_user`] で
//!   数値の uid・gid に上書きできる（CLI は `--user`。#2712）。名前での指定（#5864）と、CRI の Exec からの上書き（#680）は未対応
//! - **コマンドの SIGSYS 終了の補助記録**（SEC-4・ESC-06・REPAIR-5・#2236）: コマンドが SIGSYS で終了した
//!   （`ExecExit::Command(Signaled(31))`）と worker が回収して結果行で返したとき、親プロセスが層 `exit_signal` の
//!   レコードを 1 件記録し、結果を [`AuditedOutcome::exit_audit`] で返す（`audit` とは別の欄。結果は覆らない）。
//!   `target_pid` は結果行が運ぶコマンドの PID（[`ExecOutcome::command_pid`]。worker・親と同じ PID namespace の値）。
//!   **補助** であり、`SECCOMP_RET_KILL_PROCESS` の正の記録（syscall・arch）はカーネルの `AUDIT_SECCOMP` が担い、
//!   コマンド内の `kill(SIGSYS)` と区別できないため seccomp 由来とは断定しない。**未実装（REPAIR-3）**: コマンドの
//!   子孫の SIGSYS 終了は worker の子ではないため worker も親も観測できず、記録しない
//!   （`docs/design/audit-delivery.md` 9.1）
//! - 違反記録（SEC-4）の監査ログへの保存のうち、CLI の exec コマンド・TASK-161 の healthcheck（#492）から
//!   [`run_command_with_pidfd`] へ [`default_audit_sink`] の sink を渡す配線（healthcheck は #2441 で実装済み〔exec 専用 helper が `FileAuditSink` を直接使う〕、CLI の exec も #2626 で配線済み〔`default_audit_sink` で作れなければ exec しない〕）。supervisor の start 入口（`start_entry`）からは配線済み（#1717・#2481）。本番の
//!   `AuditSink` の実体（`FileAuditSink`）と生成の入口 [`default_audit_sink`] は実装済み（#1594）。層 `exec_target` と
//!   [`run_command_with_pidfd`] での 1 拒否 1 件の記録は実装済み（#1465）。`ExecOutcome::exit` が運ぶ `execve` 前の違反
//!   （`SetupFailed`。種別 `entrypoint`）の層 `entrypoint` での記録も実装済み（#1595）。launch 経路（本番 launcher の子）で
//!   同じ理由が生じたときの記録も配線済み（#2624。core の `launch_intermediate` が状態 pipe の exec 前の 2 行目〔`R`/`E`〕を
//!   読み、`exec::audit_entrypoint_violation` で記録して起動失敗にする。supervisor ではなく launcher の呼び出し元の
//!   `audit_sink` に書く）。`R` の後の `execveat` 自体の errno 由来の失敗は違反ではないため記録しない。
//!   status 無しの経路（`spawn_container` 系）の子は何も報告しない。worker の経路の違反（種別 `exec_target` の 12 理由と種別 `rootfs_pivot` の
//!   `rootfs_is_host_root`、bundle の rootfs の固定の種別 `mount_target` の `path_symlink_or_not_directory`・`path_missing`）と
//!   exec の子の違反（種別 `entrypoint` の 8 理由）は、いずれもこの入口で記録する（「監査記録」）。
//!   この入口の記録の対象外: 種別 `mount_target` の `target_moved` は launch の `pivot_root` 前だけで生じ、種別
//!   `rootfs_pivot` のうち `rootfs_is_host_root` 以外（`rootfs_moved` 等）は launch の `prepare_rootfs` / `pivot_root`
//!   だけで生じる（どちらも worker の結果行に載らず、載っても許可リスト外として拒否し記録しない）。worker の
//!   bundle の rootfs の固定（`load_exec_bundle` → core の `pin_bundle_rootfs_audited`）は、検証後の差し替えによる
//!   `path_symlink_or_not_directory`・`path_missing` を `RootfsPinError` で運び、`from_pin_error_staged` が末尾の目印つきの
//!   `TraitError`（`code`・文言は従来どおり）にして、他の worker の違反と同じ経路で層 `mount` に記録する（#1702）。
//!   bundle 自体や祖先の差し替え・I/O エラーは違反を運ばず記録しない。start の経路（core の `RootfsDir::pin`）は、
//!   `build_spec` が launcher の拒否の記録先（relay の閉じた表の理由として運ぶ）へ記録する（#2623。試験 `tests/start_rootfs_pin_audit_relay.rs`）。bundle は supervisor と同じ信頼境界にあるため、差し替えは境界の侵害の兆候。
//!   再起動を越えて残る置き場所・ローテーション・常時の二重記録も未実装（`FileAuditSink` の doc）
//! - launcher による記録の書き込み（`launch_rlimits_from_self` の結果を `StagePipeline::with_rlimits` と
//!   `CreateStateRequest::with_rlimits` の両方へ渡す結線）。本番の `start` は `process.rlimits` を `Unimplemented` で
//!   拒否しており、現状は Running の記録に rlimit が載らないため、exec は記録を要求して拒否する（REPAIR-3）
//! - launch 時の分離の記録の書き込みは、本番 launcher が `StagePipeline::with_landlock` へ渡す ruleset そのものから作り
//!   （`LaunchedProcess::launch_isolation`）、start の Running 更新と restart の Running(新 pid) 更新で書く結線済み
//!   （#2007）。記録を持たない launcher（偽の実装）では exec が記録なしで拒否する。本番 launcher による restart の
//!   再 launch は #2043 で成立する。overlay 等では子の pivot 後の `/` から作る必要がある。ルールの対象ごとの
//!   `(st_dev, st_ino)` の記録と照合（launch の子から親への状態 pipe が要る）も未実装（REPAIR-3）
//! - 実機前提の通し試験 `tests/exec.rs` の実行結果の記録（root を要し、CI ではビルドのみで実行していない）

mod command_pipe;

use std::io::Write as _;
use std::num::{NonZeroU8, NonZeroU32};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use fandhe_container_core::audit_log::{
    AuditDelivery, AuditSink, AuditedRejection, FileAuditSink, RECORD_WAIT_LIMIT,
    record_exit_signal_until,
};
use fandhe_container_core::exec::{
    ChildExit, ChildStdio, ContainerEnv, DiagnosticDelivery, ENTRYPOINT_MAX_ARGS,
    ENTRYPOINT_MAX_ENV, ENTRYPOINT_MAX_STRING_BYTES, ENTRYPOINT_MAX_TOTAL_BYTES,
    EntrypointExecMode, ExecCgroupJoin, ExecCgroupJoinReport, ExecCgroupName, ExecCgroupSweep,
    ExecChildCgroup, ExecChildStep, ExecCommand, ExecError, ExecExit, ExecListenerSender,
    ExecPtyReceiver, ExecPtySender, ExecReady, ExecRestrictionReport, ExecRestrictions,
    ExecWorkerProof, IsolationStage, ListenerReceipt, NamespaceJoinReport, Pid1Target, ProcessIds,
    PtyMaster, PtyReceipt, SealedCopyUnavailable, SupplementaryGroups, ViolationReason, WindowSize,
    emit_diagnostic_line_to, join_cgroup as core_join_cgroup, join_namespaces,
    prepare_cgroup_join as core_prepare_cgroup_join,
    prepare_exec_restrictions as core_prepare_exec_restrictions,
    reapply_restrictions as core_reapply_restrictions, record_entrypoint_rejection_at,
    record_exec_worker_rejection_at, remove_exec_child_cgroup, spawn_exec_command_with_stdio,
    spawn_exec_worker_with_listener, spawn_exec_worker_with_listener_and_pty,
    sweep_stale_exec_child_cgroups,
};
// `None` の入口（試験専用）だけが使う。無効の単独ビルドの unused_imports を避ける（#2640）。
#[cfg(feature = "exec-test-support")]
use fandhe_container_core::exec::spawn_exec_worker;
use fandhe_container_core::launch_isolation::LaunchIsolationRecord;
use fandhe_container_core::oci_runtime::{
    ContainerWorkingDir, OciConfig, RootfsDir, RootfsPinError, load_config,
    pin_bundle_rootfs_audited,
};
use fandhe_container_core::rlimits::Rlimits;
use fandhe_container_core::traits::{
    CgroupPlacement, ContainerId, ContainerState, ErrorCode, StateRecord, TraitError,
};

pub use command_pipe::{command_output_pipe, command_stdin_pipe};

use crate::container_options::env::EnvVar;
use crate::seccomp_notify::{
    CounterSnapshot, ExecResponder, ListenerSource, NotifyConfig, ServeEnd, report_lines,
};

/// 検証済みの exec 対象（コンテナ ID と、pidfd で固定した pid1、特定に使った記録の bundle）。
#[derive(Debug)]
pub struct ExecTarget {
    id: ContainerId,
    pid1: Pid1Target,
    /// pid1 の特定に使った記録の bundle。[`prepare_restrictions`] が `config.json` と rootfs をここから
    /// 取るため、pid1 を照合した記録と別の記録の設定で制限を組み立てることがない。
    bundle: std::path::PathBuf,
    /// pid1 の特定に使った記録の launch 時の rlimit（全 16 種。[`require_recorded_rlimits`] が検証済み）。
    /// [`prepare_restrictions`] が core へ渡す。bundle と同じく、別の記録の値と取り違えないよう特定時に確定する。
    rlimits: Rlimits,
    /// pid1 の特定に使った記録の launch 時の分離（`/` の同一性と Landlock ルール。
    /// [`require_recorded_launch_isolation`] が存在を確かめた）。[`prepare_restrictions`] が core へ渡す。
    launch_isolation: LaunchIsolationRecord,
    /// launch 時に適用した起動オプションの env 上書き(`KEY=VALUE`。SUP-12・#2713)。`config.json` の `process.env` の上に、
    /// exec 固有の指定([`ExecRequest::with_env`])より前に重ねる。launch と exec で同じ env を共有するため。
    /// 既定は空(従来どおり)。[`ExecTarget::with_launch_env`] で足す。
    launch_env: Vec<String>,
}

impl ExecTarget {
    /// launch 時の起動オプションの env 上書きを持たせる(検証済みの文書から取り出した `KEY=VALUE` の列。#2713)。
    ///
    /// 各要素の形式は実行時に [`ContainerEnv::with_var`] が改めて検証する(件数・長さ・形式)。
    #[must_use]
    pub fn with_launch_env(mut self, launch_env: Vec<String>) -> Self {
        self.launch_env = launch_env;
        self
    }

    /// 対象のコンテナ ID。
    pub fn id(&self) -> &ContainerId {
        &self.id
    }

    /// 検証済みの pid1。
    pub fn pid1(&self) -> &Pid1Target {
        &self.pid1
    }
}

/// `record` が稼働中で pid の記録を持つことを確かめ、記録 pid（候補）を返す。
fn running_pid(record: &StateRecord) -> Result<std::num::NonZeroU32, TraitError> {
    let status = record.status();
    match status.pid() {
        Some(pid) if status.state() == ContainerState::Running => Ok(pid),
        _ => Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "container is not running or has no recorded pid; cannot identify pid1",
        )),
    }
}

/// 記録が launch 時の rlimit を全 16 種そろえて持つことを確かめ、その複製を返す（SUP-12・SUP-6・#1467）。
///
/// 無い・不完全な場合は `FailedPrecondition`（固定の英語文言。パスや値を含めない）。launch より緩い rlimit のまま
/// exec させないための入口の検査で、pid1 の現在値への縮退はしない（fail-closed）。
fn require_recorded_rlimits(record: &StateRecord) -> Result<Rlimits, TraitError> {
    match record.rlimits() {
        Some(r) if r.is_complete() => Ok(r.clone()),
        _ => Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "container has no recorded launch rlimits; refusing to exec",
        )),
    }
}

/// 記録が launch 時の分離（`/` の同一性と Landlock ルール）を持つことを確かめ、その複製を返す
/// （SUP-6・CORE-5・SEC-1・TASK-163 追補・#1468）。
///
/// 無い場合は `FailedPrecondition`（固定の英語文言。パスや値を含めない）。`config.json` から導き直して続ける縮退や、
/// ホスト側の bundle ディレクトリとの照合への縮退はしない（fail-closed）。
fn require_recorded_launch_isolation(
    record: &StateRecord,
) -> Result<LaunchIsolationRecord, TraitError> {
    record.launch_isolation().cloned().ok_or_else(|| {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            "container has no recorded launch isolation; refusing to exec",
        )
    })
}

/// `record` の稼働中コンテナから pid1 を特定する。
///
/// `Running` かつ pid 記録ありでなければ `FailedPrecondition`。記録 pid は検証（pidfd 固定・直接入れ子の
/// PID 1・記録の cgroup 配置から導いた cgroup への所属・自分と別の pid / mnt namespace）を通ったときだけ
/// 採用する。期待 cgroup パスは core が記録の型（コンテナ ID・cgroup 配置）から組み立て、ここでは文字列を
/// 扱わない。
pub fn identify_pid1(record: &StateRecord) -> Result<ExecTarget, TraitError> {
    identify_pid1_staged(record).map_err(|e| e.error)
}

/// [`identify_pid1`] の本体。worker の経路から呼ばれ、違反の拒否には段を付ける（#3294）。
fn identify_pid1_staged(record: &StateRecord) -> Result<ExecTarget, WorkerError> {
    let pid = running_pid(record)?;
    // 記録 pid が別コンテナの PID 1 に再利用されていないことを、コンテナ固有の cgroup で確かめる
    // （pidfd だけでは記録上の元プロセスとの同一性を証明できない。SEC-1）。cgroup 配置の記録がなければ
    // 同一性を確認できないため拒否する（fail-closed）。
    let Some(placement) = record.cgroup() else {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "container has no recorded cgroup placement; cannot verify pid1 identity",
        )
        .into());
    };
    let rlimits = require_recorded_rlimits(record)?;
    let launch_isolation = require_recorded_launch_isolation(record)?;
    let id = record.status().id();
    let pid1 = Pid1Target::open(pid, id, placement, launch_isolation.pod_pid_ns())
        .map_err(from_exec_error_staged)?;
    Ok(ExecTarget {
        id: id.clone(),
        pid1,
        bundle: record.bundle().to_path_buf(),
        rlimits,
        launch_isolation,
        launch_env: Vec::new(),
    })
}

/// 起動時（fork 直後・回収前）から保持する pidfd で対象を固定して、`record` の稼働中コンテナから pid1 を
/// 特定する（SUP-6・SEC-1・CORE-1・TASK-163 追補・#1461）。
///
/// `pidfd` は起動ハンドルが保持するもの（`LaunchedProcess::launch_pidfd`。`None` なら呼び出し側が拒否する）。
/// [`identify_pid1`] が記録 pid から `pidfd_open` して cgroup の所属で同一性を照合するのに対し、こちらは
/// pidfd の指すプロセスが記録 pid と一致することを同一性の根拠にする（cgroup の所属に依存しない。cgroup の
/// 照合は多層防御として残る）。`pidfd` は複製して core へ渡す（呼び出し側の fd は閉じない。複製は
/// close-on-exec）。稼働中でない記録・cgroup 配置の記録なしは [`identify_pid1`] と同じく
/// `FailedPrecondition`。pidfd の不一致は違反 `exec_target_pidfd_mismatch` で拒否する。
pub fn identify_pid1_with_pidfd(
    record: &StateRecord,
    pidfd: BorrowedFd<'_>,
) -> Result<ExecTarget, TraitError> {
    identify_pid1_with_pidfd_staged(record, pidfd).map_err(|e| e.error)
}

/// [`identify_pid1_with_pidfd`] の本体。worker の経路から呼ばれ、違反の拒否には段を付ける（#3294）。
fn identify_pid1_with_pidfd_staged(
    record: &StateRecord,
    pidfd: BorrowedFd<'_>,
) -> Result<ExecTarget, WorkerError> {
    let pid = running_pid(record)?;
    let Some(placement) = record.cgroup() else {
        return Err(TraitError::new(
            ErrorCode::FailedPrecondition,
            "container has no recorded cgroup placement; cannot verify pid1 identity",
        )
        .into());
    };
    let rlimits = require_recorded_rlimits(record)?;
    let launch_isolation = require_recorded_launch_isolation(record)?;
    let owned = pidfd.try_clone_to_owned().map_err(|e| {
        TraitError::new(
            ErrorCode::Internal,
            format!("failed to duplicate the launch pidfd: {}", e.kind()),
        )
    })?;
    let id = record.status().id();
    let pid1 = Pid1Target::open_with_launch_pidfd(
        owned,
        pid,
        id,
        placement,
        launch_isolation.pod_pid_ns(),
    )
    .map_err(from_exec_error_staged)?;
    Ok(ExecTarget {
        id: id.clone(),
        pid1,
        bundle: record.bundle().to_path_buf(),
        rlimits,
        launch_isolation,
        launch_env: Vec::new(),
    })
}

/// 実機結合試験専用の入口: 期待 cgroup 絶対パスを呼び出し側から受け取って pid1 を特定する。
///
/// `exec-test-support` feature を付けたビルドにだけ存在し、既定のビルド（リリース成果物を含む）の公開 API には
/// 含まれない（core の `Pid1Target::open_with_cgroup_path` も同じ feature に限る）。コンテナ用 cgroup を
/// 作れない試験環境で `Pid1Target` 以降の成功経路を通すためのもので、期待値を記録から導かないため
/// 「記録したコンテナのプロセスであること」（SEC-1）の照合にはならない。本番経路は必ず [`identify_pid1`] を使う。
#[cfg(feature = "exec-test-support")]
pub fn identify_pid1_in(
    record: &StateRecord,
    expected_cgroup_path: &str,
) -> Result<ExecTarget, TraitError> {
    identify_pid1_in_staged(record, expected_cgroup_path).map_err(|e| e.error)
}

/// [`identify_pid1_in`] の本体（試験専用。段つき。#3294）。
#[cfg(feature = "exec-test-support")]
fn identify_pid1_in_staged(
    record: &StateRecord,
    expected_cgroup_path: &str,
) -> Result<ExecTarget, WorkerError> {
    let pid = running_pid(record)?;
    let rlimits = require_recorded_rlimits(record)?;
    let launch_isolation = require_recorded_launch_isolation(record)?;
    let pid1 = Pid1Target::open_with_cgroup_path(pid, expected_cgroup_path)
        .map_err(from_exec_error_staged)?;
    Ok(ExecTarget {
        id: record.status().id().clone(),
        pid1,
        bundle: record.bundle().to_path_buf(),
        rlimits,
        launch_isolation,
        launch_env: Vec::new(),
    })
}

/// SUP-6 の 5 種（pid / mnt / uts / ipc / net）の namespace へ参加する。対象が呼び出し側と別の user namespace に
/// いるとき（rootless）は、5 種に先立って user namespace にも参加する（#1462）。単一スレッドからのみ呼ぶこと。
pub fn enter_namespaces(target: &ExecTarget) -> Result<NamespaceJoinReport, TraitError> {
    enter_namespaces_staged(target).map_err(|e| e.error)
}

/// [`enter_namespaces`] の本体（段つき。#3294）。
fn enter_namespaces_staged(target: &ExecTarget) -> Result<NamespaceJoinReport, WorkerError> {
    join_namespaces(&target.pid1).map_err(from_exec_error_staged)
}

/// 対象のコンテナ cgroup を開き、参加に必要な fd を確保する。[`enter_namespaces`] の **前** に呼ぶ（SUP-6・#501）。
pub fn prepare_cgroup_join(target: &ExecTarget) -> Result<ExecCgroupJoin, TraitError> {
    prepare_cgroup_join_staged(target).map_err(|e| e.error)
}

/// [`prepare_cgroup_join`] の本体（段つき。#3294）。
fn prepare_cgroup_join_staged(target: &ExecTarget) -> Result<ExecCgroupJoin, WorkerError> {
    core_prepare_cgroup_join(&target.pid1).map_err(from_exec_error_staged)
}

/// 自プロセスをコンテナの cgroup へ参加させ、所属を確認する。exec 専用プロセスからのみ呼ぶこと
/// （契約はモジュール doc）。失敗時は続行せず終了すること。
pub fn join_cgroup(join: ExecCgroupJoin) -> Result<ExecCgroupJoinReport, TraitError> {
    join_cgroup_staged(join).map_err(|e| e.error)
}

/// [`join_cgroup`] の本体（段つき。#3294）。
fn join_cgroup_staged(join: ExecCgroupJoin) -> Result<ExecCgroupJoinReport, WorkerError> {
    core_join_cgroup(join).map_err(from_exec_error_staged)
}

/// コンテナの `config.json` から Landlock ruleset を作り、コンテナの rootfs を固定し、自プロセスの status fd・
/// 対象の mount namespace の識別子を確保し（rlimit は特定時の記録を使う）、**最後に自プロセスの補助グループを空にする**
/// （不可逆。namespace へ参加する前に消去するため。TASK-163 追補・#1457。契約はモジュール doc）。[`enter_namespaces`] の **前** に、再適用を
/// 行うプロセス自身が呼ぶ（SUP-6・#502・#503。契約はモジュール doc）。
///
/// `config.json` と rootfs は、`target` を特定した記録の bundle から取る（呼び出し側は記録を渡し直さない）。
/// rootfs は start と同じ検査（bundle 配下・symlink なし）で固定し、参加後の `/` と照合する基準にする。
/// Landlock 未対応カーネル・ルール生成失敗・rootfs を固定できない場合は拒否する（fail-closed。CORE-5・SEC-1）。
///
/// `worker` は core の `spawn_exec_worker` の worker の中でしか得られない証跡（[`ExecWorkerProof`]）。準備の最後に
/// 呼び出しプロセスの補助グループを不可逆に消すため、常駐側（supervisor 本体・CLI）から呼べないよう型で絞る
/// （#1532）。本番の `run_command` 系は worker の中で同じ core の関数を直接呼ぶ。
pub fn prepare_restrictions(
    worker: &ExecWorkerProof,
    target: &ExecTarget,
) -> Result<ExecRestrictions, TraitError> {
    let (config, rootfs) = load_exec_bundle(&target.bundle).map_err(|e| e.error)?;
    core_prepare_exec_restrictions(
        worker,
        &target.pid1,
        &config,
        &rootfs,
        &target.rlimits,
        &target.launch_isolation,
        None,
    )
    .map_err(from_exec_error)
}

/// exec の拒否を永続化する本番の記録先を作る（SEC-4・SUP-6・TASK-163 追補・#1594）。
///
/// `root_override` が `None` なら core の既定ルート解決に従い（`state::open_default_store` と同じ規則）、状態ストアを
/// 開いてから `<状態ルート>/@audit.log` を主経路とする `FileAuditSink` を返す。返す sink はファイルを開いたまま
/// 持たないので、fork 前に作っても worker へ fd は継承されない。[`run_command_with_pidfd`] / `run_command_in` の
/// `audit` へ渡す。Windows ホストでは core が設計上の拒否（`FailedPrecondition`）を返す（fail-closed。この module は Linux 限定のため参考）。supervisor の start 入口（`start_entry`）から
/// 配線済み（#1717・#2481）。healthcheck の exec 専用 helper（#2441）と CLI の `exec`（#2626）からも配線済み。
pub fn default_audit_sink(
    root_override: Option<std::path::PathBuf>,
) -> Result<FileAuditSink, TraitError> {
    FileAuditSink::open_in_state_root(root_override)
}

/// 稼働中コンテナの中で実行するコマンドの要求（コンテナ内の絶対パスか名前・argv・明示の環境変数。
/// SUP-6・SEC-1・TASK-163 追補・#1457）。
///
/// [`run_command_with_pidfd`] の入力。**環境変数の基底は呼び出し側から渡せない**: 基底は常に、対象の記録の bundle の
/// `config.json` の `process.env`（コンテナ定義。launch 経路がエントリポイントへ渡すのと同じ出所）で、worker が
/// 読み込んで組み立てる。呼び出し側が足せるのは、利用者がその exec に対して明示した値（[`Self::with_env`]。
/// CLI の `-e KEY=VALUE` 相当）だけで、検証済みの [`EnvVar`]（値なしの `-e KEY` によるホスト環境の継承を拒否する型。
/// `container_options::env`）でしか受け取らない。exec を起動したプロセスの環境は、exec されたコマンドへ
/// 1 つも渡らない（core の `exec/container_env.rs`）。
#[derive(Clone, PartialEq, Eq)]
pub struct ExecRequest {
    path: std::path::PathBuf,
    args: Vec<String>,
    env: Vec<EnvVar>,
    /// `env` の `KEY=VALUE` と NUL 終端ぶんの合計バイト数（上限検証用）。
    env_bytes: usize,
    /// 作業ディレクトリの上書き。`None` は `config.json` の `process.cwd`。
    cwd: Option<ContainerWorkingDir>,
    /// uid・gid の上書き。`None` は `config.json` の `process.user`。
    user: Option<ProcessIds>,
    /// 端末の初期の大きさ（[`Self::with_terminal`]）。`None` は [`EXEC_PTY_INITIAL_SIZE`]。
    terminal: Option<WindowSize>,
}

/// env の値は秘密を含み得るため Debug にはキーだけを出す（`EnvVar` の Debug に依存しない多層の防御。SEC-4・#3805）。
/// argv は cmdline・監査の文脈に元から現れるので出す。
impl std::fmt::Debug for ExecRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let keys: Vec<&str> = self.env.iter().map(EnvVar::key).collect();
        f.debug_struct("ExecRequest")
            .field("path", &self.path)
            .field("args", &self.args)
            .field("env_keys", &keys)
            .field("env_bytes", &self.env_bytes)
            .field("cwd", &self.cwd)
            .field("user", &self.user)
            .field("terminal", &self.terminal)
            .finish()
    }
}

impl ExecRequest {
    /// 検証して作る。`path` はコンテナ内の絶対パスか `/` を含まない名前、`args`（argv）は 1 件以上で NUL を含まない
    /// （違反は `InvalidArgument`。fork する前に呼び出しプロセスで拒否する）。名前は worker が setns した後に、
    /// コンテナ定義と明示の env を重ねた `PATH` で探す（`ExecCommand::new`。SUP-6・#4941）。
    pub fn new<P, A>(path: P, args: A) -> Result<Self, TraitError>
    where
        P: Into<std::path::PathBuf>,
        A: IntoIterator,
        A::Item: Into<String>,
    {
        let invalid = |message: &str| {
            TraitError::new(
                ErrorCode::InvalidArgument,
                stage_message(IsolationStage::Validate, message),
            )
        };
        // 件数・1 要素・合計の上限は、集めながら確かめる（上限を超えた時点で打ち切り、無制限のイテレータからも
        // 確保し続けない）。上限は core の `Entrypoint` と同じ値で、環境を含めた合計は worker が改めて検証する。
        let mut collected: Vec<String> = Vec::new();
        let mut total = 0usize;
        for arg in args {
            if collected.len() >= ENTRYPOINT_MAX_ARGS {
                return Err(invalid("argv has too many elements"));
            }
            let arg: String = arg.into();
            let size = arg.len().saturating_add(1);
            total = total.saturating_add(size);
            if size > ENTRYPOINT_MAX_STRING_BYTES || total > ENTRYPOINT_MAX_TOTAL_BYTES {
                return Err(invalid("argv exceeds the size limit"));
            }
            collected.push(arg);
        }
        let request = Self {
            path: path.into(),
            args: collected,
            env: Vec::new(),
            env_bytes: 0,
            cwd: None,
            user: None,
            terminal: None,
        };
        // パス・argv の書式は、環境を足す前の時点で確かめる。名前の探索に要る `PATH` はまだ無いため仮の値を置く
        // （本当の `PATH` の有無は worker が `command` で確かめる）。
        let shape = ContainerEnv::empty()
            .with_var("PATH", "/")
            .map_err(from_exec_error)?;
        request.command(&shape)?;
        Ok(request)
    }

    /// 利用者がこの exec に対して明示した環境変数を足す（コンテナ定義の同じ KEY を上書きする。指定順で後勝ち）。
    ///
    /// 件数（`ENTRYPOINT_MAX_ENV`）・合計のバイト数の上限を、複製する前に確かめる（超える場合は `InvalidArgument` で、
    /// 何も足さない）。コンテナ定義の環境・argv を含めた合計は worker が改めて検証する。
    pub fn with_env(mut self, vars: &[EnvVar]) -> Result<Self, TraitError> {
        let invalid = |message: &str| {
            TraitError::new(
                ErrorCode::InvalidArgument,
                stage_message(IsolationStage::Validate, message),
            )
        };
        if self.env.len().saturating_add(vars.len()) > ENTRYPOINT_MAX_ENV {
            return Err(invalid("too many env elements"));
        }
        let added = vars.iter().fold(0usize, |acc, var| {
            acc.saturating_add(var.key().len())
                .saturating_add(var.value().len())
                .saturating_add(2)
        });
        let total = self.env_bytes.saturating_add(added);
        if total > ENTRYPOINT_MAX_TOTAL_BYTES {
            return Err(invalid("the env exceeds the total size limit"));
        }
        self.env.extend_from_slice(vars);
        self.env_bytes = total;
        Ok(self)
    }

    /// この exec の作業ディレクトリを指定する（省略時は `config.json` の `process.cwd`。OCI-1・SUP-6・#2712）。
    ///
    /// - 前提: コンテナ内の絶対パス。相対パス・`..`・`\`・NUL を含む値は `InvalidArgument`（launch と同じ規則）
    /// - 不在・symlink・非ディレクトリは、worker がコンテナへ参加した後に段 `working_dir` で拒否する
    pub fn with_cwd(mut self, cwd: &std::path::Path) -> Result<Self, TraitError> {
        let cwd = ContainerWorkingDir::parse(cwd).ok_or_else(|| {
            TraitError::new(
                ErrorCode::InvalidArgument,
                stage_message(
                    IsolationStage::Validate,
                    "the exec cwd must be a normalized absolute path without .. components",
                ),
            )
        })?;
        self.cwd = Some(cwd);
        Ok(self)
    }

    /// この exec の uid・gid を数値で指定する（省略時は `config.json` の `process.user`。SUP-6・SEC-5・#2712）。
    ///
    /// - `process.user` の `additionalGids` は引き継がず、補助グループは空にする。写像が `setgroups` を禁じている（単一 ID）
    ///   ときは消せず、起動者のものが残る（`additionalGids` の無い `process.user` と同じ。`supplementary_groups` に記録）
    /// - ここでは検証しない。対象の写像の外の値は、worker がコンテナへ参加する前に `InvalidArgument`（段 `validate`）で拒否する
    /// - capability の許可集合は変わらない。uid 0 を指定したコマンドは、コンテナに許した集合（launch の記録）を持つ
    pub fn with_user(mut self, user: ProcessIds) -> Self {
        self.user = Some(user);
        self
    }

    /// 端末で動かすコマンドの、端末の初期の大きさを指定する（SUP-6・#5863）。[`ExecLaunchIo::pty`] と一緒に使う。
    ///
    /// - 大きさはコマンドの fork より前に設定する。起動直後に 1 回だけ大きさを読むコマンド（`ls` 等）にも正しく見える
    /// - `TERM` がコンテナ定義・launch 時の上書き・[`Self::with_env`] のどれにも無ければ `TERM=xterm` を足す（Docker と同じ）
    pub fn with_terminal(mut self, size: WindowSize) -> Self {
        self.terminal = Some(size);
        self
    }

    /// コンテナ内の絶対パス、または `PATH` で探す名前。
    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// `base`（コンテナ定義の環境）へ明示の上書きを重ねて、core のコマンドを組み立てる。
    fn command(&self, base: &ContainerEnv) -> Result<ExecCommand, TraitError> {
        let mut env = self
            .env
            .iter()
            .try_fold(base.clone(), |env, var| {
                env.with_var(var.key(), var.value())
            })
            .map_err(from_exec_error)?;
        if self.terminal.is_some() && env.get("TERM").is_none() {
            env = env.with_var("TERM", "xterm").map_err(from_exec_error)?;
        }
        ExecCommand::new(&self.path, &self.args, &env).map_err(from_exec_error)
    }
}

/// rlimit → capability 削減 → `NO_NEW_PRIVS` → Landlock → seccomp を自プロセスへ不可逆に適用する。
/// [`enter_namespaces`] と [`join_cgroup`] の **後**、準備したプロセス自身から単一スレッドで呼ぶ（SUP-6・#502・#503）。
/// 適用の前に、参加後の mount namespace が準備時の対象のものであること・参加後の `/` が記録したコンテナの
/// rootfs であることを照合し、不一致なら何も適用せず拒否する。失敗時は制限が部分的に載った不定状態のため、
/// 続行せず終了すること。
///
/// `execve` へ進んでよいことの証跡は [`require_exec_ready`] が返す `ExecReady` だけで、戻り値そのものは
/// exec の許可に使えない（SEC-1）。
pub fn reapply_restrictions(
    restrictions: ExecRestrictions,
) -> Result<ExecRestrictionReport, TraitError> {
    reapply_restrictions_staged(restrictions).map_err(|e| e.error)
}

/// [`reapply_restrictions`] の本体（段つき。#3294）。
fn reapply_restrictions_staged(
    restrictions: ExecRestrictions,
) -> Result<ExecRestrictionReport, WorkerError> {
    core_reapply_restrictions(restrictions).map_err(from_exec_error_staged)
}

/// 再適用の結果を、exec へ進んでよいことの証跡 `ExecReady` に変える（SUP-6・SEC-1・#502）。
///
/// launch 経路と同じ制限のうち未適用のものが 1 つでも残っていれば `FailedPrecondition`。#503 で capability 削減と
/// rlimit 適用を実装したため、通常の再適用の結果は成功する。fork / execve の入口（[`run_command_with_pidfd`] が呼ぶ
/// core の `spawn_exec_command`）は、この関数が返す `ExecReady` を値で受け取る（契約はモジュール doc）。
pub fn require_exec_ready(report: ExecRestrictionReport) -> Result<ExecReady, TraitError> {
    require_exec_ready_staged(report).map_err(|e| e.error)
}

/// [`require_exec_ready`] の本体（段つき。#3294）。
fn require_exec_ready_staged(report: ExecRestrictionReport) -> Result<ExecReady, WorkerError> {
    report.into_complete().map_err(from_exec_error_staged)
}

/// [`run_command_with_pidfd`] の結果（将来拡張できる構造。REPAIR-3）。
///
/// コマンドの終了状態と、exec プロセスへ載せた制限の件数（実行前に確認した証跡の要約）を持つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExecOutcome {
    /// コマンドの結果。`Command` はコマンドが起動して終了した状態、`SetupFailed` はコマンドが起動して
    /// いない（子が `execve` より前の手順か `execve` 自体で失敗した。終了コードは 125 / 126 / 127）ことを表す
    /// （TASK-163 追補・#1460）。終了コード 125〜127 はコマンド自身も返し得るため、終了コードではなくこの区別で
    /// 判定すること（healthcheck は `Command` の非 0 を不健全、`SetupFailed` を実行基盤側の失敗として扱える）。
    /// 分離違反による拒否（ランタイム自身のバイナリ・インタープリタ経由・`/dev/null` の差し替え）は理由を持つ。
    pub exit: ExecExit,
    /// コマンドの子の PID。**worker（回収した側）の PID namespace の値**で、worker は `pid_for_children` だけを
    /// コンテナの PID namespace へ移すため、exec の親プロセスと同じ PID namespace の値になる（`/proc/<pid>` で引ける）。
    /// コマンドを起動していない（`SetupFailed`）ときは `None`。補助の `exit_signal` 監査の `target_pid` に使う
    /// （SEC-4・ESC-06・#2236）。
    pub command_pid: Option<NonZeroU32>,
    /// exec プロセスへ適用した rlimit の種別数（launch 時の記録。子へ持ち越した `RLIMIT_FSIZE` を除き通常は 15）。
    pub rlimits_applied: usize,
    /// 子へ持ち越した rlimit の種別数（`RLIMIT_FSIZE`。0 か 1。#1531）。exec の子が `execveat` の前に適用して読み戻し、
    /// 失敗すればコマンドは起動しない（`exit` は `SetupFailed`）。`rlimits_applied` との和が対象の rlimit の種別数。
    pub rlimits_deferred: usize,
    /// bounding set から落とした capability の数。
    pub capability_bounding_dropped: usize,
    /// 追加した Landlock ルール数。
    pub landlock_rules: usize,
    /// 適用した seccomp の BPF 命令数。
    pub seccomp_instructions: usize,
    /// 補助グループの扱いの結果（既定は launch と同じく空にする。`setgroups` が `deny` の user namespace では残して
    /// 記録する。TASK-163 追補・#1457。`process.user.additionalGids` が非空なら適用して `Applied`。#2770）。
    pub supplementary_groups: SupplementaryGroups,
    /// エントリポイントの実行方式（封印した複製か現行方式と、現行方式を選んだ理由。オーナー判断 2026-10-09
    /// 「条件付き切り替え」・#1531・REPAIR-4）。同じ値を worker が構造化ログ（`supervisor.exec` の `entrypoint_mode`）に出す
    /// （出力先が AF_UNIX socket の場合のみ。#1698）。
    ///
    /// 縮退（現行方式）は分離違反ではないため監査ログには記録しない（#1594。モジュール doc「本番の記録先」）。
    pub entrypoint_mode: EntrypointExecMode,
    /// exec 開始時に行った、残った `exec-*` 子 cgroup の掃除の結果（#1596・SUP-6）。呼び出しプロセスが worker の
    /// 結果を受けた後で載せる値で、worker の結果行には含まれない。掃除を行わなかった場合は既定値（未実施）。
    pub stale_exec_cgroups: ExecCgroupSweep,
    /// worker が seccomp の listener を親へ渡し、親が検証して ACK を返したか（SEC-4・SUP-6・#2385。監査配送の受け渡しの
    /// 証跡）。本番の通しの入口（[`run_command_with_pidfd`]）の成功結果は常に `Verified`（受け渡しに失敗すれば exec は
    /// 拒否され、成功結果に至らない）。worker の結果行には含まれず、親が載せる。
    pub seccomp_listener: ExecListenerHandover,
    /// 親の応答者が seccomp の通知に応答した結果（SEC-4・SUP-6・#2544。受け渡しの証跡 `seccomp_listener` とは別）。
    /// worker の結果行には含まれず、親が載せる。応答者のいない経路は [`ExecSeccompAudit::NOT_APPLICABLE`]。
    pub seccomp_audit: ExecSeccompAudit,
}

/// [`ExecSeccompAudit::responder`] の値（将来拡張できる構造。REPAIR-3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecResponderState {
    /// 応答者のいない経路（試験専用の入口・worker の結果行の復号直後の既定値）。
    NotApplicable,
    /// 応答者が worker の終了（または利用者の消滅）まで務めた。
    Served,
    /// 応答者を続けられなくなった（待機・受信・応答の送信の失敗、または応答者が不在）。listener を閉じ、以後の拒否された
    /// syscall はカーネルが `ENOSYS` で返した（許可には倒れない）。集計は構造化ログ（`seccomp_audit_*`）にも出る。
    Lost,
}

/// 親の応答者の結果（SEC-4・SUP-6・#2544）。`Copy` の証跡で、記録できた拒否の件数などを具体値で持つ。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExecSeccompAudit {
    /// 応答者の状態。
    pub responder: ExecResponderState,
    /// 集計（`recorded` が記録先へ届いた拒否の件数。1 拒否 1 件）。
    pub counts: CounterSnapshot,
}

impl ExecSeccompAudit {
    /// 応答者のいない経路の値。
    pub const NOT_APPLICABLE: Self = Self {
        responder: ExecResponderState::NotApplicable,
        counts: CounterSnapshot {
            recorded: 0,
            suppressed: 0,
            late: 0,
            unrecorded: 0,
            unrecorded_fork_again: 0,
            target_gone: 0,
            pid_unresolved: 0,
            respond_failed: 0,
            wait_failed: 0,
            receive_failed: 0,
        },
    };
}

/// [`ExecOutcome::seccomp_listener`] の値（将来拡張できる構造。REPAIR-3）。
///
/// `Copy` の証跡で、listener そのもの（`SeccompListener` は `Clone` を持たない）は載せない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecListenerHandover {
    /// 受け渡しの対象外の経路（試験専用の入口・worker の結果行の復号直後の既定値）。
    NotApplicable,
    /// 検証済みの listener を受け取り、ACK を返した（応答者は親。結果は [`ExecOutcome::seccomp_audit`]。#2385・#2544）。
    Verified,
}

/// [`run_command_with_pidfd`] 系の成功側の戻り値: コマンドの結果と、`execve` 前の拒否の監査記録の結果（SEC-4・SUP-6・#1595）。
///
/// `ExecOutcome` は worker から pipe 越しに復号した値で `Copy`。`AuditDelivery` は親が記録した後に決まる値で
/// worker は埋められないため、`ExecOutcome` のフィールドにせず親側の包み型で返す（REPAIR-2）。
///
/// 移行: 旧 `Ok(o)` は `Ok(AuditedOutcome { outcome, audit, .. })` で受け、`o.exit` は `o.outcome.exit` で参照する。
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuditedOutcome {
    /// worker の結果（記録の成否に関わらず元のまま。`SetupFailed` は拒否のまま維持される）。
    pub outcome: ExecOutcome,
    /// 監査記録の結果。`SetupFailed` に違反の理由があれば 1 件記録して `Recorded` / `SinkFailed`、
    /// それ以外（コマンドが起動した・理由のない `SetupFailed`）は `NotApplicable`（記録 0 件）。
    pub audit: AuditDelivery,
    /// コマンドが SIGSYS で終了したときの補助の `exit_signal` 監査（層 `exit_signal`）の結果（SEC-4・ESC-06・#2236）。
    /// SIGSYS で終了した（`ExecExit::Command(Signaled(31))`）ときだけ 1 件記録して `Recorded` / `SinkFailed` /
    /// `RecordUnavailable`、それ以外は `NotApplicable`（記録 0 件）。`audit`（`execve` 前の拒否の記録）とは別の欄で、
    /// 意味の違う記録を 1 欄に混ぜない。
    ///
    /// 補助である: `SECCOMP_RET_KILL_PROCESS` で終了したコマンドは自分では記録を書けず、正の記録（syscall・arch）は
    /// カーネルの `AUDIT_SECCOMP` が担う。コマンド内の `kill(SIGSYS)` と区別できないため seccomp 由来とは断定しない。
    /// コマンドの子孫の SIGSYS 終了は worker から見えず、記録できない（`docs/design/audit-delivery.md` 9.1）。
    pub exit_audit: AuditDelivery,
}

/// 準備から fork までの全体の期限（REPAIR-5）。各段の間で残りを確かめ、超過したら次の段へ進まず `Timeout`。
#[derive(Debug, Clone, Copy)]
struct Deadline {
    at: Instant,
}

impl Deadline {
    /// `timeout` 後を期限にする（`Instant` の加算が溢れる極端に長い指定は、7 日に丸める）。
    fn after(timeout: Duration) -> Self {
        const MAX: Duration = Duration::from_secs(7 * 24 * 60 * 60);
        let now = Instant::now();
        let at = now
            .checked_add(timeout.min(MAX))
            .unwrap_or_else(|| now + MAX);
        Self { at }
    }

    /// 期限内なら残り時間、超過なら `Timeout`（`step` は失敗した段の名前。メッセージへ載せる）。
    fn remaining(&self, step: &'static str) -> Result<Duration, TraitError> {
        let remaining = self.at.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TraitError::new(
                ErrorCode::Timeout,
                format!("exec timed out before {step}"),
            ));
        }
        Ok(remaining)
    }
}

/// 縮退経路（記録 pid から開き cgroup の所属で同一性を照合する [`identify_pid1`]）で通す試験専用の入口
/// （SUP-6・SEC-1・TASK-163 追補・#1617 の P3）。
///
/// `exec-test-support` feature を付けたビルドにだけ存在し、既定のビルド（リリース成果物を含む）の公開 API
/// には含まれない。pidfd を持つ呼び出し側がこちらを誤って選べないよう、型（存在そのもの）で防ぐ。本番の通しの
/// 入口は [`run_command_with_pidfd`] だけで、契約（順序・`timeout`・単一スレッド・`audit`・`AuditedRejection`）は
/// そちらの doc に書く。記録・照合の経路は本番と共有で、対象特定だけが異なる。
#[cfg(feature = "exec-test-support")]
pub fn run_command(
    record: &StateRecord,
    request: &ExecRequest,
    timeout: Duration,
    audit: &dyn AuditSink,
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    let deadline = Deadline::after(timeout);
    // 稼働中でない記録は、fork せず呼び出しプロセスで拒否する（副作用なし。記録の対象外）。
    running_pid(record).map_err(AuditedRejection::not_applicable)?;
    let sweep = sweep_before_create(record);
    let name = ExecCgroupName::unique();
    let result = run_owning_child_cgroup(
        deadline,
        exec_responder(record, audit),
        None,
        None,
        || create_child_cgroup(record, &name),
        || cleanup_child_cgroup(record, &name),
        |proof, child, sender, pty_sender| {
            let target = identify_pid1_staged(record)?;
            run_with_target(
                proof,
                &target,
                request,
                deadline,
                child,
                (sender, pty_sender),
                WorkerIo {
                    stdio: ExecStdio::NONE,
                    signal_tx: None,
                    tty: false,
                },
            )
        },
    );
    audit_worker_result(
        attach_sweep(result, sweep),
        Some(record.status().id()),
        audit,
    )
}

/// SIGSYS のシグナル番号。Linux の x86_64・aarch64 とも 31（core の launcher の回収点の記録と同じ値。#2236）。
const SIGSYS: i32 = 31;

/// worker の結果を受け、拒否なら 1 件記録して返す（親プロセス側の記録点。SEC-4・SUP-6・#1465・#1595）。
///
/// - `Err` で worker の経路の違反の理由があれば 1 件記録する（core の `record_exec_worker_rejection`）。種別
///   `exec_target` は層 `exec_target`（理由コードつき）、種別 `rootfs_pivot` の `rootfs_is_host_root`（worker 自身の
///   `/` が bundle の rootfs と同じ。`prepare_exec_restrictions` の拒否）は層 `mount`（パスなし・理由コードつき。core の
///   `IsolationViolation::mount_audit_event` と同じ写像）
/// - `Ok` で `SetupFailed { violation: Some(_) }` なら層 `entrypoint` で 1 件記録する。`Ok` のまま返し、
///   記録の成否で結果は変わらない（`AuditedOutcome::audit` に結果を載せる）
/// - 1 つの拒否が写る層は 1 つだけ（`err` 行と `ok` 行の理由の一覧は交わらない。core の
///   `exec/violation_scan.rs` の単体テストが固定する）
/// - コマンドが SIGSYS で終了したら、補助の `exit_signal` を 1 件記録して `AuditedOutcome::exit_audit` に結果を載せる
///   （#2236。`audit` の欄とは別。結果は変えない）
/// - 違反の理由を持たないもの（タイムアウト・システムエラー・前提不成立・コマンドの終了）は記録せず `NotApplicable`
/// - `container` は記録の `container_id` に載せる検証済みの ID（公開の入口は `record.id()` を渡す）。記録の `pid` は
///   この親プロセスのもので、worker・コンテナ内のコマンド・pid1 ではない。対象 pid1 の PID は未検証の候補しか
///   無いため載せない（#1618）
fn audit_worker_result(
    result: Result<ExecOutcome, WorkerFailure>,
    container: Option<&ContainerId>,
    audit: &dyn AuditSink,
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    match result {
        Ok(outcome) => match outcome.exit {
            ExecExit::SetupFailed {
                violation: Some(reason),
                step,
                ..
            } => {
                // 段は worker の結果行で届いた `ExecChildStep` を launch と同じ語彙へ写す（届かなければ載せない。#3209）。
                let stage = step.map(ExecChildStep::stage);
                let rejected =
                    record_entrypoint_rejection_at(outcome, reason, stage, container, audit);
                Ok(AuditedOutcome {
                    outcome: rejected.error,
                    audit: rejected.delivery,
                    exit_audit: AuditDelivery::NotApplicable,
                })
            }
            ExecExit::Command(ChildExit::Signaled(SIGSYS)) => {
                // 補助の記録。親（単一スレッドの exec 専用プロセス）で worker の回収後に 1 回だけ出す。
                let exit_audit = match outcome.command_pid {
                    Some(pid) => record_exit_signal_until(
                        SIGSYS,
                        pid.get(),
                        container,
                        audit,
                        // ロック待ちから応答待ちまでを 1 つの絶対期限で縛る（REPAIR-5）。
                        Some(std::time::Instant::now() + RECORD_WAIT_LIMIT),
                    ),
                    None => AuditDelivery::NotApplicable,
                };
                Ok(AuditedOutcome {
                    outcome,
                    audit: AuditDelivery::NotApplicable,
                    exit_audit,
                })
            }
            _ => Ok(AuditedOutcome {
                outcome,
                audit: AuditDelivery::NotApplicable,
                exit_audit: AuditDelivery::NotApplicable,
            }),
        },
        Err(failure) => Err(match failure.violation {
            Some(reason) => record_exec_worker_rejection_at(
                failure.error,
                reason,
                failure.stage,
                container,
                audit,
            ),
            None => AuditedRejection::not_applicable(failure.error),
        }),
    }
}

/// 稼働中コンテナ `record` の中で `request` のコマンドを実行し、終了を待つ。本番の通しの入口（SUP-6・TASK-163.4・#503・#1461）。
///
/// 対象の特定は [`identify_pid1_with_pidfd`]（起動時から保持する pidfd で pid1 を固定。SEC-1・CORE-1・TASK-163 追補・#1461）。
/// pidfd を必須の引数にしているため、pidfd が得られない（未対応カーネル・seccomp・起動ハンドルなし）ときは呼べず、
/// exec は拒否される（fail-closed）。縮退経路の入口 `run_command` は `exec-test-support` feature の試験専用で、
/// 既定ビルドには存在せず、呼ぶとコンパイルが通らない。supervisor 不在時（孤児化・再起動後）の exec の再設計（担当は #2688。#514 は re-adopt・終了ポリシーのみ）と
/// 本番の呼び出し元のうち healthcheck は #2441 で実装済み（exec 専用 helper が [`run_command_with_pidfd_output`] を呼ぶ）、CLI の exec は #2626 で配線済み（制御チャネルで受け取った pidfd を渡す。モジュール doc）。
///
/// コマンドの環境は、記録の bundle の `config.json` の `process.env` へ `request` の明示の指定を重ねたもので、
/// 呼び出しプロセスの環境は使わない（TASK-163 追補・#1457。契約はモジュール doc）。
///
/// 順序は固定: [`identify_pid1_with_pidfd`] → [`prepare_cgroup_join`] → [`prepare_restrictions`] → [`join_cgroup`] →
/// [`enter_namespaces`] → [`reapply_restrictions`] → [`require_exec_ready`] → core の `spawn_exec_command`
/// （fork → 子で `close_range` → `execveat`）→ `wait_timeout`。
/// 制限は fork / execve を越えて子へ継承される（「適用 → fork → execve」）。
///
/// worker は fork で親の fd を継承するため、pidfd は呼び出しプロセスが保持するものをそのまま worker が使う
/// （追加の syscall なし）。pidfd はコンテナ内コマンドへ渡らない（core が `execveat` の前に `close_range` で閉じ、
/// 複製は close-on-exec）。別プロセスの CLI へ渡す 1 段目は制御チャネルの `SCM_RIGHTS`（#2626）で実装済み、execve 越しの継承は未実装
/// （モジュール doc）。
///
/// `timeout` は準備から終了待ちまでの全体の上限（REPAIR-5）。段の間で期限を確かめ、fork 後は残り時間で
/// `wait_timeout` する（期限超過は子を `SIGKILL` して回収し `Timeout`）。**不可逆な `setns` を行うため、
/// 単一スレッドの exec 専用プロセスからのみ呼ぶこと**（logs 捕捉スレッドを持つ supervisor 本体からは呼ばない）。
/// 単一スレッドは実行時にも強制される: 本関数 → `run_owning_child_cgroup` → `run_in_worker_with` → core の
/// `spawn_exec_worker` → `sys::fork_single_threaded` が fork の直前に `/proc/self/status` の `Threads: 1` を確かめ、
/// 満たさなければ `MultiThreaded`（`FailedPrecondition`）で fork を拒否する（`setns` も拒否する）。ただしこの検査より
/// 前に呼び出しプロセスで `sweep_before_create`（掃除）と `create_child_cgroup`（作成）が走る。どちらも冪等で、
/// 作成物は `run_owning_child_cgroup` が後始末で消す。入口で先に検査して失敗を早める選択肢は将来の課題（現状は
/// 変更しない）。失敗時は状態を戻せないため、呼び出し側は続行せずプロセスを終了する。
/// エラーメッセージへホスト側パス・ルール内容・期待 cgroup パスを載せない。
///
/// `audit` は分離違反による拒否の記録先（SEC-4・#1465。契約はモジュール doc「監査記録」。本番用は [`default_audit_sink`]）。拒否は `Err` の
/// [`AuditedRejection`] で返り、`error` は記録の成否に関わらず元の拒否、`delivery` が記録の結果。移行: 呼び出しへ
/// sink を渡し、`Err` は `.error` / `.delivery` を見る。`audit` の実装はブロックし得る I/O にタイムアウトを持ち、`record_until` を期限どおりに実装すること(seccomp の通知への応答が記録で期限を越えて遅れないため。#2544)
/// （REPAIR-5。`AuditSink` の契約）。記録は worker を回収した後に行うため、sink が詰まっても worker・コマンドは残らない。
/// コマンドが seccomp で拒否された syscall も、実行中に同じ `audit` へ 1 拒否 1 件で記録して `EPERM` を返す（#2544。結果は `ExecOutcome::seccomp_audit`）。
pub fn run_command_with_pidfd(
    record: &StateRecord,
    pidfd: BorrowedFd<'_>,
    request: &ExecRequest,
    timeout: Duration,
    audit: &dyn AuditSink,
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    run_command_with_pidfd_env(record, pidfd, request, timeout, audit, &[])
}

/// [`run_command_with_pidfd`] に、launch 時の起動オプションの env 上書き(`launch_env`。`KEY=VALUE`)を足した入口
/// (SUP-12・SUP-6・#2713)。
///
/// `config.json` の `process.env` の上に `launch_env` を重ね、その上に `request` の明示の指定を重ねる。launch の
/// Entrypoint が使う env と exec(healthcheck を含む)の env を揃えるため。`launch_env` は信頼済みの保存文書
/// (`container_options::store::read_launch_env`)から取り出した値だけを渡すこと(呼び出し側が任意に足す口ではない)。
/// 空なら [`run_command_with_pidfd`] と同じ。
pub fn run_command_with_pidfd_env(
    record: &StateRecord,
    pidfd: BorrowedFd<'_>,
    request: &ExecRequest,
    timeout: Duration,
    audit: &dyn AuditSink,
    launch_env: &[String],
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    run_command_with_pidfd_inner(
        record,
        pidfd,
        request,
        timeout,
        audit,
        ExecLaunchIo {
            launch_env,
            stdio: ExecStdio::NONE,
            on_created: None,
            cancel: None,
            signal: None,
            pty: None,
        },
    )
}

/// [`run_command_with_pidfd_env`] に、コマンドの stdout / stderr の取得先 `output` を足した入口
/// （healthcheck の出力取得。SUP-4・SUP-6・SEC-4・#2441）。
///
/// `output` は呼び出しプロセスが持つ書き込み可能な fd（healthcheck は [`command_output_pipe`] の書き端）で、コマンドの fd 1・2 の両方へ付け替わる
/// （結合した 1 本。fd 0 は `/dev/null`）。worker が fork で継承した fd を複製して core の
/// `spawn_exec_command_with_stdio` へ渡し、コマンドの子が `close_range` の前に付け替える。コマンドへ渡る host の
/// fd はこの 1 本だけで、読み手（呼び出しプロセスの外側）は読み取りしかしない前提。コマンドが `SIGPIPE` を無視して
/// 起動するため、読み手が閉じても `EPIPE` で済む。他の契約（順序・単一スレッド・`timeout`・`audit`）は
/// [`run_command_with_pidfd`] と同じ。
pub fn run_command_with_pidfd_output(
    record: &StateRecord,
    pidfd: BorrowedFd<'_>,
    request: &ExecRequest,
    timeout: Duration,
    audit: &dyn AuditSink,
    launch_env: &[String],
    output: BorrowedFd<'_>,
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    run_command_with_pidfd_output_notify(
        record,
        pidfd,
        request,
        timeout,
        audit,
        ExecLaunchIo {
            launch_env,
            stdio: ExecStdio::combined(output),
            on_created: None,
            cancel: None,
            signal: None,
            pty: None,
        },
    )
}

/// exec のコマンドの標準入出力の指定（SUP-6・CRI-6・#3757）。`None` の番号は検証済みの `/dev/null` のまま。
///
/// 渡す fd は呼び出しプロセスが持つ socket / pipe の子側で、読み手と書き手は呼び出しプロセスの外側にいる前提。
/// 注意: stdin に双方向の socket を渡す場合、コマンドが fd 0 へ書き戻したデータを相手側は解釈してはならない。
/// stdin の stall 期限は呼び出し側が持つ。
///
/// コマンドが `/dev/stdout` をパスで開き直せるのは pipe のときだけで、socket では uid によらず `ENXIO` になる（SUP-6・SEC-5）。
/// CLI の `exec`・CRI の exec（tty 以外）は [`command_stdin_pipe`] と [`command_output_pipe`]、healthcheck は後者を渡す。
#[derive(Clone, Copy, Debug, Default)]
pub struct ExecStdio<'a> {
    /// コマンドの fd 0。
    pub stdin: Option<BorrowedFd<'a>>,
    /// コマンドの fd 1。
    pub stdout: Option<BorrowedFd<'a>>,
    /// コマンドの fd 2。
    pub stderr: Option<BorrowedFd<'a>>,
}

impl<'a> ExecStdio<'a> {
    /// 3 本とも `/dev/null`（従来の `output` なし）。
    pub const NONE: Self = Self {
        stdin: None,
        stdout: None,
        stderr: None,
    };

    /// stdout と stderr に同じ 1 本の fd（結合）。stdin は `/dev/null`（従来の `output` あり。healthcheck）。
    pub fn combined(output: BorrowedFd<'a>) -> Self {
        Self {
            stdin: None,
            stdout: Some(output),
            stderr: Some(output),
        }
    }
}

/// exec 子 cgroup の作成通知のフック型（[`ExecLaunchIo::on_created`]）。
pub type ExecCreatedHook<'a> = dyn Fn(&ExecCgroupName) -> Result<(), TraitError> + 'a;

/// tty の exec で、worker が割り当てた pty の master を受け取るフックの型（[`ExecLaunchIo::pty`]。#4416・SUP-6・CRI-6）。
///
/// 親が応答者の刻みの中で高々 1 回だけ呼ぶ（[`ExecPtyEvent::Master`] か [`ExecPtyEvent::Failed`] のどちらか一方）。
/// `Master` への `Err` は exec の失敗として扱う（worker を止めて回収し、その構造化エラーで終える）。
/// `Failed` の戻り値は無視される（exec は渡した失敗か worker 自身の失敗で終わり、縮退しない）。
pub type ExecPtyHook<'a> = dyn Fn(ExecPtyEvent<'_>) -> Result<(), TraitError> + 'a;

/// tty の exec の pty master の受け渡しのイベント（[`ExecPtyHook`] の引数。#4416・#4446・SUP-6・REPAIR-4）。
///
/// stream-exec helper が、受け渡しの失敗を段 `helper_pty_master` として報告できるようにするための通知。
/// `Failed` は、フックが `Master` に `Err` を返したとき（呼び出し側が自分で失敗を記録済み）と、何も届かないまま
/// worker が自分の失敗で終わったときのどちらでも呼ばれない。
#[derive(Debug)]
#[non_exhaustive]
pub enum ExecPtyEvent<'e> {
    /// 検証済みの master（高々 1 回）。
    Master(PtyMaster),
    /// 受け渡しの失敗（受信の検証で拒否・期限切れ・未知の受信結果・master を渡さずに worker が成功した）。
    Failed(&'e TraitError),
}

/// tty の exec の初期の端末サイズの既定（0 行 0 列。[`ExecRequest::with_terminal`] が無いとき）。CRI の最初の resize（kubelet が送る）で決まる前提の既定値で、
/// launch の init の pty の初期値（core の `LAUNCH_PTY_INITIAL_SIZE`）と揃える（`docs/design/cri-streaming-server.md` D6）。
const EXEC_PTY_INITIAL_SIZE: WindowSize = WindowSize::new(0, 0);

/// 要求元の取り消し判定のフック型（[`ExecLaunchIo::cancel`]）。真を返したら「要求元はもう exec を必要としていない」
/// （要求元の異常終了。#4166・SUP-6）。非ブロッキングで速く返ること（刻みごとに呼ばれる）。
pub type ExecCancelHook<'a> = dyn Fn() -> bool + 'a;

/// コマンドへのシグナルの配送の結果（[`CommandSignaler::deliver`]。#4282・SUP-6）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExecSignalDelivery {
    /// コマンドへ送れた。
    Delivered,
    /// コマンドの pidfd がまだ届いていない（コマンドの fork の前後。呼び出し側が猶予の間、刻みごとに再試行する）。
    NotStarted,
    /// コマンドは既に終わっていた（回収済みの pidfd への送信 `ESRCH`、または pidfd が渡される前に worker が終わった）。
    Exited,
    /// 送れなかった（pidfd として使えない fd・権限不足・未対応カーネル）。
    Unavailable,
}

/// exec のコマンド（本体の 1 プロセス。子孫には送らない）へシグナルを送る口（[`ExecSignalHook`] の引数。#4282・SUP-6・SEC-1）。
///
/// 宛先は worker がコマンドを fork した直後に開いた pidfd で、pid の再利用で別のプロセスに届くことはない。番号の許可リストは
/// 呼び出し側（stream-exec の helper。`stream_exec::wire::ExecSignal`）が持つ。非ブロッキングで速く返る。
pub trait CommandSignaler {
    /// `number` を送る。pidfd が未着なら 1 本だけ非ブロッキングで受け取ってから送る。
    fn deliver(&self, number: NonZeroU8) -> ExecSignalDelivery;

    /// worker が中継したコマンドのホスト側 pid（helper と同じ pid namespace の値。#4316・SUP-6・CRI-5）。未着・中継できなかった
    /// ときは `None`。未着なら非ブロッキングで 1 回だけ受け取りを試みる。**表示用**で、シグナルの宛先にしてはならない
    /// （pid は再利用される。宛先は [`Self::deliver`] の pidfd）。既定は `None`（pid を運ばない実装）。
    fn command_pid(&self) -> Option<NonZeroU32> {
        None
    }
}

/// worker → 親の中継の 4 バイト（コマンドの pid の big-endian。#4316）。pidfd の目印 1 バイトだった #4282 の中継を置き換える。
/// worker は helper の fork なので内部の版ずれは無い。
fn encode_spawn_note(pid: NonZeroU32) -> [u8; 4] {
    pid.get().to_be_bytes()
}

/// [`encode_spawn_note`] の復号。4 バイトちょうど・0 でないときだけ `Some`（それ以外は pid 不明として扱う）。
fn decode_spawn_note(bytes: &[u8]) -> Option<NonZeroU32> {
    let arr = <[u8; 4]>::try_from(bytes).ok()?;
    NonZeroU32::new(u32::from_be_bytes(arr))
}

/// exec の待ちの刻みごとに呼ばれるシグナル処理のフック型（[`ExecLaunchIo::signal`]）。非ブロッキングで速く返ること。
pub type ExecSignalHook<'a> = dyn Fn(&dyn CommandSignaler) + 'a;

/// 本番の [`CommandSignaler`]: worker から `SCM_RIGHTS` で渡されたコマンドの pidfd へ `pidfd_send_signal` する（#4282）。
///
/// 受信口 `rx` は fork 前に作った socketpair の親側（非ブロッキング）。worker は `spawn_exec_command_with_stdio` の直後に pidfd を
/// 1 本だけ送る（送れなくても exec は続く。その場合は `NotStarted` のまま猶予を過ぎ、`Unavailable` になる）。
struct PidfdSignaler {
    rx: UnixStream,
    state: std::cell::RefCell<PidfdState>,
}

#[derive(Default)]
struct PidfdState {
    pidfd: Option<OwnedFd>,
    /// worker が中継したコマンドの pid（4 バイトの目印が揃ったときだけ。#4316）。
    pid: Option<NonZeroU32>,
    /// worker の端が閉じた（pidfd が届いていなければ、もう届かない）。
    closed: bool,
}

impl PidfdSignaler {
    fn new(rx: UnixStream) -> Self {
        Self {
            rx,
            state: std::cell::RefCell::new(PidfdState::default()),
        }
    }

    /// pidfd が未着なら、非ブロッキングで 1 回だけ受け取る（fd はちょうど 1 本のときだけ採る。それ以外は閉じる）。
    fn fetch(&self) {
        let mut state = self.state.borrow_mut();
        if state.pidfd.is_some() || state.closed {
            return;
        }
        let mut note = [0u8; 4];
        match crate::sys::recv_with_fds(self.rx.as_fd(), &mut note) {
            Ok(got) if got.len == 0 => state.closed = true,
            Ok(got) => {
                if !got.truncated && got.fds.len() == 1 {
                    state.pidfd = got.fds.into_iter().next();
                }
                // pid は 4 バイトが揃い 0 でないときだけ採る（分割・短い受信は pid 不明のまま。pidfd の扱いは変えない）。
                if let Some(pid) = note.get(..got.len).and_then(decode_spawn_note) {
                    state.pid = Some(pid);
                }
            }
            Err(_) => {}
        }
    }
}

impl CommandSignaler for PidfdSignaler {
    fn deliver(&self, number: NonZeroU8) -> ExecSignalDelivery {
        self.fetch();
        let state = self.state.borrow();
        let Some(pidfd) = state.pidfd.as_ref() else {
            return if state.closed {
                ExecSignalDelivery::Unavailable
            } else {
                ExecSignalDelivery::NotStarted
            };
        };
        match fandhe_container_core::exec::send_signal_via_pidfd(pidfd.as_fd(), number) {
            Ok(fandhe_container_core::exec::PidfdSignalDelivery::Delivered) => {
                ExecSignalDelivery::Delivered
            }
            Ok(fandhe_container_core::exec::PidfdSignalDelivery::Gone) => {
                ExecSignalDelivery::Exited
            }
            _ => ExecSignalDelivery::Unavailable,
        }
    }

    fn command_pid(&self) -> Option<NonZeroU32> {
        self.fetch();
        self.state.borrow().pid
    }
}

/// exec の入出力・env・作成通知の束（引数の数を抑えるための要求型。SUP-4・SUP-6・#2441）。
pub struct ExecLaunchIo<'a> {
    /// launch 時の起動オプションの env 上書き（`KEY=VALUE`。契約は [`run_command_with_pidfd_env`]）。
    pub launch_env: &'a [String],
    /// コマンドの標準入出力の指定（[`ExecStdio`]）。既定（[`ExecStdio::NONE`]）は 3 本とも `/dev/null`。
    pub stdio: ExecStdio<'a>,
    /// exec 子 cgroup の排他作成に成功した直後に 1 回呼ばれる通知（healthcheck の exec 専用 helper と CLI の exec 用）。
    /// `Err` を返したら worker を fork せず、作成した cgroup を消してその構造化エラーで失敗する（fail-closed。
    /// 回収役へ名前を渡せない exec を走らせない。SUP-6・REPAIR-5・#2626）。
    pub on_created: Option<&'a ExecCreatedHook<'a>>,
    /// 要求元の取り消し判定（stream-exec の helper が要求元の channel の消滅を渡す。#4166・SUP-6・SEC-1・REPAIR-5）。
    /// 真を返したら、コマンドを止めて回収し（exec 子 cgroup の `cgroup.kill` を含む）、`Unavailable` の
    /// 固定メッセージで早く終わる。**短絡に限り、exec の期限・`WORKER_GRACE` は弱めない**（`None`・偽のままなら従来どおり
    /// 期限で終わる）。`None` なら従来の経路をそのまま通る（helper 以外の呼び出し元の既定）。適用は listener を受け取って
    /// 応答者を回した後の段で、受け渡し前の窓は既存の短い期限に任せる。
    pub cancel: Option<&'a ExecCancelHook<'a>>,
    /// コマンドへ SIGKILL 以外のシグナルを送るためのフック（stream-exec の helper だけが渡す。#4282・SUP-6・CRI-5・SEC-1）。
    /// `Some` のとき、worker がコマンドの pidfd を親へ渡す口（socketpair）を fork 前に作り、exec の待ちの刻みごと
    /// （応答者の `SERVE_STEP`・終了待ちの `CANCEL_POLL_STEP`）に、`cancel` が偽の間だけ [`CommandSignaler`] 付きで呼ぶ。
    /// 期限・`WORKER_GRACE`・取り消しの意味は変えない。`None` なら従来の経路をそのまま通る（helper 以外の呼び出し元の既定。
    /// CLI の exec・healthcheck はこの口に入れない）。
    pub signal: Option<&'a ExecSignalHook<'a>>,
    /// tty の exec（stream-exec の helper と CLI の exec が `--tty` のときだけ渡す。#4416・#5863・CRI-6・SUP-6・SEC-1）。`Some` のとき、worker は
    /// 再適用（capability 削減・NNP・Landlock・seccomp）の **後** にコンテナの devpts から pty を割り当て、master をコマンドの
    /// fork **前** に親へ `SCM_RIGHTS` で送って閉じ、slave をコマンドの fd 0〜2 と制御端末にする。親は応答者を回す刻みの中で
    /// master を非ブロッキングに受け取り（応答者を止めない）、検証したうえでこのフックへ 1 回だけ渡す。master を受け取れない・
    /// フックが `Err` の exec は worker を止めて回収し、その失敗で終える（縮退しない）。[`ExecLaunchIo::stdio`] の fd とは
    /// 併用できない（指定があれば cgroup の作成・fork より前に `InvalidArgument`）。`None` なら従来の経路をそのまま通る。
    pub pty: Option<&'a ExecPtyHook<'a>>,
}

/// [`run_command_with_pidfd_output`] に、exec 子 cgroup の **作成成功の通知** `on_created` を足した入口
/// （healthcheck の exec 専用 helper と CLI の `exec` 用。SUP-4・SUP-6・REPAIR-5・#2441・#2626）。
///
/// `on_created` は `mkdirat` の排他作成（既存の同名は `EEXIST` で失敗し採用しない）に成功した直後、worker を fork する
/// 前に 1 回だけ呼ばれる。呼び出しプロセスの外側（supervisor）は、この通知を受けた cgroup だけを「今回の作成物」として
/// 停止してよい。pid から名前を推定すると、再利用された pid の以前の exec の同名 cgroup を誤停止し得るため。
/// 作成に失敗した・記録に cgroup 配置が無い場合は呼ばれない。他の契約は [`run_command_with_pidfd_output`] と同じ。
pub fn run_command_with_pidfd_output_notify(
    record: &StateRecord,
    pidfd: BorrowedFd<'_>,
    request: &ExecRequest,
    timeout: Duration,
    audit: &dyn AuditSink,
    io: ExecLaunchIo<'_>,
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    run_command_with_pidfd_inner(record, pidfd, request, timeout, audit, io)
}

/// [`run_command_with_pidfd_env`] と [`run_command_with_pidfd_output`] の共通本体。`io.output` が `None` なら
/// コマンドの標準入出力は 3 本とも `/dev/null`。
fn run_command_with_pidfd_inner(
    record: &StateRecord,
    pidfd: BorrowedFd<'_>,
    request: &ExecRequest,
    timeout: Duration,
    audit: &dyn AuditSink,
    io: ExecLaunchIo<'_>,
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    let ExecLaunchIo {
        launch_env,
        stdio,
        on_created,
        cancel,
        signal,
        pty,
    } = io;
    let tty = pty.is_some();
    let deadline = Deadline::after(timeout);
    // pty と stdio の fd の併用は不正な組（コマンドの fd 0〜2 は slave になる）。cgroup の作成・fork より前に拒否する
    // （fail-closed。#4416・REPAIR-2）。
    if tty && stdio_has_fd(&stdio) {
        return Err(AuditedRejection::not_applicable(TraitError::new(
            ErrorCode::InvalidArgument,
            stage_message(IsolationStage::Spawn, "a tty exec cannot take stdio fds"),
        )));
    }
    running_pid(record).map_err(AuditedRejection::not_applicable)?;
    // シグナルのフックがあるときだけ、worker がコマンドの pidfd を親へ渡す socketpair を fork 前に作る（#4282）。
    // 親は受信側（非ブロッキング）、worker は送信側を持つ。
    let (signal_rx, signal_tx) = match signal {
        Some(_) => {
            let make = || -> std::io::Result<(UnixStream, UnixStream)> {
                let (rx, tx) = UnixStream::pair()?;
                rx.set_nonblocking(true)?;
                Ok((rx, tx))
            };
            let (rx, tx) = make().map_err(|e| {
                AuditedRejection::not_applicable(TraitError::new(
                    ErrorCode::Internal,
                    stage_message(
                        IsolationStage::Spawn,
                        format_args!("signal channel setup failed: {}", e.kind()),
                    ),
                ))
            })?;
            (Some(PidfdSignaler::new(rx)), Some(tx))
        }
        None => (None, None),
    };
    // 待ちの刻みごとの判定: 取り消しを先に見て、取り消しでなければシグナルを処理する（取り消し済みの exec へは送らない）。
    let tick = || -> bool {
        let gone = cancel.is_some_and(|c| c());
        if !gone && let (Some(hook), Some(signaler)) = (signal, signal_rx.as_ref()) {
            hook(signaler);
        }
        gone
    };
    let tick_hook: Option<&ExecCancelHook<'_>> = if cancel.is_some() || signal_rx.is_some() {
        Some(&tick)
    } else {
        None
    };
    let sweep = sweep_before_create(record);
    let name = ExecCgroupName::unique();
    let result = run_owning_child_cgroup(
        deadline,
        exec_responder(record, audit),
        tick_hook,
        pty,
        || {
            let created = create_child_cgroup(record, &name)?;
            // 排他作成に成功した（所有を確定した）直後にだけ通知する。通知に失敗したら、所有している cgroup を
            // ここで消して失敗する（`create` が `Err` のときは呼び出し側が後始末を呼ばないため。fail-closed）。
            if let (Some(_), Some(notify)) = (&created, on_created)
                && let Err(e) = notify(&name)
            {
                drop(created);
                let _ = cleanup_child_cgroup(record, &name);
                return Err(e);
            }
            Ok(created)
        },
        || cleanup_child_cgroup(record, &name),
        // `move`: 送信側 `signal_tx` を worker だけが持つ（親は fork 後にこのクロージャごと drop して閉じる）。
        move |proof, child, sender, pty_sender| {
            let target = identify_pid1_with_pidfd_staged(record, pidfd)?
                .with_launch_env(launch_env.to_vec());
            run_with_target(
                proof,
                &target,
                request,
                deadline,
                child,
                (sender, pty_sender),
                WorkerIo {
                    stdio,
                    signal_tx: signal_tx.as_ref().map(|s| s.as_fd()),
                    tty,
                },
            )
        },
    );
    audit_worker_result(
        attach_sweep(result, sweep),
        Some(record.status().id()),
        audit,
    )
}

/// 実機結合試験専用の入口: [`run_command_with_pidfd`] の対象特定だけを [`identify_pid1_in`]（期待 cgroup パスを呼び出し側
/// から受け取る）に替えたもの。`exec-test-support` feature を付けたビルドにだけ存在し、既定のビルドの公開
/// API には含まれない。本番経路は必ず [`run_command_with_pidfd`] を使う（SEC-1）。
#[cfg(feature = "exec-test-support")]
pub fn run_command_in(
    record: &StateRecord,
    expected_cgroup_path: &str,
    request: &ExecRequest,
    timeout: Duration,
    audit: &dyn AuditSink,
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    let deadline = Deadline::after(timeout);
    running_pid(record).map_err(AuditedRejection::not_applicable)?;
    let sweep = sweep_note(
        fandhe_container_core::exec::sweep_stale_exec_child_cgroups_in(expected_cgroup_path),
    );
    let name = ExecCgroupName::unique();
    let result = run_owning_child_cgroup(
        deadline,
        exec_responder(record, audit),
        None,
        None,
        || {
            ExecChildCgroup::create_in_path_for_test(expected_cgroup_path, &name)
                .map(Some)
                .map_err(from_exec_error)
        },
        || {
            fandhe_container_core::exec::remove_exec_child_cgroup_in(
                expected_cgroup_path,
                &name,
                CHILD_CGROUP_CLEANUP_TIMEOUT,
            )
            .map(|_| ())
            .map_err(from_exec_error)
        },
        |proof, child, sender, pty_sender| {
            let target = identify_pid1_in_staged(record, expected_cgroup_path)?;
            run_with_target(
                proof,
                &target,
                request,
                deadline,
                child,
                (sender, pty_sender),
                WorkerIo {
                    stdio: ExecStdio::NONE,
                    signal_tx: None,
                    tty: false,
                },
            )
        },
    );
    audit_worker_result(
        attach_sweep(result, sweep),
        Some(record.status().id()),
        audit,
    )
}

/// exec 開始時の掃除（自分の子 cgroup を作る前）の結果。失敗しても exec は止めない（#1596）。
#[derive(Debug, Clone, Copy)]
struct SweepNote {
    sweep: ExecCgroupSweep,
    /// 掃除自体がエラーを返した、または個々の失敗があった場合の `code`。
    failure: Option<ErrorCode>,
}

/// 記録から導いたコンテナ cgroup の残った `exec-*` を掃除する。cgroup 配置の記録が無ければ未実施。
fn sweep_before_create(record: &StateRecord) -> SweepNote {
    let Some(placement) = record.cgroup() else {
        return sweep_note(Ok(ExecCgroupSweep::default()));
    };
    sweep_note(sweep_stale_exec_child_cgroups(
        record.status().id(),
        placement,
    ))
}

fn sweep_note(result: Result<ExecCgroupSweep, ExecError>) -> SweepNote {
    match result {
        Ok(sweep) => SweepNote {
            sweep,
            failure: if sweep.failed > 0 {
                Some(sweep.first_error.unwrap_or(ErrorCode::Internal))
            } else {
                None
            },
        },
        Err(e) => {
            let code = e.code;
            SweepNote {
                sweep: ExecCgroupSweep::default(),
                failure: Some(code),
            }
        }
    }
}

/// 掃除の結果を exec の結果へ併記する。成功時は `ExecOutcome::stale_exec_cgroups` に載せ（掃除自体の
/// エラーは `failed` 1 以上・`first_error` で表す）、失敗時はメッセージへ併記する。黙って捨てない。
fn attach_sweep(
    result: Result<ExecOutcome, WorkerFailure>,
    note: SweepNote,
) -> Result<ExecOutcome, WorkerFailure> {
    match result {
        Ok(mut outcome) => {
            let mut sweep = note.sweep;
            sweep.failed = sweep.failed.max(usize::from(note.failure.is_some()));
            sweep.first_error = note.failure.or(sweep.first_error);
            outcome.stale_exec_cgroups = sweep;
            Ok(outcome)
        }
        Err(mut failure) => {
            if let Some(code) = note.failure {
                failure.error = TraitError::new(
                    failure.error.code(),
                    format!(
                        "{}; stale exec cgroup sweep also failed: {}",
                        failure.error.message(),
                        code.as_str()
                    ),
                );
            }
            Err(failure)
        }
    }
}

/// worker の失敗。拒否のエラーと、worker の経路の違反だった場合のその理由（監査記録の入力。SEC-4・#1465）。
///
/// `violation` は worker の結果行の `<種別>/<理由>` を core の許可リスト（`ViolationReason::EXEC_WORKER_REASONS`。
/// 種別 `exec_target` の 12 理由、種別 `rootfs_pivot` の `rootfs_is_host_root`、bundle の rootfs の固定の
/// 種別 `mount_target` の 2 理由〔#1702〕）で引き直した値だけを持つ。
/// 未知・一覧外の文字列は結果行の不正として `Internal`（fail-closed）になりここへ来ない。
#[derive(Debug)]
struct WorkerFailure {
    error: TraitError,
    violation: Option<ViolationReason>,
    /// 違反を拒否した段（`err` 行の段の欄で届いたもの。監査記録の `stage` に載せる。SEC-4・ERR-4・#3294）。
    /// `violation` が `Some` のときだけ `Some` になり得る。段を運べなかった違反は `None`（推測で捏造しない）。
    stage: Option<IsolationStage>,
}

impl From<TraitError> for WorkerFailure {
    fn from(error: TraitError) -> Self {
        Self {
            error,
            violation: None,
            stage: None,
        }
    }
}

/// worker 側の失敗（段つき）。親へは `err` 行で運ぶ（SEC-4・ERR-4・SUP-6・#3294）。
///
/// `TraitError` は拒否した段を構造的に持たず（メッセージの自由文の中だけ）、自由文の解析は採らない
/// （REPAIR-2）。そのため worker の経路は拒否の段を本型で運び、[`encode_worker_result`] が `err` 行の段の欄へ出す。
/// `error` のバイト列（ERR-1 のメッセージ）は従来どおりで、段は監査記録だけに足す（#3114 の対象外）。
#[derive(Debug)]
struct WorkerError {
    error: TraitError,
    /// 違反による拒否の段。違反を伴わない失敗・段が分からない経路は `None`。
    stage: Option<IsolationStage>,
}

impl From<TraitError> for WorkerError {
    fn from(error: TraitError) -> Self {
        Self { error, stage: None }
    }
}

/// worker の終了待ちに足す猶予。worker 自身が期限超過後に子を `SIGKILL` して回収する時間（`wait_or_stop` の
/// 回収待ち上限 5 秒）より長くし、通常は worker 自身の `Timeout` が先に返るようにする（REPAIR-5）。
const WORKER_GRACE: Duration = Duration::from_secs(7);

/// worker 回収後に結果 1 行を pipe から読む期限（#4733・REPAIR-5）。worker は結果を書いてから終了し回収済みなので
/// 行は pipe に残っているはずで、短くてよい。書き込み端の複製を持つ並行 spawn の子が残っても待ち続けない。
const WORKER_RESULT_READ_TIMEOUT: Duration = Duration::from_secs(1);

/// worker の結果 1 行の上限バイト数（pipe から読む量の上限。無制限確保の防止）。
const WORKER_RESULT_MAX: u64 = 4096;

/// worker が書く 1 行の上限バイト数（改行込み）。pipe の最小容量（1 ページ = 4096）未満に収め、親が終了待ちの間は
/// 読まなくても worker の `write_all` が詰まらないようにする。`WORKER_RESULT_MAX` 以下であること。
const WORKER_LINE_MAX: usize = 2048;

/// worker へ seccomp の listener の受け渡し口を張るか（SEC-4・SUP-6・#2385）。真偽値にせず、意味を型で示す。
enum ListenerPolicy<'a> {
    /// 本番: worker は listener を親へ渡して ACK を受けるまでコマンドを起動できない。受け渡しに失敗すれば exec を拒否する。
    /// filter は `USER_NOTIF` で載り、親が応答者になる（応答者の構成を値で持つため、応答者のいない `USER_NOTIF` は
    /// 本番の経路で構築できない。#2544）。
    Respond(ExecResponder<'a>),
    /// 試験専用: `USER_NOTIF` で載せて ACK を返した直後に listener を閉じる（応答者の不在の fail-closed の照合用。
    /// 拒否された syscall は `ENOSYS` になり、許可にも停止にも倒れない）。本番の値からは作れない。
    #[cfg(feature = "exec-test-support")]
    AckThenDrop,
    /// 受け渡しの対象外（試験専用の入口。worker の機構だけを任意の処理で確かめる）。
    /// 作る側が `exec-test-support` の入口と `cfg(test)` だけなので、同じ cfg で型から消す（無効の単独ビルドでの
    /// `dead_code` の解消。#2640・REPAIR-12。`cfg(test)` は自己参照の dev-dependency で feature が有効になる）。
    #[cfg(feature = "exec-test-support")]
    None,
}

impl ListenerPolicy<'_> {
    /// worker が載せる seccomp filter の届け方（親が fork の前に決める）。
    fn delivery(&self) -> fandhe_container_core::seccomp::ErrnoDelivery {
        use fandhe_container_core::seccomp::ErrnoDelivery;
        match self {
            Self::Respond(_) => ErrnoDelivery::UserNotif,
            #[cfg(feature = "exec-test-support")]
            Self::AckThenDrop => ErrnoDelivery::UserNotif,
            #[cfg(feature = "exec-test-support")]
            Self::None => ErrnoDelivery::Errno,
        }
    }
}

/// `work` を worker プロセスで実行し、`deadline + grace` までに終わらなければ worker を `SIGKILL` して回収し
/// `Timeout` を返す（REPAIR-5・SUP-6・TASK-163.4）。契約はモジュール doc「全体の上限時間」。
///
/// 呼び出しプロセスは単一スレッドであること（満たさなければ core が fork せず拒否する）。`work` は fork した
/// 子で実行され、結果は pipe の 1 行（[`encode_worker_result`]）で返る。`listener` が `Respond`（応答者つき）のとき、`work` は
/// listener の送信口を受け取り、親は worker の終了を待つ **前** に listener を期限つきで受信・検証して ACK を返す
/// （`work` が ACK を待つため、先に終了を待つと相互待ちになる）。受け渡しの結果ごとの扱いは
/// [`reject_unacknowledged_exit`]・[`listener_failure`]。
#[cfg(feature = "exec-test-support")]
fn run_in_worker_with(
    deadline: Deadline,
    grace: Duration,
    cleanup: impl FnOnce() -> Result<(), TraitError>,
    listener: ListenerPolicy<'_>,
    cancel: Option<&ExecCancelHook<'_>>,
    work: impl FnOnce(&ExecWorkerProof, Option<ExecListenerSender>) -> Result<ExecOutcome, WorkerError>,
) -> Result<ExecOutcome, WorkerFailure> {
    run_in_worker_with_pty(
        deadline,
        grace,
        cleanup,
        listener,
        cancel,
        None,
        |proof, sender, _| work(proof, sender),
    )
}

/// tty の exec で、親が応答者の刻みの中で追う pty の受け渡しの状態（#4416・SUP-6・SEC-1）。
enum PtyState {
    /// まだ届いていない（worker が割り当て中、またはコマンドを起動していない）。
    Pending,
    /// 検証済みの master をフックへ渡し終えた（高々 1 回）。
    Delivered,
    /// 何も届かないまま worker 側の端が閉じた（tty を割り当てる前に worker が終わった）。
    Closed,
    /// 受信の拒否・期限切れ・フックの `Err`。exec を止めて回収し、この失敗で終える（縮退しない）。
    Failed(TraitError),
}

/// `Pending` のときだけ、届いていれば pty の master を **待たずに** 受け、検証済みならフックへ渡す（応答者の刻みごとに
/// 呼ばれる。ブロッキングで待つと、worker の `allocate_pty` 中の syscall が通知に掛かったとき応答者が回れず、期限まで
/// 互いに待つため。SEC-4・REPAIR-5）。終端の結果を得た後は何もしない。
fn poll_pty(
    receiver: &ExecPtyReceiver,
    child: &fandhe_container_core::exec::ContainerChild,
    hook: &ExecPtyHook<'_>,
    state: &std::cell::RefCell<PtyState>,
) {
    if !matches!(*state.borrow(), PtyState::Pending) {
        return;
    }
    let Some(receipt) = receiver.try_receive(child) else {
        return;
    };
    let next = match receipt {
        PtyReceipt::Received(master) => match hook(ExecPtyEvent::Master(master)) {
            Ok(()) => PtyState::Delivered,
            Err(e) => PtyState::Failed(e),
        },
        PtyReceipt::SenderClosed => PtyState::Closed,
        PtyReceipt::Rejected(e) | PtyReceipt::TimedOut(e) => {
            let e = from_exec_error(e);
            let _ = hook(ExecPtyEvent::Failed(&e));
            PtyState::Failed(e)
        }
        // `PtyReceipt` は将来拡張される。未知の結果は受け取りを確認できないものとして拒否する（fail-closed）。
        _ => {
            let e = TraitError::new(
                ErrorCode::Internal,
                stage_message(
                    IsolationStage::Spawn,
                    "the pty master handover ended in an unknown state",
                ),
            );
            let _ = hook(ExecPtyEvent::Failed(&e));
            PtyState::Failed(e)
        }
    };
    *state.borrow_mut() = next;
}

/// worker の回収後に pty の受け渡しの状態で結果を確定する（#4416）。
///
/// - `Failed(e)`: 取り消しの固定メッセージ（`Unavailable`）の結果は `e` で置き換える（回収の失敗は "cleanup also failed" の
///   形で添える）。worker 自身の失敗（違反・期限切れ）はそのまま返す。worker が成功を返していたら `e` で失敗にする
/// - `Delivered`: 結果をそのまま返す
/// - それ以外で worker が成功を返した: master を受け取らずにコマンドが終わったことになるため `Internal`（fail-closed）
fn finish_pty(
    result: Result<ExecOutcome, WorkerFailure>,
    receiver: &ExecPtyReceiver,
    child: &fandhe_container_core::exec::ContainerChild,
    hook: &ExecPtyHook<'_>,
    state: &std::cell::RefCell<PtyState>,
) -> Result<ExecOutcome, WorkerFailure> {
    // worker の終了後も SEQPACKET の積み残しは読める。刻みで拾えなかった分をここで 1 回だけ拾う。
    poll_pty(receiver, child, hook, state);
    let taken = std::mem::replace(&mut *state.borrow_mut(), PtyState::Closed);
    match (taken, result) {
        (PtyState::Failed(e), Err(f)) => {
            let cancelled = f.error.code() == ErrorCode::Unavailable
                && f.error.message().starts_with("exec cancelled");
            if !cancelled {
                return Err(f);
            }
            let error = match f.error.message().split_once("; cleanup also failed: ") {
                Some((_, reap)) => TraitError::new(
                    e.code(),
                    format!("{}; cleanup also failed: {reap}", e.message()),
                ),
                None => e,
            };
            Err(WorkerFailure {
                error,
                violation: None,
                stage: None,
            })
        }
        (PtyState::Failed(e), Ok(_)) => Err(e.into()),
        (PtyState::Delivered, result) => result,
        (_, Ok(_)) => {
            let e = TraitError::new(
                ErrorCode::Internal,
                stage_message(
                    IsolationStage::Spawn,
                    "the exec worker finished without handing over the pty master",
                ),
            );
            // 未着も受け渡しの失敗として通知する（helper が段 `helper_pty_master` で報告する。#4446）。
            let _ = hook(ExecPtyEvent::Failed(&e));
            Err(e.into())
        }
        (_, Err(f)) => Err(f),
    }
}

/// [`run_in_worker_with`] の pty 対応版（`pty` が `Some` のとき tty の exec。#4416）。worker は pty の送信口も受け取り、親は
/// listener を受けて応答者を回す間の刻みで master を非ブロッキングに受けてフックへ渡す（[`poll_pty`]）。
fn run_in_worker_with_pty(
    deadline: Deadline,
    grace: Duration,
    cleanup: impl FnOnce() -> Result<(), TraitError>,
    listener: ListenerPolicy<'_>,
    cancel: Option<&ExecCancelHook<'_>>,
    pty: Option<&ExecPtyHook<'_>>,
    work: impl FnOnce(
        &ExecWorkerProof,
        Option<ExecListenerSender>,
        Option<ExecPtySender>,
    ) -> Result<ExecOutcome, WorkerError>,
) -> Result<ExecOutcome, WorkerFailure> {
    // fork 前に期限を確かめる（切れていれば worker を作らない。fork 後の早期 return で worker を残さないため）。
    deadline.remaining("starting the exec worker")?;
    let (mut reader, writer) = std::io::pipe().map_err(|e| {
        TraitError::new(
            ErrorCode::Internal,
            stage_message(
                IsolationStage::Spawn,
                format_args!("pipe failed: {}", e.kind()),
            ),
        )
    })?;
    let body = |proof: ExecWorkerProof,
                sender: Option<ExecListenerSender>,
                pty_sender: Option<ExecPtySender>| {
        let line = encode_worker_result(&work(&proof, sender, pty_sender));
        // 試験専用: 結果行を書かずに 0 で戻る（fork ラッパーの `_exit` 経路で終わらせるため。#4733）。
        #[cfg(feature = "exec-test-support")]
        if SKIP_RESULT_WRITE.load(std::sync::atomic::Ordering::SeqCst) {
            return 0;
        }
        // 書けなければ親は「結果なし」として失敗扱いにする（fail-closed）。
        let _ = (&writer).write_all(&line);
        0
    };
    // 試験専用: fork 前に結果 pipe の書き込み端の fd 番号を控える（worker が継承した同番号の fd を特定するため）。
    #[cfg(feature = "exec-test-support")]
    {
        use std::os::fd::AsRawFd as _;
        RESULT_WRITE_FD.store(writer.as_raw_fd(), std::sync::atomic::Ordering::SeqCst);
    }
    // `None` は試験専用なので、無効の単独ビルドでは分岐ごと消す（match が `_` だけになる lint を避ける。#2640）。
    #[cfg(feature = "exec-test-support")]
    let (child, receiver, pty_receiver) = match (&listener, pty.is_some()) {
        (ListenerPolicy::None, false) => (
            spawn_exec_worker(|proof| body(proof, None, None)).map_err(from_exec_error)?,
            None,
            None,
        ),
        (ListenerPolicy::None, true) => {
            return Err(TraitError::new(
                ErrorCode::Internal,
                stage_message(
                    IsolationStage::Spawn,
                    "a pty exec needs the seccomp listener channel",
                ),
            )
            .into());
        }
        (_, true) => {
            let (child, receiver, pty_receiver) = spawn_exec_worker_with_listener_and_pty(
                listener.delivery(),
                |proof, sender, ps| body(proof, Some(sender), Some(ps)),
            )
            .map_err(from_exec_error)?;
            (child, Some(receiver), Some(pty_receiver))
        }
        (_, false) => {
            let (child, receiver) =
                spawn_exec_worker_with_listener(listener.delivery(), |proof, sender| {
                    body(proof, Some(sender), None)
                })
                .map_err(from_exec_error)?;
            (child, Some(receiver), None)
        }
    };
    #[cfg(not(feature = "exec-test-support"))]
    let (child, receiver, pty_receiver) = if pty.is_some() {
        let (child, receiver, pty_receiver) =
            spawn_exec_worker_with_listener_and_pty(listener.delivery(), |proof, sender, ps| {
                body(proof, Some(sender), Some(ps))
            })
            .map_err(from_exec_error)?;
        (child, Some(receiver), Some(pty_receiver))
    } else {
        let (child, receiver) =
            spawn_exec_worker_with_listener(listener.delivery(), |proof, sender| {
                body(proof, Some(sender), None)
            })
            .map_err(from_exec_error)?;
        (child, Some(receiver), None)
    };
    // 親は書き込み側を閉じる（worker の終了後に読み取りが EOF で終わるようにする）。
    drop(writer);
    // tty の exec: 応答者の刻みごとに pty の master を非ブロッキングに受ける。拒否・フックの失敗は取り消しと同じく
    // worker を止めて回収させる（真を返す）。pty の確認は内側の刻み（signal・`Spawned` の送信点）より **前** に置く。
    let pty_state = std::cell::RefCell::new(PtyState::Pending);
    let pty_tick = || -> bool {
        if let (Some(receiver), Some(hook)) = (pty_receiver.as_ref(), pty) {
            poll_pty(receiver, &child, hook, &pty_state);
        }
        if matches!(*pty_state.borrow(), PtyState::Failed(_)) {
            return true;
        }
        cancel.is_some_and(|c| c())
    };
    let cancel: Option<&ExecCancelHook<'_>> = if pty_receiver.is_some() {
        Some(&pty_tick)
    } else {
        cancel
    };
    // worker を fork した後は、結果の取得がどう終わっても（正常・期限切れ・異常終了・結果行の不正）worker の
    // 停止・回収の後に exec 用の子 cgroup の後始末を必ず行う（cgroup は呼び出しプロセスが fork 前に作って
    // 所有しており、削除は制限の掛かっていないここでしかできない。作成できなかった場合は呼ばれない。#1466）。
    let result = match receiver {
        None => collect_worker_result(&child, &mut reader, deadline, grace),
        Some(receiver) => match receiver.receive(&child, deadline.at) {
            // 受け取った listener は worker の回収が済むまで保持し、その間は応答者が通知に応答する（先に閉じると、
            // worker の拒否された syscall が `ENOSYS` になる）。
            ListenerReceipt::Received(received) => respond_and_collect(
                &listener,
                received,
                &child,
                &mut reader,
                deadline,
                grace,
                cancel,
            ),
            ListenerReceipt::SenderClosed => reject_unacknowledged_exit(collect_worker_result(
                &child,
                &mut reader,
                deadline,
                grace,
            )),
            ListenerReceipt::Rejected(e) | ListenerReceipt::TimedOut(e) => {
                // worker は ACK を待っている（または止まっている）。待たずに止めて回収し、受け渡しの失敗を優先する。
                let reaped = child
                    .kill_and_reap(LISTENER_REAP_TIMEOUT)
                    .map_err(from_exec_error);
                Err(listener_failure(from_exec_error(e), reaped))
            }
            // `ListenerReceipt` は将来拡張される。未知の結果は受け渡しを確認できないものとして拒否する（fail-closed）。
            _ => {
                let reaped = child
                    .kill_and_reap(LISTENER_REAP_TIMEOUT)
                    .map_err(from_exec_error);
                Err(listener_failure(
                    TraitError::new(
                        ErrorCode::Internal,
                        stage_message(
                            IsolationStage::Seccomp,
                            "the seccomp listener handover ended in an unknown state",
                        ),
                    ),
                    reaped,
                ))
            }
        },
    };
    let result = match (pty_receiver.as_ref(), pty) {
        (Some(receiver), Some(hook)) => finish_pty(result, receiver, &child, hook, &pty_state),
        _ => result,
    };
    let cleaned = cleanup();
    match (result, cleaned) {
        (Ok(outcome), Ok(())) => Ok(outcome),
        (Ok(_), Err(cleanup_err)) => Err(cleanup_err.into()),
        (Err(err), Ok(())) => Err(err),
        (Err(err), Err(cleanup_err)) => Err(WorkerFailure {
            error: TraitError::new(
                err.error.code(),
                format!(
                    "{}; cleanup also failed: {}",
                    err.error.message(),
                    cleanup_err.message()
                ),
            ),
            violation: err.violation,
            stage: err.stage,
        }),
    }
}

/// listener の受け渡しの失敗で worker を止めて回収するときの回収待ちの上限（REPAIR-5）。
const LISTENER_REAP_TIMEOUT: Duration = Duration::from_secs(5);

/// worker が何も渡さずに終わった（`SenderClosed`）ときの結果の合成（SEC-4・SUP-6・#2385）。
///
/// - worker が失敗を返した（seccomp の段より前の拒否・違反）: その失敗をそのまま返す（違反の理由と監査の 1 件を保つ）
/// - worker が成功を返した: ACK を受けずに exec へ進んだことになるため、`Internal`（段 `Seccomp`）で拒否する（fail-closed）
fn reject_unacknowledged_exit(
    collected: Result<ExecOutcome, WorkerFailure>,
) -> Result<ExecOutcome, WorkerFailure> {
    match collected {
        Err(failure) => Err(failure),
        Ok(_) => Err(TraitError::new(
            ErrorCode::Internal,
            stage_message(
                IsolationStage::Seccomp,
                "the exec worker finished without handing over the seccomp listener",
            ),
        )
        .into()),
    }
}

/// 受け渡しの拒否・期限切れ（`Rejected`・`TimedOut`）の結果の合成。`reaped` は worker を止めて回収した結果で、
/// 失敗していれば既存の "cleanup also failed" の形でメッセージへ添える（黙って捨てない）。違反の理由は持たない
/// （監査の対象になる拒否は worker の経路のもの）。
fn listener_failure(error: TraitError, reaped: Result<ChildExit, TraitError>) -> WorkerFailure {
    let error = match reaped {
        Ok(_) => error,
        Err(reap_err) => TraitError::new(
            error.code(),
            format!(
                "{}; cleanup also failed: {}",
                error.message(),
                reap_err.message()
            ),
        ),
    };
    WorkerFailure {
        error,
        violation: None,
        stage: None,
    }
}

/// 本番の応答者を作る（記録先は exec の `audit`、コンテナ ID は記録の ID、設定は既定。SEC-4・SUP-6・#2544）。
fn exec_responder<'a>(record: &'a StateRecord, audit: &'a dyn AuditSink) -> ExecResponder<'a> {
    ExecResponder::new(audit, Some(record.status().id()), NotifyConfig::default())
}

/// worker が終了した（または終了を観測できなかった）か。回収はするが kill はしない（回収した終了状態は後の
/// `collect_worker_result` が記録済みの値として受け取る）。観測の失敗は「停止」として扱い、回収側に失敗を委ねる。
fn worker_finished(child: &fandhe_container_core::exec::ContainerChild) -> bool {
    !matches!(child.wait_for_exit(Duration::ZERO), Ok(None))
}

/// 応答者の集計を固定語彙の構造化ログとして `out` へ出す（SEC-4・SUP-6・REPAIR-4・#2544・#2632）。
///
/// `respond_and_collect` が本番の出力先 fd 2 で呼ぶ。出力先を引数にしたのは、`unrecorded`（応答期限で記録を打ち切った
/// 件数。後追いの記録はしない。`audit-delivery.md` 9.4）が実際に行として届くことを試験で照合するため。0 件の項目は出さない。
/// 出口は待たない `emit_diagnostic_line_to` で、出力先が AF_UNIX socket でなければ書かれない（欠落は許す。REPAIR-5）。
fn emit_seccomp_report_to(out: std::os::fd::BorrowedFd<'_>, counts: CounterSnapshot) {
    for line in report_lines(counts) {
        let _ = emit_diagnostic_line_to(out, &line);
    }
}

/// 受け取った listener で応答者を回し、worker の結果を回収する（SEC-4・SUP-6・REPAIR-5・#2544）。
///
/// 応答者は worker の終了・利用者の消滅・`deadline`（exec の全体期限）のいずれかまで通知に応答する。応答者を続けられなく
/// なった（`Lost`）か期限に達したときは、listener を **回収の前に** 閉じる（待機中の拒否された syscall を、カーネルが
/// `ENOSYS` で解く。許可には倒れない）。それ以外は回収が済むまで保持する（先に閉じると、worker の拒否された syscall が
/// `ENOSYS` になる）。`Lost` でも exec は止めず（start 経路の「起動後の喪失で停止しない」と揃える）、状態は
/// `ExecOutcome::seccomp_audit` と構造化ログに出る。
fn respond_and_collect(
    policy: &ListenerPolicy<'_>,
    received: fandhe_container_core::exec::SeccompListener,
    child: &fandhe_container_core::exec::ContainerChild,
    reader: &mut std::io::PipeReader,
    deadline: Deadline,
    grace: Duration,
    cancel: Option<&ExecCancelHook<'_>>,
) -> Result<ExecOutcome, WorkerFailure> {
    // 要求元の取り消しを観測したか（worker が生きている間にだけ立てる。#4166）。
    let cancelled = std::cell::Cell::new(false);
    // 試験専用の `None` を持たない構成では、`Respond` の分岐が必ず audit を決める（#2640）。
    #[cfg(feature = "exec-test-support")]
    let mut audit = ExecSeccompAudit::NOT_APPLICABLE;
    #[cfg(not(feature = "exec-test-support"))]
    let audit;
    let mut held = None;
    match policy {
        ListenerPolicy::Respond(responder) => {
            let source = ListenerSource::new(received);
            let report = responder.serve(&source, deadline.at, &mut || {
                // worker の終了を先に見る（同じ刻みで終わった本当の結果を取り消しで上書きしない）。
                if worker_finished(child) {
                    return true;
                }
                match cancel {
                    Some(c) if c() => {
                        cancelled.set(true);
                        true
                    }
                    _ => false,
                }
            });
            // 集計の構造化ログ（固定語彙と数値のみ）。待たない出口で出す（共有の出力口は専用スレッドを作り、
            // 以後の監査記録〔`FileAuditSink` の主経路は `Threads: 1` を要する〕を壊すため使えない）。
            emit_seccomp_report_to(std::io::stderr().as_fd(), report.counts);
            let lost = report.end == ServeEnd::Lost;
            audit = ExecSeccompAudit {
                responder: if lost {
                    ExecResponderState::Lost
                } else {
                    ExecResponderState::Served
                },
                counts: report.counts,
            };
            if matches!(report.end, ServeEnd::Stopped | ServeEnd::Closed) {
                held = Some(source);
            }
        }
        #[cfg(feature = "exec-test-support")]
        ListenerPolicy::AckThenDrop => {
            drop(received);
            audit.responder = ExecResponderState::Lost;
        }
        #[cfg(feature = "exec-test-support")]
        ListenerPolicy::None => drop(received),
    }
    let collected = if cancelled.get() {
        // 取り消し: コマンドには worker の死亡シグナルが届く。回収の結果（`Signaled(9)` の `Internal`）ではなく取り消しを返す。
        cancelled_failure(
            child
                .kill_and_reap(LISTENER_REAP_TIMEOUT)
                .map_err(from_exec_error),
        )
    } else if let Some(cancel) = cancel {
        collect_worker_result_cancellable(child, reader, deadline, grace, cancel)
    } else {
        collect_worker_result(child, reader, deadline, grace)
    };
    drop(held);
    collected.map(|mut outcome| {
        outcome.seccomp_listener = ExecListenerHandover::Verified;
        outcome.seccomp_audit = audit;
        outcome
    })
}

/// 要求元の取り消しで worker を止めて回収した結果（`Unavailable`。#4166・SUP-6）。`Timeout` を流用せず、期限切れと
/// 区別できる固定メッセージにする。回収に失敗していれば既存の "cleanup also failed" の形で添える。違反ではないので
/// 監査の対象にしない（SEC-4）。
fn cancelled_failure(reaped: Result<ChildExit, TraitError>) -> Result<ExecOutcome, WorkerFailure> {
    Err(listener_failure(
        TraitError::new(
            ErrorCode::Unavailable,
            "exec cancelled: the requester went away; the exec worker was killed",
        ),
        reaped,
    ))
}

/// 取り消しを見ながら worker の終了を待つ刻み。`serve` が戻った後（`Lost`・`Closed` 等）の終了待ちで、要求元の消滅を
/// この間隔で確かめる（#4166）。
const CANCEL_POLL_STEP: Duration = Duration::from_millis(100);

/// [`collect_worker_result`] の取り消し対応版（`cancel` が `Some` のときだけ使う）。`CANCEL_POLL_STEP` 刻みで終了を待ち、
/// 取り消しを観測したら worker を止めて回収し `Unavailable`、`deadline + grace` に達したら従来と同一の `Timeout` で終わる
/// （期限・猶予は弱めない）。
fn collect_worker_result_cancellable(
    child: &fandhe_container_core::exec::ContainerChild,
    reader: &mut std::io::PipeReader,
    deadline: Deadline,
    grace: Duration,
    cancel: &ExecCancelHook<'_>,
) -> Result<ExecOutcome, WorkerFailure> {
    let wait_until = deadline.at.checked_add(grace).unwrap_or(deadline.at);
    loop {
        let left = wait_until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            // 期限切れ: 従来の経路へ（待たずに SIGKILL して回収し、同一の Timeout を返す）。
            return collect_worker_result(child, reader, deadline, grace);
        }
        match child.wait_for_exit(left.min(CANCEL_POLL_STEP)) {
            Ok(None) => {
                if cancel() {
                    return cancelled_failure(
                        child
                            .kill_and_reap(LISTENER_REAP_TIMEOUT)
                            .map_err(from_exec_error),
                    );
                }
            }
            // 終了した（回収済みの終了状態は後の復号経路が受け取る）か、観測に失敗した（回収側に委ねる）。
            _ => return collect_worker_result(child, reader, deadline, grace),
        }
    }
}

/// worker の終了を待って（期限切れなら `SIGKILL` して回収し）、worker が pipe へ書いた結果 1 行を復号する。
fn collect_worker_result(
    child: &fandhe_container_core::exec::ContainerChild,
    reader: &mut std::io::PipeReader,
    deadline: Deadline,
    grace: Duration,
) -> Result<ExecOutcome, WorkerFailure> {
    // fork 後はどの経路でも worker を停止・回収してから返す（`wait_or_stop`。期限切れなら待たずに SIGKILL）。
    let wait_deadline = Deadline {
        at: deadline.at.checked_add(grace).unwrap_or(deadline.at),
    };
    let exit = wait_or_stop(
        &wait_deadline,
        |left| child.wait_timeout(left).map_err(from_exec_error),
        |reap| child.kill_and_reap(reap).map_err(from_exec_error),
    )
    .map_err(|e| {
        if e.code() == ErrorCode::Timeout {
            TraitError::new(
                ErrorCode::Timeout,
                "exec timed out; the exec worker was killed",
            )
        } else {
            e
        }
    })?;
    if exit != ChildExit::Exited(0) {
        return Err(TraitError::new(
            ErrorCode::Internal,
            stage_message(
                IsolationStage::Spawn,
                format_args!("the exec worker ended abnormally ({exit:?})"),
            ),
        )
        .into());
    }
    let line = read_worker_result_line(reader, WORKER_RESULT_READ_TIMEOUT)?;
    decode_worker_result(&line)
}

/// 回収済み worker の結果 1 行を読む（#4733・REPAIR-5）。`timeout` は待ちの上限で、pipe にすでにある分（完全な行を含む）は
/// 期限後でも捨てずに回収して返す（SEC-4 の違反の理由を失わない）。完全な行が無いまま期限切れは `ErrorCode::Internal`・
/// 固定文言 `exec stage spawn: the worker result was not received in time`（コマンド自体の期限切れの
/// `Timeout` とは区別する。worker は終了済みなので「結果が届かなかった」内部異常）。読み取り失敗も `Internal`。
fn read_worker_result_line(
    reader: &mut std::io::PipeReader,
    timeout: Duration,
) -> Result<Vec<u8>, TraitError> {
    use crate::deadline_read::{ReadStop, read_capped_until};
    read_capped_until(reader, WORKER_RESULT_MAX, Instant::now() + timeout, true).map_err(
        |e| match e {
            ReadStop::TimedOut(_) => TraitError::new(
                ErrorCode::Internal,
                stage_message(
                    IsolationStage::Spawn,
                    "the worker result was not received in time",
                ),
            ),
            ReadStop::Io(e, _) => TraitError::new(
                ErrorCode::Internal,
                stage_message(
                    IsolationStage::Spawn,
                    format_args!("reading the worker result failed: {}", e.kind()),
                ),
            ),
        },
    )
}

/// exec 用の子 cgroup を呼び出しプロセスで作り、作成できた場合だけ所有者として後始末する（#1466）。
///
/// `create` は worker の fork 前に呼ぶ。失敗（同名の既存・残骸との衝突を含む）なら何も所有していないため
/// 後始末は呼ばない（他者・残骸の同名 cgroup を止めない）。作成後は、worker を fork できた場合は
/// [`run_in_worker_with`] が worker 回収後に、fork 前に失敗した場合はここで `remove` を呼ぶ。`create` が
/// `Ok(None)` を返すのは cgroup 配置の記録が無い場合で、`work` が対象特定で拒否する（作成物なし）。
fn run_owning_child_cgroup(
    deadline: Deadline,
    responder: ExecResponder<'_>,
    cancel: Option<&ExecCancelHook<'_>>,
    pty: Option<&ExecPtyHook<'_>>,
    create: impl FnOnce() -> Result<Option<ExecChildCgroup>, TraitError>,
    remove: impl Fn() -> Result<(), TraitError>,
    work: impl FnOnce(
        &ExecWorkerProof,
        Option<&ExecChildCgroup>,
        ExecListenerSender,
        Option<ExecPtySender>,
    ) -> Result<ExecOutcome, WorkerError>,
) -> Result<ExecOutcome, WorkerFailure> {
    let child = create()?;
    let owned = child.is_some();
    let cleanup_ran = std::cell::Cell::new(false);
    let result = run_in_worker_with_pty(
        deadline,
        WORKER_GRACE,
        || {
            cleanup_ran.set(true);
            if owned { remove() } else { Ok(()) }
        },
        ListenerPolicy::Respond(responder),
        cancel,
        pty,
        |proof, sender, pty_sender| match sender {
            Some(sender) => work(proof, child.as_ref(), sender, pty_sender),
            // `Respond` では必ず `Some`。無ければ fail-closed（listener 無しで進まない）。
            None => Err(TraitError::new(
                ErrorCode::Internal,
                stage_message(
                    IsolationStage::Seccomp,
                    "the seccomp listener channel was not provided",
                ),
            )
            .into()),
        },
    );
    let mut result = result;
    if owned && !cleanup_ran.get() {
        // worker を fork できなかった（期限切れ・pipe 失敗等）。作成した cgroup は空だが残さない。
        if let Err(cleanup_err) = remove() {
            result = match result {
                Ok(_) => Err(cleanup_err.into()),
                Err(f) => Err(WorkerFailure {
                    error: TraitError::new(
                        f.error.code(),
                        format!(
                            "{}; cleanup also failed: {}",
                            f.error.message(),
                            cleanup_err.message()
                        ),
                    ),
                    violation: f.violation,
                    stage: f.stage,
                }),
            };
        }
    }
    drop(child);
    result
}

/// 記録から導いたコンテナ cgroup の直下に exec 用の子 cgroup を作る。cgroup 配置の記録が無ければ `None`
/// （worker の `identify_pid1` が拒否する）。
///
/// # 作成順の前提（#1486 P3-B・#1617）
///
/// 対象の特定（`identify_pid1*`）より前に、記録から導いたパスへ `exec-*` を作る。
///
/// - **前に作る理由**: 対象の特定は fork 後の worker の中で行うが、子 cgroup の作成と後始末は所有者である呼び出し
///   プロセスが fork の前後で行う必要がある（`reapply_restrictions` の後の worker は Landlock で cgroupfs を開けない。
///   コマンドの子が `execve` の前に参加する先も事前に用意しておく）
/// - **記録が不正な場合**: 別コンテナの instance を指す記録なら、その配置の `<scope>/fc-<id>@<instance>` の直下に
///   空の `exec-*` が作られ得る。ただし本体は worker の `identify_pid1*` が pid1 の所属 cgroup との照合で拒否し、
///   作成物は同じ導出パスの [`cleanup_child_cgroup`] で消える。コンテナ cgroup が無ければ `NotFound` で何も作らない
/// - **掃除との関係**（#1596）: `sweep_before_create` も同じ前提（記録から導いたパス）で走り、空かつ持ち主が居ない
///   `exec-*` だけを消す。呼び出しプロセスが `SIGKILL` された場合の残骸は、次回の exec 開始時の掃除か、delete 前の
///   `ContainerCgroupRemover` で消える
fn create_child_cgroup(
    record: &StateRecord,
    name: &ExecCgroupName,
) -> Result<Option<ExecChildCgroup>, TraitError> {
    let Some(placement) = record.cgroup() else {
        return Ok(None);
    };
    match ExecChildCgroup::create(record.status().id(), placement, name) {
        Ok(child) => Ok(Some(child)),
        // コンテナ cgroup が存在しない記録は、worker の `identify_pid1` が対象の拒否（監査記録の対象）として
        // 返す。ここでは何も作っていない（所有なし）ため `None` にして拒否の経路を保つ。
        Err(e) if e.code == ErrorCode::NotFound => Ok(None),
        Err(e) => Err(from_exec_error(e)),
    }
}

/// 呼び出しプロセスでの exec 用の子 cgroup の後始末（記録から導いたコンテナ cgroup 直下の `name` を
/// `cgroup.kill` で停止して削除する。冪等。#1466）。cgroup 配置の記録が無ければ worker が cgroup を作れない
/// （`identify_pid1` が拒否する）ため何もしない。
fn cleanup_child_cgroup(record: &StateRecord, name: &ExecCgroupName) -> Result<(), TraitError> {
    let Some(placement) = record.cgroup() else {
        return Ok(());
    };
    remove_child_cgroup(record.status().id(), placement, name)
}

fn remove_child_cgroup(
    id: &ContainerId,
    placement: &CgroupPlacement,
    name: &ExecCgroupName,
) -> Result<(), TraitError> {
    remove_exec_child_cgroup(id, placement, name, CHILD_CGROUP_CLEANUP_TIMEOUT)
        .map(|_| ())
        .map_err(from_exec_error)
}

/// 子 cgroup の後始末で、`cgroup.kill` の後に空になるまで待つ上限（REPAIR-5）。
const CHILD_CGROUP_CLEANUP_TIMEOUT: Duration = Duration::from_secs(5);

/// 試験専用: 結果行の書き込みを省く印（worker 内でだけ立てる）。
#[cfg(feature = "exec-test-support")]
static SKIP_RESULT_WRITE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 試験専用: worker の `work` の中で呼ぶと、その worker は結果行を書かずに 0 で戻る（fork した worker 内の値なので
/// 親・他の試験には影響しない。#4733）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn skip_result_write_for_test() {
    SKIP_RESULT_WRITE.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// 試験専用: 直近の `run_in_worker_*` が fork 前に作った結果 pipe の書き込み端の fd 番号（worker はこの番号で継承する）。
#[cfg(feature = "exec-test-support")]
static RESULT_WRITE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// 試験専用: worker の `work` の中で呼ぶと、その worker の結果 pipe の書き込み端の fd 番号を返す（#4733。書き込み端を
/// 別プロセスに持たせたときの回収の期限を試験で再現するため。`run_in_worker_for_test` を使う単一スレッドの試験が前提）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn result_write_fd_for_test() -> i32 {
    RESULT_WRITE_FD.load(std::sync::atomic::Ordering::SeqCst)
}

#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn run_in_worker_for_test(
    timeout: Duration,
    grace: Duration,
    cleanup: impl FnOnce() -> Result<(), TraitError>,
    work: impl FnOnce() -> Result<ExecOutcome, TraitError>,
) -> Result<ExecOutcome, TraitError> {
    run_in_worker_with(
        Deadline::after(timeout),
        grace,
        cleanup,
        ListenerPolicy::None,
        None,
        |_, _| work().map_err(WorkerError::from),
    )
    .map_err(|f| f.error)
}

/// 結合試験専用の入口: 本番と同じ worker・listener・pty の受け渡しと応答者で `work` を実行する（tty の exec の親側の受信。
/// #4416・SUP-6・SEC-1。`tests/exec_pty_handover.rs`）。`on_pty` が本番の [`ExecLaunchIo::pty`] のフックに当たる。
///
/// `work` は listener と pty の送信口を受け取る。順序は **pty → listener**: pty の子の端は fork 前に作るため、先に listener を
/// 適用するとその後の socket の残りの検査で漏れとして数えられる（`hand_over` は端を drop で閉じる。送らない場合は
/// `drop(sender)` してから listener を適用する）。`Ok(())` を返したとき worker の結果は固定の見本になる。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn run_in_worker_with_pty_for_test(
    timeout: Duration,
    grace: Duration,
    cleanup: impl FnOnce() -> Result<(), TraitError>,
    on_pty: &ExecPtyHook<'_>,
    work: impl FnOnce(ExecListenerSender, ExecPtySender) -> Result<(), TraitError>,
) -> Result<ExecOutcome, TraitError> {
    run_in_worker_with_pty(
        Deadline::after(timeout),
        grace,
        cleanup,
        ListenerPolicy::Respond(ExecResponder::new(
            &DiscardSink,
            None,
            NotifyConfig::default(),
        )),
        None,
        Some(on_pty),
        |_, sender, pty_sender| {
            let sender = sender.ok_or_else(|| {
                TraitError::new(ErrorCode::Internal, "the listener channel was not provided")
            })?;
            let pty_sender = pty_sender.ok_or_else(|| {
                TraitError::new(ErrorCode::Internal, "the pty channel was not provided")
            })?;
            work(sender, pty_sender)?;
            decode_worker_result(
                b"ok command - - - exited 0 15 1 23 3 120 cleared 4 sealed_copy - 4321\n",
            )
            .map_err(|f| WorkerError::from(f.error))
        },
    )
    .map_err(|f| f.error)
}

/// 結合試験専用: 記録を捨てる記録先（受け渡しの試験が記録内容を見ない入口で使う）。
#[cfg(feature = "exec-test-support")]
struct DiscardSink;

#[cfg(feature = "exec-test-support")]
impl AuditSink for DiscardSink {
    fn record(
        &self,
        _record: &fandhe_container_core::audit_log::AuditRecord,
    ) -> Result<(), TraitError> {
        Ok(())
    }
}

/// 結合試験専用の入口: 本番と同じ worker・listener の受け渡しと応答者（`ListenerPolicy::Respond`。記録は捨てる）で
/// `work` を実行する（SEC-4・SUP-6・#2385。`tests/exec_seccomp_listener.rs`）。
///
/// `work` は listener の送信口を受け取る。`Ok(())` を返したとき、worker の結果は固定の見本（コマンドが起動して 0 で終了した
/// 結果）になる。親は本番と同じく worker の終了を待つ前に受信し、結果を合成する。`exec-test-support` feature を付けた
/// ビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn run_in_worker_with_listener_for_test(
    timeout: Duration,
    grace: Duration,
    cleanup: impl FnOnce() -> Result<(), TraitError>,
    work: impl FnOnce(ExecListenerSender) -> Result<(), TraitError>,
) -> Result<ExecOutcome, TraitError> {
    run_in_worker_with(
        Deadline::after(timeout),
        grace,
        cleanup,
        ListenerPolicy::Respond(ExecResponder::new(
            &DiscardSink,
            None,
            NotifyConfig::default(),
        )),
        None,
        |_, sender| {
            let sender = sender.ok_or_else(|| {
                TraitError::new(ErrorCode::Internal, "the listener channel was not provided")
            })?;
            work(sender)?;
            decode_worker_result(
                b"ok command - - - exited 0 15 1 23 3 120 cleared 4 sealed_copy - 4321\n",
            )
            .map_err(|f| WorkerError::from(f.error))
        },
    )
    .map_err(|f| f.error)
}

/// 結合試験専用の入口: [`run_in_worker_with_listener_for_test`] に、要求元の取り消し判定 `cancel` を渡せる版
/// （SUP-6・SEC-1・REPAIR-5・#4166。`tests/exec_requester_cancel.rs`）。`cancel` が真になると、本番と同じく worker を
/// 止めて回収し、`Unavailable` で終わる。`cancel` が偽のままなら従来の期限・`grace` で終わる。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn run_in_worker_with_listener_cancel_for_test(
    timeout: Duration,
    grace: Duration,
    cleanup: impl FnOnce() -> Result<(), TraitError>,
    cancel: &ExecCancelHook<'_>,
    work: impl FnOnce(ExecListenerSender) -> Result<(), TraitError>,
) -> Result<ExecOutcome, TraitError> {
    run_in_worker_with(
        Deadline::after(timeout),
        grace,
        cleanup,
        ListenerPolicy::Respond(ExecResponder::new(
            &DiscardSink,
            None,
            NotifyConfig::default(),
        )),
        Some(cancel),
        |_, sender| {
            let sender = sender.ok_or_else(|| {
                TraitError::new(ErrorCode::Internal, "the listener channel was not provided")
            })?;
            work(sender)?;
            decode_worker_result(
                b"ok command - - - exited 0 15 1 23 3 120 cleared 4 sealed_copy - 4321\n",
            )
            .map_err(|f| WorkerError::from(f.error))
        },
    )
    .map_err(|f| f.error)
}

/// [`run_in_worker_with_user_notif_for_test`] の応答モード（SEC-4・SUP-6・#2544）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserNotifTestMode {
    /// 本番と同じ応答者が通知に応答する。
    Respond,
    /// ACK の直後に listener を閉じる（応答者の不在。拒否された syscall は `ENOSYS` になる）。
    AckThenDrop,
}

/// 結合試験専用の入口: [`run_in_worker_with_listener_for_test`] に、記録先・コンテナ ID・応答者の設定・応答モードを渡せる版
/// （SEC-4・SUP-6・REPAIR-5・#2544。`tests/exec_seccomp_listener.rs`）。`work` は `USER_NOTIF` 版の filter を載せて
/// 拒否される syscall を発行する。観測した値は `work` が試験側の pipe へ書いて返す（worker は別プロセス）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
// 理由: 試験専用の入口で、各入力が独立しているため束ねる型を作らない。
pub fn run_in_worker_with_user_notif_for_test(
    timeout: Duration,
    grace: Duration,
    cleanup: impl FnOnce() -> Result<(), TraitError>,
    sink: &dyn AuditSink,
    container_id: Option<&ContainerId>,
    config: NotifyConfig,
    mode: UserNotifTestMode,
    work: impl FnOnce(ExecListenerSender) -> Result<(), TraitError>,
) -> Result<ExecOutcome, TraitError> {
    let policy = match mode {
        UserNotifTestMode::Respond => {
            ListenerPolicy::Respond(ExecResponder::new(sink, container_id, config))
        }
        UserNotifTestMode::AckThenDrop => ListenerPolicy::AckThenDrop,
    };
    run_in_worker_with(
        Deadline::after(timeout),
        grace,
        cleanup,
        policy,
        None,
        |_, sender| {
            let sender = sender.ok_or_else(|| {
                TraitError::new(ErrorCode::Internal, "the listener channel was not provided")
            })?;
            work(sender)?;
            decode_worker_result(
                b"ok command - - - exited 0 15 1 23 3 120 cleared 4 sealed_copy - 4321
",
            )
            .map_err(|f| WorkerError::from(f.error))
        },
    )
    .map_err(|f| f.error)
}

/// 結合試験専用: worker の中で本番と同じ listener 付きの seccomp 適用を行い、受け渡しの後に受け渡しのために作った socket fd が
/// 残っていないこと（`baseline` に無い socket が 0 件）まで確かめる（SEC-4・SUP-6・#2385・#2603）。
/// `baseline` は [`open_socket_ids_for_test`] で fork の前に採った集合で、起動元から継承した socket を数えないための基準。
/// worker に seccomp の filter が不可逆に載るため、[`run_in_worker_with_listener_for_test`] の `work` 専用。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn apply_seccomp_listener_for_test(
    sender: ExecListenerSender,
    baseline: &[String],
) -> Result<(), TraitError> {
    let open_sockets =
        fandhe_container_core::exec::apply_exec_seccomp_listener_for_test(sender, baseline)
            .map_err(from_exec_error)?;
    if open_sockets == 0 {
        Ok(())
    } else {
        Err(TraitError::new(
            ErrorCode::Internal,
            stage_message(
                IsolationStage::Seccomp,
                format_args!(
                    "{open_sockets} socket fd(s) created for the handover remained open in the worker"
                ),
            ),
        ))
    }
}

/// 結合試験専用: 今開いている socket fd の識別子の集合を返す（[`apply_seccomp_listener_for_test`] の基準。#2603）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn open_socket_ids_for_test() -> Result<Vec<String>, TraitError> {
    fandhe_container_core::exec::open_socket_ids_for_test().map_err(from_exec_error)
}

/// 結合試験専用: listener ではない fd を親へ送る（親の拒否を確かめる）。常に `Err`（親が拒否して閉じた）が期待どおり。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn hand_over_non_listener_for_test(sender: ExecListenerSender) -> Result<(), TraitError> {
    fandhe_container_core::exec::hand_over_non_listener_for_test(sender).map_err(from_exec_error)
}

/// 結合試験専用の入口: `work` を本番と同じ worker（fork・結果行の pipe・期限）で実行し、親側の記録点
/// （`audit_worker_result`）まで通す（SEC-4・SUP-6・#1614 の事後監査。`tests/exec_audit.rs`）。
///
/// `work` の `ExecError` は本番と同じ `from_exec_error` で写す（rootfs の固定の失敗を通すには
/// [`run_in_worker_trait_audited_for_test`] と [`pin_exec_bundle_with_swap_for_test`]）。対象の特定を要する違反（`rootfs_is_host_root` 等）を
/// 非特権で起こし、worker の結果行を経た記録を確かめるためだけに使う。`exec-test-support` feature を付けた
/// ビルドにだけ存在し、本番経路は必ず [`run_command_with_pidfd`] を使う。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn run_in_worker_audited_for_test(
    timeout: Duration,
    work: impl FnOnce() -> Result<ExecOutcome, ExecError>,
    container: Option<&ContainerId>,
    audit: &dyn AuditSink,
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    let result = run_in_worker_with(
        Deadline::after(timeout),
        WORKER_GRACE,
        || Ok(()),
        ListenerPolicy::None,
        None,
        |_, _| work().map_err(from_exec_error_staged),
    );
    audit_worker_result(result, container, audit)
}

/// 結合試験専用の入口: [`run_in_worker_audited_for_test`] の `work` が `TraitError` を返す版（`ExecError` の写像を
/// 通さない。[`pin_exec_bundle_with_swap_for_test`] の結果を本番と同じ worker・親側の記録点まで通す。#1702）。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn run_in_worker_trait_audited_for_test(
    timeout: Duration,
    work: impl FnOnce() -> Result<ExecOutcome, TestWorkerError>,
    container: Option<&ContainerId>,
    audit: &dyn AuditSink,
) -> Result<AuditedOutcome, AuditedRejection<TraitError>> {
    let result = run_in_worker_with(
        Deadline::after(timeout),
        WORKER_GRACE,
        || Ok(()),
        ListenerPolicy::None,
        None,
        |_, _| work().map_err(|e| e.0),
    );
    audit_worker_result(result, container, audit)
}

/// 結合試験専用: worker の失敗（段つき）を試験側へ運ぶ不透明な型（SEC-4・ERR-4・#3294）。
///
/// 内部の `WorkerError` を公開しないための包み。`TraitError` から `?` で変換でき（段なし）、
/// [`pin_exec_bundle_with_swap_for_test`] は本番と同じ写像（`from_pin_error_staged`）で段つきの値を返す。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
#[derive(Debug)]
pub struct TestWorkerError(WorkerError);

#[cfg(feature = "exec-test-support")]
impl From<TraitError> for TestWorkerError {
    fn from(error: TraitError) -> Self {
        Self(WorkerError::from(error))
    }
}

/// 結合試験専用の入口: `load_exec_bundle` と同じ経路（`config.json` の読み込み → 検証 → rootfs の固定 →
/// [`from_pin_error_staged`] の写像）で、検証と固定の間に `swap` を挟む（「検証後の差し替え」の再現。#1702）。
///
/// 成功時は `Ok(())`（固定した fd は捨てる）。`exec-test-support` feature を付けたビルドにだけ存在する。
#[cfg(feature = "exec-test-support")]
#[doc(hidden)]
pub fn pin_exec_bundle_with_swap_for_test(
    bundle: &std::path::Path,
    swap: impl FnOnce(),
) -> Result<(), TestWorkerError> {
    let config = load_config(&bundle.join("config.json"))
        .map_err(|e| TraitError::new(e.code(), stage_message(IsolationStage::Landlock, e)))?;
    fandhe_container_core::oci_runtime::pin_bundle_rootfs_with_swap_for_test(bundle, &config, swap)
        .map(|_| ())
        .map_err(|e| TestWorkerError(from_pin_error_staged(e)))
}

/// worker の結果を pipe 用の 1 行へ符号化する。成功は `ok <command|setup> <違反の理由コードまたは -> <ERR-1 コード
/// （`setup` のときの子が報告した失敗の分類。`command` は -。#2763）> <失敗した手順の段（core の `ExecChildStep` のトークン。
/// `command` と、段を受け取れなかった `setup` は -。#2822）> <exited|signaled>
/// <値> <適用した rlimit 数> <子へ持ち越した rlimit 数（0 か 1）> <capability 数> <Landlock 数> <seccomp 命令数>
/// <補助グループの扱い> <その件数> <実行方式（sealed_copy|pinned_inode）> <現行方式の理由コードまたは -> <コマンドの
/// 子の PID（10 進。起動していなければ -）>`、失敗は
/// `err <ERR-1 コード> <拒否した段または -> <worker の経路の違反の 種別/理由コード または -> <メッセージ>`（改行は
/// 空白へ置換。違反の欄は `exec_target/exec_target_not_nested_pid1`・`rootfs_pivot/rootfs_is_host_root` の形。段の欄は
/// `IsolationStage::as_str` のトークンで、違反を運ぶときだけ出し、違反なしは常に -。段を違反の欄の前に置くのは、欄の無い
/// 旧形式の行を必ず壊れた行にするため〔旧形式の違反の欄 `exec_target/...` は未知の段、メッセージ先頭の `exec` が段に
/// 誤受理されない〕。SEC-4・ERR-4・#3294）。
fn encode_worker_result(result: &Result<ExecOutcome, WorkerError>) -> Vec<u8> {
    let line = match result {
        Ok(o) => {
            let (started, violation, failure_code, step) = match o.exit {
                ExecExit::Command(_) => ("command", "-", "-", "-"),
                ExecExit::SetupFailed {
                    violation,
                    code,
                    step,
                    ..
                } => (
                    "setup",
                    violation.map_or("-", ViolationReason::as_str),
                    code.as_str(),
                    step.map_or("-", ExecChildStep::as_str),
                ),
                _ => ("unknown", "-", "-", "-"),
            };
            let (kind, value) = match o.exit.child_exit() {
                ChildExit::Exited(n) => ("exited", n),
                ChildExit::Signaled(n) => ("signaled", n),
                _ => ("unknown", 0),
            };
            let groups = match o.supplementary_groups {
                SupplementaryGroups::Cleared { cleared } => cleared,
                other => other.remaining(),
            };
            format!(
                "ok {started} {violation} {failure_code} {step} {kind} {value} {} {} {} {} {} {} {groups} {} {} {}\n",
                o.rlimits_applied,
                o.rlimits_deferred,
                o.capability_bounding_dropped,
                o.landlock_rules,
                o.seccomp_instructions,
                o.supplementary_groups.as_str(),
                o.entrypoint_mode.as_str(),
                o.entrypoint_mode
                    .fallback_reason()
                    .map_or("-", SealedCopyUnavailable::as_str),
                o.command_pid
                    .map_or_else(|| "-".to_owned(), |p| p.get().to_string()),
            )
        }
        Err(e) => {
            let reason = exec_worker_reason_of(&e.error);
            let violation = reason.map_or_else(
                || "-".to_owned(),
                |r| format!("{}/{}", r.kind().as_str(), r.as_str()),
            );
            // 段は違反に付随する。違反の無い失敗・一覧外の違反では、段があっても出さない（復号側の不変条件）。
            let stage = reason.and(e.stage).map_or("-", IsolationStage::as_str);
            format!(
                "err {} {stage} {violation} {}\n",
                e.error.code().as_str(),
                e.error.message().replace(['\n', '\r'], " ")
            )
        }
    };
    let mut line = line;
    if line.len() > WORKER_LINE_MAX {
        // 長すぎるメッセージは UTF-8 の文字境界で切り詰め、改行で終える（切れた行は親が拒否するため）。
        let mut cut = WORKER_LINE_MAX - 1;
        while cut > 0 && !line.is_char_boundary(cut) {
            cut -= 1;
        }
        line.truncate(cut);
        line.push('\n');
    }
    line.into_bytes()
}

/// [`from_exec_error`] が分離違反の末尾へ付ける目印（`<種別>/<理由コード>, <ビヘイビア ID>)` の前まで）。
const VIOLATION_MARKER: &str = " (violation: ";

/// `err` が worker の経路の違反による拒否なら、その理由を返す（SEC-4・SUP-6・SEC-1・#1465）。
///
/// [`from_exec_error`] の末尾の `<種別>/<理由コード>` を core の許可リスト（`ViolationReason::EXEC_WORKER_REASONS`。
/// 種別 `exec_target` の 12 理由と種別 `rootfs_pivot` の `rootfs_is_host_root`）で引き直す。一覧外の種別・理由
/// （worker の経路では生じない。core の `exec/violation_scan.rs` の単体テストが固定する）は `None`。メッセージは
/// core の静的トークンだけから組み立てられ、外部入力は載らない。
fn exec_worker_reason_of(err: &TraitError) -> Option<ViolationReason> {
    let tail = err.message().rsplit_once(VIOLATION_MARKER)?.1;
    let (token, _) = tail.split_once(", ")?;
    let (kind, reason) = token.split_once('/')?;
    ViolationReason::from_exec_worker_token(kind, reason)
}

/// [`encode_worker_result`] の逆変換。形式に合わない入力（空・切れた行・未知の種別）は `Internal`（fail-closed）。
fn decode_worker_result(line: &[u8]) -> Result<ExecOutcome, WorkerFailure> {
    let malformed = || {
        WorkerFailure::from(TraitError::new(
            ErrorCode::Internal,
            stage_message(
                IsolationStage::Spawn,
                "the exec worker returned a malformed result",
            ),
        ))
    };
    let text = String::from_utf8_lossy(line);
    let text = text.strip_suffix('\n').ok_or_else(malformed)?;
    if let Some(rest) = text.strip_prefix("err ") {
        let (code, rest) = rest.split_once(' ').ok_or_else(malformed)?;
        // 段の欄（違反の欄の前）。欄の無い旧形式の行は、次の欄が段として未知のトークンになるか違反の欄が
        // 欠けるため、いずれも壊れた行になる（fail-closed。#3294）。
        let (stage, rest) = rest.split_once(' ').ok_or_else(malformed)?;
        let stage = match stage {
            "-" => None,
            // 許可リスト（core の `IsolationStage::ALL`）で静的トークンへ引き直す。未知・綴り違いは拒否する。
            token => Some(IsolationStage::from_token(token).ok_or_else(malformed)?),
        };
        let (violation, message) = rest.split_once(' ').unwrap_or((rest, ""));
        let violation = match violation {
            "-" => None,
            // 許可リスト（core の `EXEC_WORKER_REASONS`）で `<種別>/<理由>` を静的トークンへ引き直す。未知・一覧外・
            // 種別の食い違いは記録せず結果行の不正として拒否する（fail-closed）。
            token => Some(
                token
                    .split_once('/')
                    .and_then(|(kind, reason)| {
                        ViolationReason::from_exec_worker_token(kind, reason)
                    })
                    .ok_or_else(malformed)?,
            ),
        };
        // 未知の code は行全体を malformed として拒否する（fail-closed。方針は core の `ErrorCode` の doc。
        // untrusted な message も出力へ載せない）。
        let code = ErrorCode::from_name(code).ok_or_else(malformed)?;
        // 段は違反に付随する。違反なしで段あり（食い違い）は壊れた行として拒否する。
        if stage.is_some() && violation.is_none() {
            return Err(malformed());
        }
        return Err(WorkerFailure {
            error: TraitError::new(code, message),
            violation,
            stage,
        });
    }
    let rest = text.strip_prefix("ok ").ok_or_else(malformed)?;
    let mut it = rest.split(' ');
    let started = it.next().ok_or_else(malformed)?;
    let violation = match it.next().ok_or_else(malformed)? {
        "-" => None,
        // 許可リスト（core の `ENTRYPOINT_REASONS`）で静的トークンへ引き直す。未知の名前は記録せず拒否（#1595）。
        name => Some(ViolationReason::from_entrypoint_token(name).ok_or_else(malformed)?),
    };
    // 起動していない（`setup`）ときの子が報告した失敗の分類。`command` には `-` だけを受け、`setup` には
    // 既知の ERR-1 コード名だけを受ける（未知・食い違いは壊れた行。fail-closed。#2763）。
    let failure_code = match it.next().ok_or_else(malformed)? {
        "-" => None,
        name => Some(ErrorCode::from_name(name).ok_or_else(malformed)?),
    };
    // 子が失敗した手順の段。core の固定語彙で静的な値へ引き直す（未知のトークンは壊れた行。fail-closed）。`-` は
    // 段を受け取れなかった場合（`setup`）と `command`（#2822）。
    let step = match it.next().ok_or_else(malformed)? {
        "-" => None,
        token => Some(ExecChildStep::from_token(token).ok_or_else(malformed)?),
    };
    let kind = it.next().ok_or_else(malformed)?;
    let value: i32 = it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(malformed)?;
    let child = match kind {
        "exited" => ChildExit::Exited(value),
        "signaled" => ChildExit::Signaled(value),
        _ => return Err(malformed()),
    };
    let exit = match (started, violation, failure_code, step) {
        ("command", None, None, None) => ExecExit::Command(child),
        ("setup", violation, Some(code), step) => ExecExit::SetupFailed {
            exit: child,
            violation,
            code,
            step,
        },
        _ => return Err(malformed()),
    };
    let mut count = || -> Result<usize, WorkerFailure> {
        it.next().and_then(|v| v.parse().ok()).ok_or_else(malformed)
    };
    let (rlimits_applied, rlimits_deferred) = (count()?, count()?);
    // 持ち越すのは `RLIMIT_FSIZE` だけ（契約は 0 か 1）。範囲外は壊れた行として拒否する。
    if rlimits_deferred > 1 {
        return Err(malformed());
    }
    let capability_bounding_dropped = count()?;
    let (landlock_rules, seccomp_instructions) = (count()?, count()?);
    let groups_kind = it.next().ok_or_else(malformed)?;
    let groups: usize = it
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(malformed)?;
    let supplementary_groups = match groups_kind {
        "already_empty" if groups == 0 => SupplementaryGroups::AlreadyEmpty,
        "cleared" => SupplementaryGroups::Cleared { cleared: groups },
        "kept_setgroups_denied" => SupplementaryGroups::KeptSetgroupsDenied { kept: groups },
        // `process.user.additionalGids` を適用した（写像と照合済みの非空指定。#2770）。件数は 1 以上。
        "applied" if groups > 0 => SupplementaryGroups::Applied { count: groups },
        _ => return Err(malformed()),
    };
    let mode = it.next().ok_or_else(malformed)?;
    let reason = it.next().ok_or_else(malformed)?;
    let entrypoint_mode = EntrypointExecMode::from_tokens(mode, reason).ok_or_else(malformed)?;
    // 10 進の正の数だけ受ける（0・負・非数値・先頭の `+` は壊れた行。`-` は起動していない）。起動したコマンドには必須で、
    // 起動していない（`setup`）のに値があるのも壊れた行とする（fail-closed。記録に使う値を捏造しない）。
    let command_pid = match it.next().ok_or_else(malformed)? {
        "-" => None,
        v if v.bytes().all(|b| b.is_ascii_digit()) => {
            Some(v.parse::<NonZeroU32>().map_err(|_| malformed())?)
        }
        _ => return Err(malformed()),
    };
    // 起動したコマンド（`command`）には PID が必須で、起動していない（`setup`）のに PID があるのも不正（双方向。SEC-4・ESC-06）。
    let pid_consistent = matches!(exit, ExecExit::SetupFailed { .. }) != command_pid.is_some();
    if it.next().is_some() || !pid_consistent {
        return Err(malformed());
    }
    Ok(ExecOutcome {
        exit,
        command_pid,
        rlimits_applied,
        rlimits_deferred,
        capability_bounding_dropped,
        landlock_rules,
        seccomp_instructions,
        supplementary_groups,
        entrypoint_mode,
        stale_exec_cgroups: ExecCgroupSweep::default(),
        seccomp_listener: ExecListenerHandover::NotApplicable,
        seccomp_audit: ExecSeccompAudit::NOT_APPLICABLE,
    })
}

/// worker（exec 専用プロセス）がコマンドの起動で使う入出力の束（引数の数を抑える。#4282）。
#[derive(Clone, Copy)]
struct WorkerIo<'a> {
    /// コマンドの標準入出力の指定。
    stdio: ExecStdio<'a>,
    /// コマンドの pidfd を親（stream-exec の helper）へ渡す socketpair の送信側（`signal` のフックがあるときだけ。#4282）。
    signal_tx: Option<BorrowedFd<'a>>,
    /// tty の exec か（`pty` のフックがある呼び出し。worker は pty を割り当てて master を親へ送り、slave を stdio にする。#4416）。
    tty: bool,
}

/// stdio の fd が 1 本でも指定されているか（tty との併用の検査用。#4416）。
fn stdio_has_fd(stdio: &ExecStdio<'_>) -> bool {
    stdio.stdin.is_some() || stdio.stdout.is_some() || stdio.stderr.is_some()
}

/// 特定済みの対象に対して、参加 → 制限の再適用 → 実行 → 待機を順に行う（[`run_command_with_pidfd`] の本体）。
fn run_with_target(
    proof: &ExecWorkerProof,
    target: &ExecTarget,
    request: &ExecRequest,
    deadline: Deadline,
    child_cgroup: Option<&ExecChildCgroup>,
    senders: (ExecListenerSender, Option<ExecPtySender>),
    io: WorkerIo<'_>,
) -> Result<ExecOutcome, WorkerError> {
    let (listener, pty_sender) = senders;
    // コマンドだけを入れる子 cgroup は、呼び出しプロセスが fork 前に作って所有する（worker は fd を継承して使う。
    // 同名の既存を後始末で止めないため。#1466）。配置の記録が無ければ `identify_pid1` が先に拒否しここへ来ない。
    let child_cgroup = child_cgroup.ok_or_else(|| {
        TraitError::new(
            ErrorCode::Internal,
            stage_message(
                IsolationStage::CgroupJoin,
                "the exec child cgroup was not created",
            ),
        )
    })?;
    let result = run_in_child_cgroup(
        proof,
        target,
        request,
        deadline,
        child_cgroup,
        (listener, pty_sender),
        io,
    );
    // 成否によらず、コマンドの子孫を子 cgroup ごと止める（exec の終了後に子孫を残さない。削除は呼び出しプロセスが行う）。
    // 失敗しても呼び出しプロセスの後始末が改めて `cgroup.kill` する。
    let _ = child_cgroup.kill_all();
    result
}

/// launch 時の env 上書き（`KEY=VALUE`）を、`base` に前から後勝ちで重ねる。
///
/// `launch_env` は `container_options::store::launch_env_for` の順（CDI の env → `--env`）で渡す。結果は launch の
/// `LaunchOptions::merged_env` と同じ値になる（SUP-12・GPU-2・#2713・#2774）。
fn overlay_launch_env(
    mut base: ContainerEnv,
    launch_env: &[String],
) -> Result<ContainerEnv, WorkerError> {
    for entry in launch_env {
        let (key, value) = entry.split_once('=').ok_or_else(|| {
            TraitError::new(
                ErrorCode::InvalidArgument,
                "a launch env override is malformed",
            )
        })?;
        base = base.with_var(key, value).map_err(from_exec_error_staged)?;
    }
    Ok(base)
}

/// [`run_with_target`] の本体: 準備 → 参加 → 再適用 → コマンドの起動と待機。
fn run_in_child_cgroup(
    proof: &ExecWorkerProof,
    target: &ExecTarget,
    request: &ExecRequest,
    deadline: Deadline,
    child_cgroup: &ExecChildCgroup,
    senders: (ExecListenerSender, Option<ExecPtySender>),
    io: WorkerIo<'_>,
) -> Result<ExecOutcome, WorkerError> {
    let (listener, pty_sender) = senders;
    // 参加する cgroup の準備（参加の前に済ませる。失敗しても呼び出し側が子 cgroup の後始末を行う）。
    let cgroup = prepare_cgroup_join_staged(target)?;
    // `config.json` は 1 回だけ読み、制限の準備とコマンドの環境の両方に使う（同じ定義から導く）。
    let (config, rootfs) = load_exec_bundle(&target.bundle)?;
    // コマンドの環境はコンテナ定義（`process.env`）が基底で、呼び出しプロセスの環境は使わない（#1457）。
    // launch 時の起動オプションの env 上書きは、exec 固有の指定(`request`)より前に重ねる(SUP-12・#2713)。
    let base = ContainerEnv::from_config(&config).map_err(from_exec_error_staged)?;
    let base = overlay_launch_env(base, &target.launch_env)?;
    let command = request.command(&base)?;
    let restrictions = core_prepare_exec_restrictions(
        proof,
        &target.pid1,
        &config,
        &rootfs,
        &target.rlimits,
        &target.launch_isolation,
        request.user,
    )
    .map_err(from_exec_error_staged)?
    // listener の送り手を付ける。ACK 待ちは全体の期限までに縛る（REPAIR-5）。親は worker の終了を待つ前に受信する。
    .with_seccomp_listener(listener.with_ack_deadline(deadline.at));
    let restrictions = match &request.cwd {
        Some(cwd) => restrictions.with_working_dir(cwd.clone()),
        None => restrictions,
    };
    // 方式の切り替えを黙って行わない（オーナー判断 2026-10-09・#1531・REPAIR-4）。判定の直後に 1 回だけ出す。
    let entrypoint_mode = restrictions.entrypoint_mode();
    // 送信は待たない best-effort で結果は捨てる（#1698）。縮退の事実の確かな観測口は `ExecOutcome::entrypoint_mode`。
    let _ = log_entrypoint_mode(entrypoint_mode);
    // cgroup が先: delete は cgroup が空のときだけ消すので、mount namespace に居る worker は必ず delete を拒ませる。
    // cgroup が先に消えていれば参加が失敗し、namespace に入らない（消す overlay の upper を使わない。OCI-2・SEC-1）。
    deadline.remaining("joining the cgroup")?;
    join_cgroup_staged(cgroup)?;
    deadline.remaining("joining namespaces")?;
    enter_namespaces_staged(target)?;
    deadline.remaining("reapplying restrictions")?;
    let report = reapply_restrictions_staged(restrictions)?;
    let rlimits_deferred = report.rlimits_deferred();
    let (rlimits_applied, capability_bounding_dropped) = (
        report.rlimits_applied(),
        report.capability_bounding_dropped(),
    );
    let (landlock_rules, seccomp_instructions) =
        (report.landlock_rules(), report.seccomp_instructions());
    // capability 削減を通った結果には必ず載る。無ければ未適用で、下の `require_exec_ready` も拒否する。
    let supplementary_groups = report.supplementary_groups().ok_or_else(|| {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            stage_message(
                IsolationStage::CapabilityDrop,
                "the supplementary groups were not handled",
            ),
        )
    })?;
    let ready = require_exec_ready_staged(report)?;
    deadline.remaining("starting the command")?;
    let stdio = if io.tty {
        // tty の exec: 再適用の後に、コマンドと同じ権利でコンテナの devpts から pty を割り当てる（ホストの devpts は
        // 使わない。SEC-1）。master はコマンドの fork **前** に親へ送って閉じる（コマンドとその子孫に master を継承させない）。
        // 送信は ACK を待たない（SEQPACKET の buffer に積むだけ）。親が拒否しても、親の取り消しで worker ごと止められる。
        let sender = pty_sender.ok_or_else(|| {
            TraitError::new(
                ErrorCode::Internal,
                stage_message(IsolationStage::Spawn, "the pty channel was not provided"),
            )
        })?;
        let (master, slave) = ready
            .allocate_pty(request.terminal.unwrap_or(EXEC_PTY_INITIAL_SIZE))
            .map_err(from_exec_error_staged)?;
        sender.hand_over(master).map_err(from_exec_error_staged)?;
        ChildStdio::from_pty_slave(slave).map_err(from_exec_error_staged)?
    } else {
        // 指定された番号があれば、worker が継承した fd の複製（close-on-exec）をコマンドの子の stdin / stdout / stderr にする。
        let dup = |fd: Option<BorrowedFd<'_>>,
                   msg: &'static str|
         -> Result<Option<OwnedFd>, WorkerError> {
            fd.map(|fd| {
                fd.try_clone_to_owned().map_err(|_| {
                    TraitError::new(
                        ErrorCode::Internal,
                        stage_message(IsolationStage::Spawn, msg),
                    )
                })
            })
            .transpose()
            .map_err(Into::into)
        };
        ChildStdio::from_fds(
            dup(io.stdio.stdin, "failed to duplicate the exec stdin")?,
            dup(io.stdio.stdout, "failed to duplicate the exec stdout")?,
            dup(io.stdio.stderr, "failed to duplicate the exec stderr")?,
        )
        .map_err(from_exec_error_staged)?
    };
    let child = spawn_exec_command_with_stdio(ready, &command, child_cgroup, stdio)
        .map_err(from_exec_error_staged)?;
    // コマンドの pid（4 バイト）と pidfd を親（stream-exec の helper）へ 1 回で渡す（pidfd は SIGKILL 以外のシグナルの宛先。
    // #4282・SUP-6・SEC-1。pid は表示用で `Spawned` frame になる。#4316）。pidfd が無ければ pid だけを渡す。
    // 最善努力: 送れなくても（コンテナの seccomp が `sendmsg` を拒否・親が閉じた）exec は続け、結果は捨てる。
    // 親は届かない間 `NotStarted` を返し、猶予を過ぎると `Unavailable` になる（fail-closed。シグナルは届かない側へ倒れる）。
    if let (Some(tx), Some(pid)) = (io.signal_tx, NonZeroU32::new(child.pid())) {
        let fds: Vec<BorrowedFd<'_>> = child.pidfd().into_iter().collect();
        let _ = crate::sys::send_with_fds(tx, &encode_spawn_note(pid), &fds);
    }
    // 回収する前に控える（worker の PID namespace の値。`SetupFailed` の判定は `exit` が持つ）。
    let spawned_pid = NonZeroU32::new(child.pid());
    let exit = wait_or_stop(
        &deadline,
        |left| child.wait_timeout(left).map_err(from_exec_error),
        |reap| {
            // 子孫ごと止める（親死亡シグナルを解除したコマンド・二重 fork した子孫も対象。#1466）。
            let _ = child_cgroup.kill_all();
            child.kill_and_reap(reap).map_err(from_exec_error)
        },
    )?;
    let command_pid = match exit {
        ExecExit::Command(_) => spawned_pid,
        _ => None,
    };
    Ok(ExecOutcome {
        exit,
        command_pid,
        rlimits_applied,
        rlimits_deferred,
        capability_bounding_dropped,
        landlock_rules,
        seccomp_instructions,
        supplementary_groups,
        entrypoint_mode,
        stale_exec_cgroups: ExecCgroupSweep::default(),
        seccomp_listener: ExecListenerHandover::NotApplicable,
        seccomp_audit: ExecSeccompAudit::NOT_APPLICABLE,
    })
}

/// 試験専用: 指定の `exit` を持つ成功側の結果を作る（`healthcheck::exec_helper` の写像の試験が使う。#2441）。
/// 他のフィールドは worker の結果行の復号結果の既定的な値。
#[cfg(test)]
pub(crate) fn audited_outcome_for_test(exit: ExecExit, audit: AuditDelivery) -> AuditedOutcome {
    let mut outcome = decode_worker_result(
        b"ok command - - - exited 0 15 1 23 3 120 cleared 4 sealed_copy - 4321\n",
    )
    .expect("decode");
    outcome.exit = exit;
    AuditedOutcome {
        outcome,
        audit,
        exit_audit: AuditDelivery::NotApplicable,
    }
}

/// エントリポイントの実行方式の構造化ログ 1 行（JSON。値は固定語彙のみ。REPAIR-4・#1531）。
///
/// `{"component":"supervisor.exec","operation":"entrypoint_mode","mode":"pinned_inode","reason":"lsm_apparmor"}` の形で、
/// 封印した複製なら `reason` は空文字列（`supervisor.monitor` の `code` と同じ流儀）。パス・LSM 名の生文字列は含めない。
fn entrypoint_mode_log_line(mode: EntrypointExecMode) -> String {
    format!(
        "{{\"component\":\"supervisor.exec\",\"operation\":\"entrypoint_mode\",\"mode\":\"{}\",\"reason\":\"{}\"}}",
        mode.as_str(),
        mode.fallback_reason()
            .map_or("", SealedCopyUnavailable::as_str)
    )
}

/// [`entrypoint_mode_log_line`] を stderr へ待たずに出す（`run_in_child_cgroup` の worker から呼ばれる）。
///
/// core の `emit_diagnostic_line`（#1697・#1698・REPAIR-5）経由で、stderr が AF_UNIX socket のときだけ
/// `send(MSG_DONTWAIT | MSG_NOSIGNAL)` を 1 回送る。pipe・ファイル・端末へは出さない（読み手の止まった満杯の
/// pipe で worker が namespace 参加の前に止まらないための後退。確かな観測口は `ExecOutcome::entrypoint_mode`）。
/// stderr のロックは取らない（fork 時に別スレッドが持っていたロックでのデッドロックを避ける）。
fn log_entrypoint_mode(mode: EntrypointExecMode) -> DiagnosticDelivery {
    log_entrypoint_mode_to(std::io::stderr().as_fd(), mode)
}

/// [`log_entrypoint_mode`] の出力先を差し替えられる版（試験用に socket pair を渡す）。
fn log_entrypoint_mode_to(out: BorrowedFd<'_>, mode: EntrypointExecMode) -> DiagnosticDelivery {
    emit_diagnostic_line_to(out, &entrypoint_mode_log_line(mode))
}

/// 起動後の子に対する期限内の待機。期限が既に切れていれば待たずに直ちに `kill` で停止・回収してから `Timeout`
/// を返す（`?` で早期 return して子を残さない。REPAIR-5・SUP-6・TASK-163.4）。`wait` は残り時間で待ち、
/// `kill` は回収待ちの上限を受けて SIGKILL と回収を行う。
fn wait_or_stop<T>(
    deadline: &Deadline,
    wait: impl FnOnce(Duration) -> Result<T, TraitError>,
    stop: impl FnOnce(Duration) -> Result<ChildExit, TraitError>,
) -> Result<T, TraitError> {
    /// 期限切れ後の SIGKILL 回収待ちの上限。
    const REAP_TIMEOUT: Duration = Duration::from_secs(5);
    match deadline.remaining("waiting for the command") {
        Ok(left) => match wait(left) {
            Ok(exit) => Ok(exit),
            // 待機エラー後も子が未回収の可能性がある（`ContainerChild::wait_timeout` の契約）。ハンドルを
            // 失って worker・コンテナ内コマンドを残さないよう、回収を試みてから元のエラーを返す。
            // `stop` は回収済みなら kill せず Ok を返すため、`Timeout`（既に kill・回収済み）でも安全。
            Err(wait_err) => match stop(REAP_TIMEOUT) {
                Ok(_) => Err(wait_err),
                Err(stop_err) => Err(TraitError::new(
                    wait_err.code(),
                    format!(
                        "{}; cleanup also failed: {}",
                        wait_err.message(),
                        stop_err.message()
                    ),
                )),
            },
        },
        Err(expired) => {
            stop(REAP_TIMEOUT)?;
            Err(expired)
        }
    }
}

/// `bundle` の `config.json` を読み、その `root.path` が指す rootfs を固定する。
///
/// エラーメッセージに bundle のパスを含めない（core の `OciConfigError`・rootfs の検査は固定文言）。
fn load_exec_bundle(bundle: &std::path::Path) -> Result<(OciConfig, RootfsDir), WorkerError> {
    let config = load_config(&bundle.join("config.json"))
        .map_err(|e| TraitError::new(e.code(), stage_message(IsolationStage::Landlock, e)))?;
    let rootfs = pin_bundle_rootfs_audited(bundle, &config).map_err(from_pin_error_staged)?;
    Ok((config, rootfs))
}

/// bundle の rootfs の固定の失敗を、`code` を保ったまま `TraitError` へ写す（SEC-4・SEC-1・SUP-6・#1702）。
///
/// 文言は従来どおり `exec stage validate: <固定文言>`。検証後の差し替えによる拒否
/// （[`RootfsPinError::violation`] が `Some`）だけ、[`from_exec_error`] と同じ末尾の目印
/// （[`violation_marker`]）を付ける。worker の結果行はこの目印から `<種別>/<理由>` を運び
/// （[`exec_worker_reason_of`]）、親プロセスが層 `mount` へ 1 件記録する。違反を伴わない失敗は目印なし
/// （記録しない）。メッセージにパスを含めない。
///
/// 段（SEC-4・ERR-4・#3294）:
/// `RootfsPinError` は段を持たない。違反を伴うとき（検証後の差し替え）だけ、利用者向けメッセージが既に明示している
/// 呼び出し点の段 `Validate`（`exec stage validate:`）を段として運ぶ（`from_violation_at` と同じく呼び出した段を記録する）。
/// 違反を伴わない失敗は段なし（記録しない）。`error` のバイト列は段の追加前と同一。
fn from_pin_error_staged(err: RootfsPinError) -> WorkerError {
    let stage = err.violation().map(|_| IsolationStage::Validate);
    let marker = err.violation().map_or_else(String::new, violation_marker);
    WorkerError {
        error: TraitError::new(
            err.error().code(),
            stage_message(
                IsolationStage::Validate,
                format_args!("{}{marker}", err.error().message()),
            ),
        ),
        stage,
    }
}

/// 分離違反の末尾の目印 ` (violation: <種別>/<理由コード>, <ビヘイビア ID>)`（[`exec_worker_reason_of`] が引き直す形）。
fn violation_marker(reason: ViolationReason) -> String {
    format!(
        "{VIOLATION_MARKER}{}/{}, {})",
        reason.kind().as_str(),
        reason.as_str(),
        reason.behavior_id()
    )
}

/// `ExecError` を `code` を保ったまま `TraitError` へ写す（段名はメッセージへ含める）。
///
/// 分離違反による拒否（`ExecError::violation`。SEC-4）は、種別・理由コード・ビヘイビア ID をメッセージの
/// 末尾に機械可読な形で残す（`TraitError` は違反記録を運べないため）。違反の対象（期待 cgroup パス・rootfs の
/// パス）はメッセージへ含めない。worker の経路の違反の監査記録は通しの入口 [`run_command_with_pidfd`] が親プロセスで行い、
/// worker は末尾の目印から `<種別>/<理由>` を結果行へ載せる（[`exec_worker_reason_of`]。#1465）。
fn from_exec_error(err: ExecError) -> TraitError {
    from_exec_error_staged(err).error
}

/// 利用者向けの段つきメッセージ `exec stage <段名>: <本文>` を組み立てる唯一の入口（ERR-4・ERR-1・SUP-6・#4678）。
///
/// 段名は [`IsolationStage::as_str`] の snake_case（`validate`・`spawn`・`set_ns` 等）で、監査の `stage` 欄・worker の
/// `err` 行の段の欄と同じ語彙。Debug の綴り（`SetNs`）は出さない（#3114 の (g) のオーナー判断で出力のバイト列の変更を承認済み）。
fn stage_message(stage: IsolationStage, detail: impl std::fmt::Display) -> String {
    format!("exec stage {}: {detail}", stage.as_str())
}

/// [`from_exec_error`] に拒否の段を足した版（SEC-4・ERR-4・SUP-6・#3294）。
///
/// 違反による拒否のときだけ `ExecError::stage` を運ぶ（違反を伴わない失敗は段なし。記録しないため）。`error` の
/// バイト列（`exec stage <段名>: ...` と目印）は [`from_exec_error`] と同一で変えない（#3114）。
fn from_exec_error_staged(err: ExecError) -> WorkerError {
    let stage = err.violation.as_ref().map(|_| err.stage);
    let violation = err
        .violation
        .as_ref()
        .map_or_else(String::new, |v| violation_marker(v.reason));
    WorkerError {
        error: TraitError::new(
            err.code,
            stage_message(err.stage, format_args!("{}{violation}", err.message)),
        ),
        stage,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    /// ERR-4・ERR-1・SUP-6・#4678: 段つきメッセージの段名は全変種で `IsolationStage::as_str` の snake_case
    /// （Debug の綴りを出さない）。
    #[test]
    fn err4_4678_stage_message_uses_as_str_for_every_stage() {
        assert_eq!(
            super::stage_message(IsolationStage::SetNs, "denied"),
            "exec stage set_ns: denied"
        );
        assert_eq!(
            super::stage_message(IsolationStage::CgroupJoin, format_args!("{}", 3)),
            "exec stage cgroup_join: 3"
        );
        for stage in IsolationStage::ALL {
            assert_eq!(
                super::stage_message(stage, "x"),
                format!("exec stage {}: x", stage.as_str())
            );
            assert!(!stage.as_str().contains(char::is_uppercase), "{stage:?}");
        }
    }

    /// REPAIR-5・#4733: 結果行が無く書き込み端も閉じない場合、`read_worker_result_line` は期限で `Internal` を返す。
    #[test]
    fn repair5_4733_worker_result_read_times_out_as_internal() {
        let (mut r, w) = std::io::pipe().unwrap();
        // 回帰して EOF 待ちに戻っても書き込み端を独立に閉じ、経過時間の assert で失敗させる（REPAIR-5）。
        let _w = crate::deadline_read::close_after(w, Duration::from_secs(5));
        let t0 = Instant::now();
        let err = read_worker_result_line(&mut r, Duration::from_millis(200)).unwrap_err();
        let el = t0.elapsed();
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(
            err.message(),
            "exec stage spawn: the worker result was not received in time"
        );
        assert!(
            el >= Duration::from_millis(200) && el < Duration::from_secs(2),
            "{el:?}"
        );
    }

    /// OCI-1・SUP-6・#2712: 作業ディレクトリは launch と同じ規則で検証し、違反は fork の前に `InvalidArgument`。
    #[test]
    fn oci1_sup6_2712_exec_request_validates_cwd() {
        let with_cwd = |cwd: &str| {
            ExecRequest::new("/bin/echo", ["echo"])
                .unwrap()
                .with_cwd(std::path::Path::new(cwd))
        };
        let request = with_cwd("/srv//app/").unwrap();
        assert_eq!(request.cwd.unwrap().components(), ["srv", "app"]);
        for bad in ["", "srv", "./srv", "/srv/../etc", "/a\\b", "/a\0b"] {
            let e = with_cwd(bad).unwrap_err();
            assert_eq!(e.code(), ErrorCode::InvalidArgument, "{bad:?}");
            assert_eq!(
                e.message(),
                "exec stage validate: the exec cwd must be a normalized absolute path without .. components"
            );
        }
    }

    #[test]
    fn sec4_3805_exec_request_debug_redacts_env_values() {
        let req = ExecRequest::new("/bin/echo", ["echo", "hi"])
            .unwrap()
            .with_env(&[EnvVar::parse("TOKEN=s3cr3t-value").unwrap()])
            .unwrap();
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("s3cr3t-value"), "{dbg}");
        assert_eq!(
            dbg,
            "ExecRequest { path: \"/bin/echo\", args: [\"echo\", \"hi\"], env_keys: [\"TOKEN\"], env_bytes: 19, cwd: None, user: None, terminal: None }"
        );
    }

    use super::*;
    use fandhe_container_core::audit_log::{AuditDelivery, AuditLayer, AuditRecord};

    /// GPU-2・SUP-12・#2713・#2774・#5564: 保存文書の env 上書きを exec の本番の重ね方（`overlay_launch_env`）で `process.env` に
    /// 重ねると、launch の `LaunchOptions::merged_env`（`process.env` → CDI の env → `--env`）と同じ値になる。同じキーは `--env` が勝つ。
    #[test]
    fn gpu2_sup12_5564_exec_env_matches_launch_with_cdi_env() {
        use crate::container_options::{document::ContainerOptionsDocument, store::launch_env_of};
        use fandhe_container_core::oci_runtime::LaunchOptions;

        let cdi_env = vec!["GPU_VISIBLE=0".to_owned(), "TOKEN=from-cdi".to_owned()];
        let env = vec!["TOKEN=dummy-value".to_owned()];
        let doc = ContainerOptionsDocument::new(vec![], env.clone(), None, None, vec![])
            .unwrap()
            .with_cdi(vec!["example.com/gpu=0".to_owned()], cdi_env.clone())
            .unwrap();
        let process_env = ["PATH=/usr/bin".to_owned(), "GPU_VISIBLE=image".to_owned()];

        let overlay = |base, over: &[String]| overlay_launch_env(base, over).map_err(|e| e.error);
        let base = overlay(ContainerEnv::empty(), &process_env).unwrap();
        let exec_env = overlay(base, &launch_env_of(&doc)).unwrap();
        let exec_env: Vec<String> = exec_env.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let launch = LaunchOptions::try_default()
            .unwrap()
            .with_cdi_env(cdi_env)
            .unwrap()
            .with_env(env)
            .unwrap()
            .merged_env(&process_env);
        assert_eq!(
            exec_env,
            ["PATH=/usr/bin", "GPU_VISIBLE=0", "TOKEN=dummy-value"]
        );
        assert_eq!(exec_env, launch);
    }

    /// SUP-6・CRI-5・#4316: worker → 親の pid の目印は 4 バイトの big-endian で、長さが違う・0 は pid 不明になる。
    #[test]
    fn sup6_4316_spawn_note_roundtrips_and_rejects_malformed() {
        let pid = NonZeroU32::new(4242).unwrap();
        assert_eq!(encode_spawn_note(pid), [0, 0, 0x10, 0x92]);
        assert_eq!(decode_spawn_note(&[0, 0, 0x10, 0x92]), Some(pid));
        assert_eq!(decode_spawn_note(&[0, 0, 0, 0]), None);
        assert_eq!(decode_spawn_note(&[1]), None);
        assert_eq!(decode_spawn_note(&[0, 0, 0x10]), None);
        assert_eq!(decode_spawn_note(&[0, 0, 0, 0, 1]), None);
    }

    /// SUP-6・CRI-5・#4316: 実プロセスの pid を中継すると `PidfdSignaler::command_pid` がその値を具体値で返し、pidfd も採れる。
    #[test]
    fn sup6_4316_pidfd_signaler_reports_the_relayed_child_pid() {
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let pid = NonZeroU32::new(child.id()).unwrap();
        let (tx, rx) = UnixStream::pair().unwrap();
        rx.set_nonblocking(true).unwrap();
        let signaler = PidfdSignaler::new(rx);
        // 未着の間は None（待たない）。
        assert_eq!(signaler.command_pid(), None);
        let fd = std::fs::File::open("/dev/null").unwrap();
        crate::sys::send_with_fds(tx.as_fd(), &encode_spawn_note(pid), &[fd.as_fd()]).unwrap();
        assert_eq!(signaler.command_pid(), Some(pid));
        // 2 回目以降も同じ値。
        assert_eq!(signaler.command_pid(), Some(pid));
        let _ = child.kill();
        let _ = child.wait();
    }

    /// SEC-4・SUP-6・#2632・#5733: 記録できなかった件数が、副原因ごとの固定語彙の行として出力先へ届く。0 件の集計は何も書かない。
    #[test]
    fn sec4_2632_exec_responder_report_reaches_fd2_as_unrecorded_line() {
        let (tx, rx) = UnixStream::pair().unwrap();
        emit_seccomp_report_to(
            tx.as_fd(),
            CounterSnapshot {
                recorded: 1,
                unrecorded: 3,
                unrecorded_fork_again: 1,
                ..CounterSnapshot::default()
            },
        );
        emit_seccomp_report_to(tx.as_fd(), CounterSnapshot::default());
        drop(tx);
        let mut got = String::new();
        std::io::Read::read_to_string(&mut &rx, &mut got).unwrap();
        assert_eq!(
            got,
            concat!(
                "{\"component\":\"supervisor\",\"event\":\"seccomp_audit_unrecorded\",\"count\":2}\n",
                "{\"component\":\"supervisor\",\"event\":\"seccomp_audit_unrecorded\",\"count\":1,\"primary\":\"isolation_fork_again\"}\n"
            )
        );
    }

    /// SUP-6・#4316: fd が無い・4 バイトに満たない中継では pid は None のまま（pidfd の扱いは従来どおり）。
    #[test]
    fn sup6_4316_short_note_keeps_pid_unknown() {
        let (tx, rx) = UnixStream::pair().unwrap();
        rx.set_nonblocking(true).unwrap();
        let signaler = PidfdSignaler::new(rx);
        crate::sys::send_with_fds(tx.as_fd(), &[1u8], &[]).unwrap();
        assert_eq!(signaler.command_pid(), None);
    }
    use fandhe_container_core::exec::{IntegrityLsm, PathBoundLsm, exec_child_violation_reasons};
    use fandhe_container_core::traits::{
        CgroupPlacement, CgroupScope, ContainerStatus, StateRevision,
    };

    fn record(status: ContainerStatus) -> StateRecord {
        StateRecord::new(
            status,
            std::env::temp_dir().join("b"),
            StateRevision::from_raw(1),
        )
        .unwrap()
    }

    fn cid() -> ContainerId {
        ContainerId::new("c1").unwrap()
    }

    /// 全 16 種の launch 記録（`Nofile` は (700, 1500)、他は種別の添字から決める具体値）。
    fn full_rlimits() -> Rlimits {
        use fandhe_container_core::rlimits::{Rlimit, RlimitKind};
        Rlimits::new(
            RlimitKind::ALL
                .into_iter()
                .enumerate()
                .map(|(i, k)| {
                    let (soft, hard) = if k == RlimitKind::Nofile {
                        (700, 1500)
                    } else {
                        (i as u64, 100 + i as u64)
                    };
                    Rlimit::new(k, soft, hard).unwrap()
                })
                .collect(),
        )
        .unwrap()
    }

    /// launch 時の分離の記録（rootfs だけのルール。識別子は具体値。#1468）。
    fn launch_isolation() -> fandhe_container_core::launch_isolation::LaunchIsolationRecord {
        use fandhe_container_core::launch_isolation::{
            LaunchIsolationRecord, RecordedLandlock, RecordedRule, RecordedTarget, RootIdentity,
        };
        LaunchIsolationRecord::from_parts(
            RootIdentity::new(44, 1234),
            RecordedLandlock::new(0xFFFF, vec![RecordedRule::new(RecordedTarget::Root, 0x7)])
                .unwrap(),
        )
    }

    /// SUP-6・REPAIR-4・#1531（オーナー判断 2026-10-09「条件付き切り替え」）: 実行方式の構造化ログの具体値。
    /// 封印した複製は `reason` が空、現行方式は理由コードを持つ。
    #[test]
    fn sup6_repair4_entrypoint_mode_log_line_is_exact() {
        assert_eq!(
            entrypoint_mode_log_line(EntrypointExecMode::SealedCopy),
            r#"{"component":"supervisor.exec","operation":"entrypoint_mode","mode":"sealed_copy","reason":""}"#
        );
        assert_eq!(
            entrypoint_mode_log_line(EntrypointExecMode::PinnedInode {
                reason: SealedCopyUnavailable::PathBoundLsm(PathBoundLsm::AppArmor),
            }),
            r#"{"component":"supervisor.exec","operation":"entrypoint_mode","mode":"pinned_inode","reason":"lsm_apparmor"}"#
        );
        assert_eq!(
            entrypoint_mode_log_line(EntrypointExecMode::PinnedInode {
                reason: SealedCopyUnavailable::KernelTooOld,
            }),
            r#"{"component":"supervisor.exec","operation":"entrypoint_mode","mode":"pinned_inode","reason":"kernel_too_old"}"#
        );
    }

    /// REPAIR-4・REPAIR-5（#1698）: 出力先が AF_UNIX socket なら、実行方式の構造化ログがちょうど 1 行届く。
    #[test]
    fn rep4_rep5_1698_entrypoint_mode_log_reaches_unix_socket_exactly_once() {
        use std::os::unix::net::UnixStream;

        fn run(mode: EntrypointExecMode) -> String {
            let (tx, mut rx) = UnixStream::pair().unwrap();
            assert_eq!(
                log_entrypoint_mode_to(tx.as_fd(), mode),
                DiagnosticDelivery::Sent
            );
            rx.set_nonblocking(true).unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 1024];
            while let Ok(n @ 1..) = rx.read(&mut buf) {
                got.extend_from_slice(&buf[..n]);
            }
            String::from_utf8(got).unwrap()
        }

        assert_eq!(
            run(EntrypointExecMode::PinnedInode {
                reason: SealedCopyUnavailable::PathBoundLsm(PathBoundLsm::AppArmor),
            }),
            "{\"component\":\"supervisor.exec\",\"operation\":\"entrypoint_mode\",\"mode\":\"pinned_inode\",\"reason\":\"lsm_apparmor\"}\n"
        );
        assert_eq!(
            run(EntrypointExecMode::SealedCopy),
            "{\"component\":\"supervisor.exec\",\"operation\":\"entrypoint_mode\",\"mode\":\"sealed_copy\",\"reason\":\"\"}\n"
        );
        assert_eq!(
            run(EntrypointExecMode::PinnedInode {
                reason: SealedCopyUnavailable::KernelTooOld,
            }),
            "{\"component\":\"supervisor.exec\",\"operation\":\"entrypoint_mode\",\"mode\":\"pinned_inode\",\"reason\":\"kernel_too_old\"}\n"
        );
    }

    /// 満杯 pipe 試験の子役を示す環境変数（#1698）。
    const FULL_STDERR_CHILD_ENV: &str = "FANDHE_TEST_1698_FULL_STDERR_CHILD";

    /// 子役: stderr を満杯で止め、対照の旧来の出力が戻らないこと・新しい出力が 1 秒未満で捨てて戻ることを
    /// stdout の `RESULT` 行で返す（`process::exit` で終える。止まったスレッドを待たない）。
    fn full_stderr_child_main() -> ! {
        use std::io::Write as _;
        use std::sync::atomic::{AtomicU64, Ordering};

        static WRITTEN: AtomicU64 = AtomicU64::new(0);
        std::thread::spawn(|| {
            let chunk = [b'x'; 4096];
            loop {
                match std::io::stderr().write(&chunk) {
                    Ok(n) => {
                        WRITTEN.fetch_add(u64::try_from(n).unwrap_or(0), Ordering::SeqCst);
                    }
                    // 読み手が閉じた等で満杯にできない（試験の前提が崩れた）。
                    Err(_) => std::process::exit(3),
                }
            }
        });
        let fill_deadline = Instant::now() + Duration::from_secs(5);
        let mut last = WRITTEN.load(Ordering::SeqCst);
        let mut stable_since = Instant::now();
        loop {
            std::thread::sleep(Duration::from_millis(20));
            let now = WRITTEN.load(Ordering::SeqCst);
            if now != last {
                last = now;
                stable_since = Instant::now();
            } else if now > 0 && stable_since.elapsed() >= Duration::from_millis(300) {
                break;
            }
            if Instant::now() >= fill_deadline {
                std::process::exit(4);
            }
        }

        // 対照: 旧来の `writeln!(stderr().lock(), ..)` は 1 秒以内に戻らない。
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let _ = writeln!(std::io::stderr().lock(), "control line");
            let _ = tx.send(());
        });
        let control_blocked = rx.recv_timeout(Duration::from_secs(1)).is_err();

        let start = Instant::now();
        let delivery = log_entrypoint_mode(EntrypointExecMode::PinnedInode {
            reason: SealedCopyUnavailable::PathBoundLsm(PathBoundLsm::AppArmor),
        });
        let within_1s = start.elapsed() < Duration::from_secs(1);
        let dropped = delivery
            == DiagnosticDelivery::Dropped(
                fandhe_container_core::exec::DiagnosticDropReason::NotUnixSocket,
            );

        let mut out = std::io::stdout().lock();
        let _ = writeln!(
            out,
            // libtest が改行なしで出す `test <名前> ... ` の後ろに続かないよう、先頭で改行する。
            "\nRESULT control_blocked={control_blocked} within_1s={within_1s} dropped={dropped}"
        );
        let _ = out.flush();
        std::process::exit(0);
    }

    /// REPAIR-5・SUP-6（#1698）: stderr が読み手の止まった満杯 pipe でも、実行方式のログは 1 秒未満で戻る。
    /// 対照として、旧来の `writeln!(stderr().lock(), ..)` は同じ条件で戻らない。テストバイナリ自身を再実行した子役で照合する。
    #[test]
    fn rep5_sup6_1698_entrypoint_mode_log_returns_with_full_stderr_pipe() {
        use std::process::{Command, Stdio};

        if std::env::var_os(FULL_STDERR_CHILD_ENV).is_some() {
            full_stderr_child_main();
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "exec::tests::rep5_sup6_1698_entrypoint_mode_log_returns_with_full_stderr_pipe",
                "--test-threads=1",
                "--no-capture",
            ])
            .env(FULL_STDERR_CHILD_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            // 読まない（子役の stderr を満杯で止める）。`child` を drop するまで読み端を開いたまま保つ。
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("child with a full stderr pipe did not finish within 10s (REPAIR-5)");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let mut stdout = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut stdout)
            .unwrap();
        assert_eq!(status.code(), Some(0), "child stdout: {stdout}");
        let result = stdout
            .lines()
            .find(|l| l.starts_with("RESULT "))
            .unwrap_or_else(|| panic!("no RESULT line in child stdout: {stdout}"));
        assert_eq!(
            result,
            "RESULT control_blocked=true within_1s=true dropped=true"
        );
    }

    /// SEC-4・SUP-6・#1579・#1595: core の exec の子が報告し得る違反（`exec_child_violation_reasons`）はすべて、
    /// worker 結果の復号が引き直す許可リスト（`from_entrypoint_token`）で往復できる（引けない違反は
    /// 復号で拒否され、SEC-4 の記録が欠ける）。許可リストは 8 理由。
    #[test]
    fn sec4_sup6_setup_violations_match_core_exec_child_violations() {
        let child = exec_child_violation_reasons();
        assert_eq!(child.len(), 8);
        assert_eq!(ViolationReason::ENTRYPOINT_REASONS.len(), 8);
        for r in child {
            assert_eq!(ViolationReason::from_entrypoint_token(r.as_str()), Some(*r));
        }
    }

    /// SUP-6: Running 以外・pid なしは FailedPrecondition。
    #[test]
    fn sup6_identify_rejects_non_running_or_pidless() {
        let pid = NonZeroU32::new(std::process::id());
        for st in [
            ContainerStatus::created(cid(), pid),
            ContainerStatus::stopped(cid(), Some(0)),
            ContainerStatus::running(cid(), None),
        ] {
            let err = identify_pid1(&record(st)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                err.message(),
                "container is not running or has no recorded pid; cannot identify pid1"
            );
        }
    }

    /// SUP-6・SEC-1: cgroup 配置の記録がなければ pid の同一性を確認できないため拒否する。
    #[test]
    fn sup6_identify_rejects_missing_cgroup_placement() {
        let pid = NonZeroU32::new(std::process::id());
        let err = identify_pid1(&record(ContainerStatus::running(cid(), pid))).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "container has no recorded cgroup placement; cannot verify pid1 identity"
        );
    }

    /// SUP-6・SEC-1・SEC-4: cgroup 配置の記録があれば、記録の型のまま core の検証まで進む。自プロセスは
    /// 入れ子の PID 1 でないため SetNs 段で拒否され、違反の種別・理由コード・ビヘイビア ID がメッセージに残る。
    #[test]
    fn sup6_identify_with_placement_reaches_core_verification() {
        let pid = NonZeroU32::new(std::process::id());
        let rec = record(ContainerStatus::running(cid(), pid))
            .with_cgroup(CgroupPlacement::new(
                CgroupScope::new("/user.slice/x.scope").unwrap(),
                StateRevision::from_raw(7),
            ))
            .with_rlimits(full_rlimits())
            .with_launch_isolation(launch_isolation());
        let err = identify_pid1(&rec).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(
            err.message(),
            "exec stage set_ns: the exec target is not PID 1 of a directly nested PID namespace \
             (violation: exec_target/exec_target_not_nested_pid1, SUP-6)"
        );
    }

    /// SUP-12・SUP-6・TASK-169 追補・#1467: launch 時の rlimit の記録が無い・全 16 種そろっていない記録は、
    /// pid を開く前に `FailedPrecondition` と固定文言で拒否する（pid1 の現在値への縮退はしない）。cgroup 配置の
    /// 検査の後に行うため、配置が無ければ配置の拒否が先になる。pidfd 版・試験用の `identify_pid1_in` も同じ。
    #[test]
    fn sup12_task169_identify_rejects_missing_or_incomplete_recorded_rlimits() {
        use fandhe_container_core::rlimits::Rlimits;
        // 存在しない pid でも NotFound にならない（rlimit の検査が pid を開く前にある）。
        let pid = NonZeroU32::new(4_194_305);
        let placed = |rec: StateRecord| {
            rec.with_cgroup(CgroupPlacement::new(
                CgroupScope::new("/").unwrap(),
                StateRevision::from_raw(7),
            ))
        };
        let fifteen =
            Rlimits::new(full_rlimits().iter().skip(1).copied().collect::<Vec<_>>()).unwrap();
        assert_eq!(fifteen.len(), 15);
        let expected = "container has no recorded launch rlimits; refusing to exec";
        let none = placed(record(ContainerStatus::running(cid(), pid)));
        let few = placed(record(ContainerStatus::running(cid(), pid))).with_rlimits(fifteen);
        let empty =
            placed(record(ContainerStatus::running(cid(), pid))).with_rlimits(Rlimits::default());
        let pidfd = std::fs::File::open("/").unwrap();
        for rec in [&none, &few, &empty] {
            let err = identify_pid1(rec).unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(err.message(), expected);
            let err = identify_pid1_with_pidfd(rec, std::os::fd::AsFd::as_fd(&pidfd)).unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(err.message(), expected);
            let err = identify_pid1_in(rec, "/x").unwrap_err();
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(err.message(), expected);
        }
        // 配置が無い記録は、rlimit の検査より先に配置の拒否になる。
        let err = identify_pid1(&record(ContainerStatus::running(cid(), pid))).unwrap_err();
        assert_eq!(
            err.message(),
            "container has no recorded cgroup placement; cannot verify pid1 identity"
        );
    }

    /// SUP-6・CORE-5・SEC-1・TASK-163 追補・#1468: launch 時の分離の記録が無い記録は、pid を開く前に
    /// `FailedPrecondition` と固定文言で拒否する（`config.json` からの導き直しやホストの bundle との照合への縮退はしない）。
    /// pidfd 版・試験用の `identify_pid1_in` も同じ。rlimit の記録の検査の後に行う。
    #[test]
    fn sup6_task163_1468_identify_rejects_missing_recorded_launch_isolation() {
        // 存在しない pid でも NotFound にならない（分離の記録の検査が pid を開く前にある）。
        let pid = NonZeroU32::new(4_194_305);
        let placed = |rec: StateRecord| {
            rec.with_cgroup(CgroupPlacement::new(
                CgroupScope::new("/").unwrap(),
                StateRevision::from_raw(7),
            ))
        };
        let expected = "container has no recorded launch isolation; refusing to exec";
        let rec = placed(record(ContainerStatus::running(cid(), pid))).with_rlimits(full_rlimits());
        let pidfd = std::fs::File::open("/").unwrap();
        let err = identify_pid1(&rec).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(err.message(), expected);
        let err = identify_pid1_with_pidfd(&rec, std::os::fd::AsFd::as_fd(&pidfd)).unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(err.message(), expected);
        let err = identify_pid1_in(&rec, "/x").unwrap_err();
        assert_eq!(err.code(), ErrorCode::FailedPrecondition);
        assert_eq!(err.message(), expected);
        // rlimit の記録が無い記録は rlimit の拒否が先になる。
        let no_rlimits = placed(record(ContainerStatus::running(cid(), pid)));
        assert_eq!(
            identify_pid1(&no_rlimits).unwrap_err().message(),
            "container has no recorded launch rlimits; refusing to exec"
        );
    }

    /// SUP-6: 違反記録のないエラー（システムエラー）は、段とメッセージだけを写す。
    #[test]
    fn sup6_identify_missing_pid_has_no_violation_suffix() {
        let rec = record(ContainerStatus::running(cid(), NonZeroU32::new(4_194_305)))
            .with_cgroup(CgroupPlacement::new(
                CgroupScope::new("/").unwrap(),
                StateRevision::from_raw(7),
            ))
            .with_rlimits(full_rlimits())
            .with_launch_isolation(launch_isolation());
        let err = identify_pid1(&rec).unwrap_err();
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert!(
            err.message().starts_with("exec stage set_ns: pidfd_open"),
            "{}",
            err.message()
        );
        assert!(!err.message().contains("violation"), "{}", err.message());
    }

    /// SUP-6・TASK-163.2: cgroup join の公開入口の型（検証済みの `ExecTarget` だけから準備でき、参加は準備の結果を
    /// 消費する）。実 pid1 を要する成功経路は core のユニットテスト（`sup6_task163_2_*`）と結合試験
    /// `tests/exec.rs` が担い、ここでは配線の型が保たれていることだけを機械照合する。
    #[test]
    fn sup6_task163_2_cgroup_join_entry_points_have_expected_shape() {
        let _prepare: fn(&ExecTarget) -> Result<ExecCgroupJoin, TraitError> = prepare_cgroup_join;
        let _join: fn(ExecCgroupJoin) -> Result<ExecCgroupJoinReport, TraitError> = join_cgroup;
    }

    /// SUP-6・TASK-163.3: seccomp / Landlock 再適用の公開入口の型（検証済みの `ExecTarget` と記録から準備でき、
    /// 適用は準備の結果を消費する）。実 pid1 を要する成功経路は core のユニットテスト・結合試験
    /// （`exec_restrictions_reapply`）と `tests/exec.rs` が担い、ここでは配線の型だけを機械照合する。
    #[test]
    fn sup6_task163_3_restrictions_entry_points_have_expected_shape() {
        let _prepare: fn(&ExecWorkerProof, &ExecTarget) -> Result<ExecRestrictions, TraitError> =
            prepare_restrictions;
        let _reapply: fn(ExecRestrictions) -> Result<ExecRestrictionReport, TraitError> =
            reapply_restrictions;
        // exec の許可は証跡 `ExecReady` だけ（結果そのもの・真偽値では表さない。SEC-1）。
        let _ready: fn(ExecRestrictionReport) -> Result<ExecReady, TraitError> = require_exec_ready;
    }

    /// SUP-6・TASK-163.4: 通しの入口の型（記録・エントリポイント・全体の上限時間を受け、終了状態を含む構造を返す）。
    /// 実 pid1 を要する成功経路は結合試験 `tests/exec.rs`（`-- --ignored`）が担う。
    #[test]
    fn sup6_task163_4_run_command_entry_point_has_expected_shape() {
        type Run = fn(
            &StateRecord,
            &ExecRequest,
            Duration,
            &dyn AuditSink,
        ) -> Result<AuditedOutcome, AuditedRejection<TraitError>>;
        let _run: Run = run_command;
    }

    /// SUP-6・SEC-1・TASK-163 追補（#1457）: 要求はパス・argv を fork の前に検証し、コマンドの環境は
    /// 「コンテナ定義の環境 + 明示の上書き」だけから組み立てる（テストプロセスの環境は入らない）。
    #[test]
    fn sup6_sec1_task163_exec_request_builds_env_from_definition_and_explicit_vars() {
        use crate::container_options::env::EnvVar;
        for bad in [
            ExecRequest::new("bin/relative", ["x"]).unwrap_err(),
            ExecRequest::new("/bin/true", [] as [&str; 0]).unwrap_err(),
            ExecRequest::new("/bin/true", ["a\0b"]).unwrap_err(),
        ] {
            assert_eq!(bad.code(), ErrorCode::InvalidArgument);
            assert!(bad.message().starts_with("exec stage validate: "));
        }
        // 上限は集めながら確かめ、超えた時点で打ち切る（無限のイテレータでも確保し続けず拒否する）。
        let endless = ExecRequest::new("/bin/true", std::iter::repeat("x")).unwrap_err();
        assert_eq!(endless.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            endless.message(),
            "exec stage validate: argv has too many elements"
        );
        let huge = "x".repeat(ENTRYPOINT_MAX_STRING_BYTES);
        let oversized = ExecRequest::new("/bin/true", [huge.as_str()]).unwrap_err();
        assert_eq!(
            oversized.message(),
            "exec stage validate: argv exceeds the size limit"
        );
        let var = EnvVar::parse("K=V").unwrap();
        let many = vec![var.clone(); ENTRYPOINT_MAX_ENV];
        let request = ExecRequest::new("/bin/true", ["true"])
            .unwrap()
            .with_env(&many)
            .unwrap();
        let too_many = request.with_env(&[var]).unwrap_err();
        assert_eq!(too_many.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            too_many.message(),
            "exec stage validate: too many env elements"
        );
        // 対照: テストプロセス自身は環境変数を持つ。
        assert!(std::env::vars_os().next().is_some());
        let base = ContainerEnv::empty()
            .with_var("A", "definition")
            .unwrap()
            .with_var("B", "definition")
            .unwrap();
        let request = ExecRequest::new("/bin/app", ["app", "--flag"])
            .unwrap()
            .with_env(&[
                EnvVar::parse("B=explicit").unwrap(),
                EnvVar::parse("C=explicit").unwrap(),
            ])
            .unwrap();
        assert_eq!(request.path(), std::path::Path::new("/bin/app"));
        let expected_env = ContainerEnv::empty()
            .with_var("A", "definition")
            .unwrap()
            .with_var("B", "explicit")
            .unwrap()
            .with_var("C", "explicit")
            .unwrap();
        assert_eq!(
            request.command(&base).unwrap(),
            ExecCommand::new("/bin/app", ["app", "--flag"], &expected_env).unwrap()
        );
        // 明示の指定が無ければ、コンテナ定義の環境そのまま。
        assert_eq!(
            ExecRequest::new("/bin/app", ["app"])
                .unwrap()
                .command(&base)
                .unwrap(),
            ExecCommand::new("/bin/app", ["app"], &base).unwrap()
        );
    }

    /// SUP-6・CLI-1・#5863: 端末の要求は、コンテナ定義にも明示の env にも `TERM` が無いときだけ `TERM=xterm` を足す。
    #[test]
    fn sup6_cli1_5863_terminal_request_defaults_term() {
        use crate::container_options::env::EnvVar;
        let env = |term: Option<&str>| {
            let env = ContainerEnv::empty().with_var("A", "1").unwrap();
            term.map_or(env.clone(), |t| env.with_var("TERM", t).unwrap())
        };
        let plain = ExecRequest::new("/bin/app", ["app"]).unwrap();
        let terminal = plain.clone().with_terminal(WindowSize::new(24, 80));
        let explicit = terminal
            .clone()
            .with_env(&[EnvVar::parse("TERM=vt100").unwrap()])
            .unwrap();
        for (request, defined, want) in [
            (&plain, None, None),
            (&terminal, None, Some("xterm")),
            (&terminal, Some("dumb"), Some("dumb")),
            (&terminal, Some(""), Some("")),
            (&explicit, None, Some("vt100")),
            (&explicit, Some("dumb"), Some("vt100")),
        ] {
            assert_eq!(
                request.command(&env(defined)).unwrap(),
                ExecCommand::new("/bin/app", ["app"], &env(want)).unwrap(),
                "{defined:?} {want:?}"
            );
        }
    }

    /// SUP-6・SUP-4・#4941: 名前の要求は受け、探索に使う `PATH` はコンテナ定義へ明示の env を重ねた最終の値。
    /// `PATH` が無ければ worker の組み立てで値を載せない `InvalidArgument` になる。
    #[test]
    fn sup6_4941_exec_request_accepts_names_and_uses_the_final_path() {
        use crate::container_options::env::EnvVar;
        let request = ExecRequest::new("true", ["true"]).unwrap();
        assert_eq!(request.path(), std::path::Path::new("true"));
        let base = ContainerEnv::empty().with_var("PATH", "/usr/bin").unwrap();
        assert_eq!(
            request.command(&base).unwrap(),
            ExecCommand::new("true", ["true"], &base).unwrap()
        );
        let explicit = request
            .clone()
            .with_env(&[EnvVar::parse("PATH=/opt/bin").unwrap()])
            .unwrap();
        let expected = ContainerEnv::empty().with_var("PATH", "/opt/bin").unwrap();
        assert_eq!(
            explicit.command(&base).unwrap(),
            ExecCommand::new("true", ["true"], &expected).unwrap()
        );
        let missing = request
            .command(&ContainerEnv::empty().with_var("K", "V").unwrap())
            .unwrap_err();
        assert_eq!(missing.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            missing.message(),
            "exec stage validate: process.env has no PATH to search the entrypoint name in"
        );
    }

    /// SUP-6・TASK-163.4: 稼働中でない記録・pid の無い記録は、参加も fork もせず対象の特定で拒否する。
    #[test]
    fn sup6_task163_4_run_command_rejects_non_running_record() {
        let entry = ExecRequest::new("/bin/true", ["true"]).unwrap();
        let pid = NonZeroU32::new(std::process::id());
        for st in [
            ContainerStatus::created(cid(), pid),
            ContainerStatus::stopped(cid(), Some(0)),
            ContainerStatus::running(cid(), None),
        ] {
            let sink = RecordingSink::new(false);
            let rejected =
                run_command(&record(st), &entry, Duration::from_secs(1), &sink).unwrap_err();
            // 稼働中でない記録は fork 前の前提不成立で、監査の対象外（記録 0 件）。
            assert_eq!(rejected.delivery, AuditDelivery::NotApplicable);
            assert_eq!(sink.snapshot().len(), 0);
            let err = rejected.error;
            assert_eq!(err.code(), ErrorCode::FailedPrecondition);
            assert_eq!(
                err.message(),
                "container is not running or has no recorded pid; cannot identify pid1"
            );
        }
    }

    /// SUP-6・REPAIR-5・TASK-163.4: 期限が 0 なら残り時間が無く、段の名前を含む `Timeout` で打ち切る。
    /// 十分長い期限は残り時間を返し、`Duration::MAX` でも溢れず 7 日に丸める。
    #[test]
    fn sup6_task163_4_deadline_expires_and_clamps() {
        let expired = Deadline::after(Duration::ZERO);
        let err = expired.remaining("joining namespaces").unwrap_err();
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert_eq!(err.message(), "exec timed out before joining namespaces");

        let left = Deadline::after(Duration::from_secs(60))
            .remaining("x")
            .unwrap();
        assert!(left > Duration::from_secs(50) && left <= Duration::from_secs(60));

        let max = Deadline::after(Duration::MAX).remaining("x").unwrap();
        assert!(max <= Duration::from_secs(7 * 24 * 60 * 60));
        assert!(max > Duration::from_secs(6 * 24 * 60 * 60));
    }

    /// SUP-6・REPAIR-5・TASK-163.4: 起動直後に期限が切れていても待たずに子を停止・回収し、`Timeout` を返す
    /// （子を残さない）。期限内なら残り時間で待ち、停止は呼ばない。
    #[test]
    fn sup6_task163_4_expired_deadline_kills_child_without_waiting() {
        use std::cell::Cell;
        let killed = Cell::new(false);
        let err = wait_or_stop::<ChildExit>(
            &Deadline::after(Duration::ZERO),
            |_| panic!("must not wait when the deadline has expired"),
            |_| {
                killed.set(true);
                Ok(ChildExit::Signaled(9))
            },
        )
        .unwrap_err();
        assert!(killed.get());
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert_eq!(
            err.message(),
            "exec timed out before waiting for the command"
        );

        let exit = wait_or_stop(
            &Deadline::after(Duration::from_secs(60)),
            |left| {
                assert!(left > Duration::from_secs(50));
                Ok(ChildExit::Exited(0))
            },
            |_| panic!("must not kill within the deadline"),
        )
        .unwrap();
        assert_eq!(exit, ChildExit::Exited(0));
    }

    /// SUP-6・REPAIR-3・#1596: exec 開始時の掃除の失敗は、exec の失敗メッセージへ併記され、成功時は結果に残る
    /// （黙って捨てない）。失敗が無ければメッセージを変えない。
    #[test]
    fn sup6_1596_sweep_failure_is_attached_not_dropped() {
        let note = SweepNote {
            sweep: ExecCgroupSweep::default(),
            failure: Some(ErrorCode::PermissionDenied),
        };
        let failure = attach_sweep(
            Err(WorkerFailure::from(TraitError::new(
                ErrorCode::Timeout,
                "exec timed out",
            ))),
            note,
        )
        .unwrap_err();
        assert_eq!(failure.error.code(), ErrorCode::Timeout);
        assert_eq!(
            failure.error.message(),
            "exec timed out; stale exec cgroup sweep also failed: PERMISSION_DENIED"
        );

        let clean = sweep_note(Ok(ExecCgroupSweep::default()));
        let failure = attach_sweep(
            Err(WorkerFailure::from(TraitError::new(
                ErrorCode::Timeout,
                "exec timed out",
            ))),
            clean,
        )
        .unwrap_err();
        assert_eq!(failure.error.message(), "exec timed out");
    }

    /// SUP-6・REPAIR-5・TASK-163.4: 待機が `Timeout` 以外のエラーで失敗しても、子を停止・回収してから
    /// 元のエラーを返す。回収にも失敗したら両方のメッセージを含めて返す。
    #[test]
    fn sup6_task163_4_wait_error_still_kills_and_reaps_child() {
        use std::cell::Cell;
        let killed = Cell::new(false);
        let err = wait_or_stop::<ChildExit>(
            &Deadline::after(Duration::from_secs(60)),
            |_| Err(TraitError::new(ErrorCode::Internal, "waitpid failed")),
            |_| {
                killed.set(true);
                Ok(ChildExit::Signaled(9))
            },
        )
        .unwrap_err();
        assert!(killed.get());
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(err.message(), "waitpid failed");

        let err = wait_or_stop::<ChildExit>(
            &Deadline::after(Duration::from_secs(60)),
            |_| Err(TraitError::new(ErrorCode::Internal, "waitpid failed")),
            |_| Err(TraitError::new(ErrorCode::Timeout, "not reaped")),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
        assert_eq!(
            err.message(),
            "waitpid failed; cleanup also failed: not reaped"
        );
    }

    /// SUP-6・REPAIR-5・TASK-163.4: worker の結果は pipe の 1 行で往復でき、壊れた行は `Internal` で拒否する。
    #[test]
    fn sup6_task163_4_worker_result_round_trips() {
        let outcome = ExecOutcome {
            exit: ExecExit::Command(ChildExit::Signaled(15)),
            command_pid: NonZeroU32::new(4321),
            rlimits_applied: 15,
            rlimits_deferred: 1,
            capability_bounding_dropped: 23,
            landlock_rules: 3,
            seccomp_instructions: 120,
            supplementary_groups: SupplementaryGroups::Cleared { cleared: 4 },
            entrypoint_mode: EntrypointExecMode::SealedCopy,
            stale_exec_cgroups: ExecCgroupSweep::default(),
            seccomp_listener: ExecListenerHandover::NotApplicable,
            seccomp_audit: ExecSeccompAudit::NOT_APPLICABLE,
        };
        let line = encode_worker_result(&Ok(outcome));
        assert_eq!(
            line,
            b"ok command - - - signaled 15 15 1 23 3 120 cleared 4 sealed_copy - 4321\n"
        );
        assert_eq!(decode_worker_result(&line).unwrap(), outcome);
        // 補助グループの扱いは 4 通りとも往復する（TASK-163 追補・#1457）。
        for (groups, text) in [
            (SupplementaryGroups::AlreadyEmpty, "already_empty 0"),
            (
                SupplementaryGroups::KeptSetgroupsDenied { kept: 7 },
                "kept_setgroups_denied 7",
            ),
            (SupplementaryGroups::Applied { count: 2 }, "applied 2"),
        ] {
            let outcome = ExecOutcome {
                supplementary_groups: groups,
                ..outcome
            };
            let line = encode_worker_result(&Ok(outcome));
            assert_eq!(
                String::from_utf8(line.clone()).unwrap(),
                format!("ok command - - - signaled 15 15 1 23 3 120 {text} sealed_copy - 4321\n")
            );
            assert_eq!(decode_worker_result(&line).unwrap(), outcome);
        }
        // 現行方式と理由コードも往復する（オーナー判断 2026-10-09・#1531）。
        for (reason, code) in [
            (SealedCopyUnavailable::KernelTooOld, "kernel_too_old"),
            (
                SealedCopyUnavailable::PathBoundLsm(PathBoundLsm::AppArmor),
                "lsm_apparmor",
            ),
            (
                SealedCopyUnavailable::IntegrityLsm(IntegrityLsm::Ima),
                "lsm_ima",
            ),
        ] {
            let outcome = ExecOutcome {
                entrypoint_mode: EntrypointExecMode::PinnedInode { reason },
                stale_exec_cgroups: ExecCgroupSweep::default(),
                seccomp_listener: ExecListenerHandover::NotApplicable,
                seccomp_audit: ExecSeccompAudit::NOT_APPLICABLE,
                ..outcome
            };
            let line = encode_worker_result(&Ok(outcome));
            assert_eq!(
                String::from_utf8(line.clone()).unwrap(),
                format!(
                    "ok command - - - signaled 15 15 1 23 3 120 cleared 4 pinned_inode {code} 4321\n"
                )
            );
            assert_eq!(decode_worker_result(&line).unwrap(), outcome);
        }

        // TASK-163 追補（#1460）: `execve` 前の失敗（コマンドは起動していない）は、終了コードが同じでも
        // コマンドの終了と別の値として往復する。違反の理由コードも運ぶ。
        for (exit, text) in [
            (
                ExecExit::Command(ChildExit::Exited(126)),
                "command - - - exited 126",
            ),
            // `R` の後の `execveat` の失敗（違反なし）の分類が往復する（#2763）。
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(127),
                    violation: None,
                    code: ErrorCode::NotFound,
                    step: Some(ExecChildStep::Execveat),
                },
                "setup - NOT_FOUND execveat exited 127",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: None,
                    code: ErrorCode::PermissionDenied,
                    step: Some(ExecChildStep::Execveat),
                },
                "setup - PERMISSION_DENIED execveat exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: None,
                    code: ErrorCode::InvalidArgument,
                    step: Some(ExecChildStep::Execveat),
                },
                "setup - INVALID_ARGUMENT execveat exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: None,
                    code: ErrorCode::Internal,
                    step: Some(ExecChildStep::Execveat),
                },
                "setup - INTERNAL execveat exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: Some(ViolationReason::EntrypointInterpreterIsRuntimeBinary),
                    code: ErrorCode::PermissionDenied,
                    step: Some(ExecChildStep::OpenEntrypoint),
                },
                "setup entrypoint_interpreter_is_runtime_binary PERMISSION_DENIED open_entrypoint exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: Some(ViolationReason::StdioNullNotNullDevice),
                    code: ErrorCode::PermissionDenied,
                    step: Some(ExecChildStep::OpenEntrypoint),
                },
                "setup stdio_null_not_null_device PERMISSION_DENIED open_entrypoint exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: Some(ViolationReason::EntrypointCopyTooLarge),
                    code: ErrorCode::PermissionDenied,
                    step: Some(ExecChildStep::OpenEntrypoint),
                },
                "setup entrypoint_copy_too_large PERMISSION_DENIED open_entrypoint exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: Some(ViolationReason::EntrypointCopySealUnverified),
                    code: ErrorCode::PermissionDenied,
                    step: Some(ExecChildStep::OpenEntrypoint),
                },
                "setup entrypoint_copy_seal_unverified PERMISSION_DENIED open_entrypoint exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: Some(ViolationReason::EntrypointOnNoexecMount),
                    code: ErrorCode::PermissionDenied,
                    step: Some(ExecChildStep::OpenEntrypoint),
                },
                "setup entrypoint_on_noexec_mount PERMISSION_DENIED open_entrypoint exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: Some(ViolationReason::EntrypointIsRuntimeBinary),
                    code: ErrorCode::PermissionDenied,
                    step: Some(ExecChildStep::OpenEntrypoint),
                },
                "setup entrypoint_is_runtime_binary PERMISSION_DENIED open_entrypoint exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: Some(ViolationReason::ExecDevNotDirectory),
                    code: ErrorCode::PermissionDenied,
                    step: Some(ExecChildStep::OpenEntrypoint),
                },
                "setup exec_dev_not_directory PERMISSION_DENIED open_entrypoint exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: Some(ViolationReason::ExecProcNotProcfs),
                    code: ErrorCode::PermissionDenied,
                    step: Some(ExecChildStep::OpenEntrypoint),
                },
                "setup exec_proc_not_procfs PERMISSION_DENIED open_entrypoint exited 126",
            ),
            (
                ExecExit::SetupFailed {
                    exit: ChildExit::Signaled(9),
                    violation: None,
                    code: ErrorCode::Internal,
                    step: None,
                },
                "setup - INTERNAL - signaled 9",
            ),
        ] {
            // コマンドの PID は起動したコマンドにだけ載る（`SetupFailed` は `-`）。
            let (command_pid, pid) = match exit {
                ExecExit::Command(_) => (NonZeroU32::new(4321), "4321"),
                _ => (None, "-"),
            };
            let outcome = ExecOutcome {
                exit,
                command_pid,
                ..outcome
            };
            let line = encode_worker_result(&Ok(outcome));
            assert_eq!(
                String::from_utf8(line.clone()).unwrap(),
                format!("ok {text} 15 1 23 3 120 cleared 4 sealed_copy - {pid}\n")
            );
            assert_eq!(decode_worker_result(&line).unwrap(), outcome);
        }
        assert_ne!(
            ExecExit::Command(ChildExit::Exited(126)),
            ExecExit::SetupFailed {
                exit: ChildExit::Exited(126),
                violation: None,
                code: ErrorCode::Internal,
                step: None
            }
        );

        let err = TraitError::new(ErrorCode::Timeout, "exec timed out\nbefore x");
        let line = encode_worker_result(&Err(err.into()));
        assert_eq!(line, b"err TIMEOUT - - exec timed out before x\n");
        let back = decode_worker_result(&line).unwrap_err();
        assert_eq!(back.violation, None);
        assert_eq!(back.error.code(), ErrorCode::Timeout);
        assert_eq!(back.error.message(), "exec timed out before x");

        // REPAIR-1・ERR-1: 一覧は core の `ErrorCode::ALL` を共有するため `RESOURCE_EXHAUSTED` も通る。未知は malformed（fail-closed）。
        let back = decode_worker_result(b"err RESOURCE_EXHAUSTED - - m\n").unwrap_err();
        assert_eq!(back.error.code(), ErrorCode::ResourceExhausted);
        assert_eq!(back.error.message(), "m");
        let back = decode_worker_result(b"err BOGUS - - m\n").unwrap_err();
        assert_eq!(back.error.code(), ErrorCode::Internal);
        assert_eq!(
            back.error.message(),
            "exec stage spawn: the exec worker returned a malformed result"
        );
        assert_eq!(back.violation, None);

        // 対照: 持ち越した rlimit 数が 0・1 なら同じ欄の並びで復号できる（下の値域外の行は値だけで拒否される）。
        for deferred in [0usize, 1] {
            let line =
                format!("ok command - - - exited 0 1 {deferred} 2 3 4 cleared 1 sealed_copy - 7\n");
            let o = decode_worker_result(line.as_bytes()).expect("well-formed");
            assert_eq!((o.rlimits_applied, o.rlimits_deferred), (1, deferred));
        }
        for bad in [
            &b""[..],
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1",
            b"ok command - - - exited 0 1 2 3\n",
            b"ok command - - - exited 0 1 0 2 3 4\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared\n",
            b"ok command - - - exited 0 1 0 2 3 4 unknown 1 sealed_copy -\n",
            b"ok command - - - exited 0 1 0 2 3 4 already_empty 2 sealed_copy -\n",
            b"ok command - - weird 0 1 0 2 3 4 cleared 1 sealed_copy -\n",
            // 実行方式の欄: 欠落・不正な組み合わせ・未知の理由コード。
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy kernel_too_old\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 pinned_inode -\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 pinned_inode lsm_mystery\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy - 7 extra\n",
            // コマンドの PID の欄（#2236）: 欠落・0・負・非数値・符号つき・`u32` 超過・起動していないのに値がある。
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy -\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy - 0\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy - -5\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy - +5\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy - abc\n",
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy - 4294967296\n",
            // 起動したコマンドの PID 欠落（`-`）は拒否する（exit_signal の監査が黙って省略されるのを防ぐ）。
            b"ok command - - - exited 0 1 0 2 3 4 cleared 1 sealed_copy - -\n",
            b"ok command - - - signaled 15 15 1 23 3 120 cleared 4 sealed_copy - -\n",
            b"ok setup - INTERNAL - exited 126 1 0 2 3 4 cleared 1 sealed_copy - 7\n",
            // 失敗の分類の欄（#2763）: 旧形式（欄なし）・`setup` の `-`・未知のコード・小文字・`command` に付くコード。
            b"ok setup - exited 126 1 0 2 3 4 cleared 1 sealed_copy - -\n",
            b"ok setup - - - exited 126 1 0 2 3 4 cleared 1 sealed_copy - -\n",
            b"ok setup - BOGUS - exited 126 1 0 2 3 4 cleared 1 sealed_copy - -\n",
            b"ok setup - not_found - exited 126 1 0 2 3 4 cleared 1 sealed_copy - -\n",
            b"ok command - NOT_FOUND - exited 0 1 0 2 3 4 cleared 1 sealed_copy - 7\n",
            // 持ち越した rlimit 数の値域外（契約は 0 か 1。欄はすべて揃っている）。
            b"ok command - - - exited 0 1 2 2 3 4 cleared 1 sealed_copy - 7\n",
            // 持ち越した rlimit 数の欄が無い旧形式（#1579 以前の行。値域の検査で拒否される）。
            b"ok command - - - exited 0 1 2 3 4 cleared 1 sealed_copy - 7\n",
            // 旧形式（起動の別が無い）・未知の起動の別・コマンドの終了に違反が付く・子が返さない理由コード。
            b"ok exited 0 1 0 2 3 4 cleared 1 sealed_copy - 7\n",
            b"ok started - exited 0 1 0 2 3 4 cleared 1 sealed_copy - 7\n",
            b"ok command entrypoint_is_runtime_binary - - exited 0 1 0 2 3 4 cleared 1 sealed_copy - 7\n",
            b"ok setup rootfs_is_host_root INTERNAL - exited 126 1 0 2 3 4 cleared 1 sealed_copy - -\n",
            // launch だけで生じる `target_moved`・exec 対象の理由は ok 行の違反に載らない（許可リスト外。記録しない。#1595）。
            b"ok setup target_moved INTERNAL - exited 126 1 0 2 3 4 cleared 1 sealed_copy - -\n",
            b"ok setup exec_target_cgroup_mismatch INTERNAL - exited 126 1 0 2 3 4 cleared 1 sealed_copy - -\n",
            b"ok setup bogus INTERNAL - exited 126 1 0 2 3 4 cleared 1 sealed_copy - -\n",
            b"hello\n",
            // 失敗行: 理由の欄が無い旧形式・未知の理由・種別の無い旧形式の理由・worker の経路で生じない理由・
            // 種別の食い違い（どれも記録せず `Internal`。#1614 の事後監査）。
            b"err TIMEOUT\n",
            b"err INTERNAL unknown_reason boom\n",
            b"err INTERNAL entrypoint_is_runtime_binary boom\n",
            b"err FAILED_PRECONDITION exec_target_not_nested_pid1 boom\n",
            b"err INVALID_ARGUMENT rootfs_is_host_root boom\n",
            b"err INTERNAL entrypoint/entrypoint_is_runtime_binary boom\n",
            b"err INVALID_ARGUMENT rootfs_pivot/rootfs_moved boom\n",
            b"err INVALID_ARGUMENT mount_target/target_moved boom\n",
            b"err INVALID_ARGUMENT exec_target/rootfs_is_host_root boom\n",
            b"err FAILED_PRECONDITION rootfs_pivot/exec_target_not_nested_pid1 boom\n",
            b"err FAILED_PRECONDITION exec_target/ boom\n",
            b"err FAILED_PRECONDITION / boom\n",
        ] {
            let e = decode_worker_result(bad).unwrap_err().error;
            assert_eq!(e.code(), ErrorCode::Internal, "{bad:?}");
            assert_eq!(
                e.message(),
                "exec stage spawn: the exec worker returned a malformed result"
            );
        }
    }

    /// SUP-6・REPAIR-5・TASK-163.4: 期限が既に切れていれば worker を fork せず `Timeout`（`work` は実行されない）。
    #[test]
    fn sup6_task163_4_expired_deadline_does_not_fork_worker() {
        let err = run_in_worker_with(
            Deadline::after(Duration::ZERO),
            Duration::from_secs(1),
            || panic!("cleanup must not run when no worker was forked"),
            ListenerPolicy::None,
            None,
            |_, _| panic!("work must not run when the deadline has expired"),
        )
        .unwrap_err()
        .error;
        assert_eq!(err.code(), ErrorCode::Timeout);
        assert_eq!(
            err.message(),
            "exec timed out before starting the exec worker"
        );
    }

    /// SUP-6・TASK-163.4: pipe 容量を超える長さのエラーメッセージは上限で切り詰められ、改行で終わり往復できる。
    #[test]
    fn sup6_task163_create_failure_does_not_run_cleanup() {
        // 作成に失敗（同名の既存との衝突）したら、後始末（既存 cgroup の kill / 削除）を呼ばず fork もしない。
        let err = run_owning_child_cgroup(
            Deadline::after(Duration::from_secs(5)),
            ExecResponder::new(&NoRecordSink, None, NotifyConfig::default()),
            None,
            None,
            || Err(TraitError::new(ErrorCode::AlreadyExists, "exists")),
            || panic!("cleanup must not run for a cgroup we did not create"),
            |_, _, _, _| panic!("worker must not run"),
        )
        .unwrap_err();
        assert_eq!(err.error.code(), ErrorCode::AlreadyExists);
    }

    /// SEC-1・REPAIR-2（#4416）: tty の exec（`ExecLaunchIo::pty`）と stdio の fd の併用は、cgroup の作成・fork より前に
    /// `InvalidArgument` で拒否される（コマンドの fd 0〜2 は slave になるため。pidfd や記録の中身は見ない）。
    #[test]
    fn sec1_4416_pty_with_stdio_fds_is_rejected_before_any_work() {
        let (sock, _peer) = UnixStream::pair().unwrap();
        let pty_hook = |_event: ExecPtyEvent<'_>| -> Result<(), TraitError> {
            panic!("the pty hook must not run when the combination is rejected")
        };
        let rec = record(ContainerStatus::created(cid(), None));
        let request = ExecRequest::new("/bin/echo", ["/bin/echo".to_string()]).unwrap();
        let null = std::fs::File::open("/dev/null").unwrap();
        for (label, stdio) in [
            (
                "stdin",
                ExecStdio {
                    stdin: Some(sock.as_fd()),
                    ..ExecStdio::NONE
                },
            ),
            (
                "stdout",
                ExecStdio {
                    stdout: Some(sock.as_fd()),
                    ..ExecStdio::NONE
                },
            ),
            ("combined", ExecStdio::combined(sock.as_fd())),
        ] {
            let err = run_command_with_pidfd_output_notify(
                &rec,
                null.as_fd(),
                &request,
                Duration::from_secs(5),
                &NoRecordSink,
                ExecLaunchIo {
                    launch_env: &[],
                    stdio,
                    on_created: None,
                    cancel: None,
                    signal: None,
                    pty: Some(&pty_hook),
                },
            )
            .unwrap_err();
            assert_eq!(err.error.code(), ErrorCode::InvalidArgument, "{label}");
            assert_eq!(
                err.error.message(),
                "exec stage spawn: a tty exec cannot take stdio fds",
                "{label}"
            );
        }
        assert!(!stdio_has_fd(&ExecStdio::NONE));
    }

    /// 記録を捨てる記録先（応答者を作る試験の入力）。
    struct NoRecordSink;

    impl AuditSink for NoRecordSink {
        fn record(&self, _record: &AuditRecord) -> Result<(), TraitError> {
            Ok(())
        }
    }

    /// SUP-6・REPAIR-3・REPAIR-4（#2822）: 子が失敗した手順の段は、core の全段が worker の結果行で往復する。
    /// `command` に段があるもの・未知の段・段の欄が欠けた行は壊れた行（fail-closed）。
    #[test]
    fn sup6_2822_worker_result_carries_every_exec_child_step() {
        let base = sample_outcome();
        assert_eq!(fandhe_container_core::exec::exec_child_steps().len(), 16);
        for step in fandhe_container_core::exec::exec_child_steps() {
            let outcome = ExecOutcome {
                exit: ExecExit::SetupFailed {
                    exit: ChildExit::Exited(126),
                    violation: None,
                    code: ErrorCode::PermissionDenied,
                    step: Some(*step),
                },
                command_pid: None,
                ..base
            };
            let line = encode_worker_result(&Ok(outcome));
            assert_eq!(
                String::from_utf8(line.clone()).unwrap(),
                format!(
                    "ok setup - PERMISSION_DENIED {} exited 126 15 1 23 3 120 cleared 4 sealed_copy - -\n",
                    step.as_str()
                )
            );
            assert_eq!(decode_worker_result(&line).unwrap(), outcome);
            assert_eq!(
                decode_worker_result(&line).unwrap().exit.failure_step(),
                Some(*step)
            );
            // コマンドが起動したのに段がある行は壊れた行。
            let bad = format!(
                "ok command - - {} exited 0 15 1 23 3 120 cleared 4 sealed_copy - 4321\n",
                step.as_str()
            );
            assert!(decode_worker_result(bad.as_bytes()).is_err(), "{bad}");
        }
        for bad in [
            &b"ok setup - PERMISSION_DENIED bogus_step exited 126 15 1 23 3 120 cleared 4 sealed_copy - -\n"[..],
            b"ok setup - PERMISSION_DENIED EXECVEAT exited 126 15 1 23 3 120 cleared 4 sealed_copy - -\n",
            // 段の欄が無い（旧形式）。
            b"ok setup - PERMISSION_DENIED exited 126 15 1 23 3 120 cleared 4 sealed_copy - -\n",
        ] {
            assert!(decode_worker_result(bad).is_err(), "{bad:?}");
        }
        // 段が分からない `setup` は `-` で往復し、`None` に戻る。
        let none = decode_worker_result(
            b"ok setup - INTERNAL - exited 125 15 1 23 3 120 cleared 4 sealed_copy - -\n",
        )
        .unwrap();
        assert_eq!(none.exit.failure_step(), None);
        // 最長の行（最長の段・理由・コード）が上限に収まる。
        assert!(
            "ok setup entrypoint_copy_seal_unverified RESOURCE_EXHAUSTED select_executable signaled 2147483647 18446744073709551615 1 18446744073709551615 18446744073709551615 18446744073709551615 kept_setgroups_denied 18446744073709551615 pinned_inode lsm_apparmor -\n".len()
                < WORKER_LINE_MAX
        );
    }

    fn sample_outcome() -> ExecOutcome {
        decode_worker_result(
            b"ok command - - - exited 0 15 1 23 3 120 cleared 4 sealed_copy - 4321\n",
        )
        .expect("decode")
    }

    /// SEC-4・SUP-6（#2385）: worker の結果行の復号直後は受け渡しの証跡を持たない（親が受信の結果として載せる）。
    #[test]
    fn sec4_sup6_2385_decoded_outcome_has_no_handover_evidence() {
        assert_eq!(
            sample_outcome().seccomp_listener,
            ExecListenerHandover::NotApplicable
        );
    }

    /// SEC-4・SUP-6（#2385）: 何も渡さずに worker が終わったとき、worker の失敗（違反つき）はそのまま返り、
    /// 成功は ACK 無しで進んだものとして `Internal` で拒否される。
    #[test]
    fn sec4_sup6_2385_sender_closed_keeps_worker_failure_and_rejects_success() {
        let reason = ViolationReason::ExecTargetNotNestedPid1;
        let failure = WorkerFailure {
            error: TraitError::new(ErrorCode::FailedPrecondition, "exec stage validate: boom"),
            violation: Some(reason),
            stage: Some(IsolationStage::Validate),
        };
        let got = reject_unacknowledged_exit(Err(failure)).unwrap_err();
        assert_eq!(got.error.code(), ErrorCode::FailedPrecondition);
        assert_eq!(got.error.message(), "exec stage validate: boom");
        assert_eq!(got.violation, Some(reason));
        assert_eq!(got.stage, Some(IsolationStage::Validate));

        let got = reject_unacknowledged_exit(Ok(sample_outcome())).unwrap_err();
        assert_eq!(got.error.code(), ErrorCode::Internal);
        assert_eq!(
            got.error.message(),
            "exec stage seccomp: the exec worker finished without handing over the seccomp listener"
        );
        assert!(got.violation.is_none());
    }

    /// SEC-4・SUP-6（#2385）: 受け渡しの拒否・期限切れは受け渡し側の code・段を保ち、回収の失敗は添えるだけで隠さない。
    #[test]
    fn sec4_sup6_2385_listener_failure_keeps_code_and_appends_reap_failure() {
        let base = || TraitError::new(ErrorCode::Timeout, "exec stage seccomp: not delivered");
        let got = listener_failure(base(), Ok(ChildExit::Signaled(9)));
        assert_eq!(got.error.code(), ErrorCode::Timeout);
        assert_eq!(got.error.message(), "exec stage seccomp: not delivered");
        assert!(got.violation.is_none());

        let got = listener_failure(
            base(),
            Err(TraitError::new(ErrorCode::Internal, "reap failed")),
        );
        assert_eq!(got.error.code(), ErrorCode::Timeout);
        assert_eq!(
            got.error.message(),
            "exec stage seccomp: not delivered; cleanup also failed: reap failed"
        );
    }

    #[test]
    fn sup6_task163_4_oversized_worker_message_is_truncated() {
        let err = TraitError::new(ErrorCode::Internal, "あ".repeat(100_000));
        let line = encode_worker_result(&Err(err.into()));
        assert!(line.len() <= WORKER_LINE_MAX);
        assert_eq!(line.last(), Some(&b'\n'));
        let back = decode_worker_result(&line).unwrap_err().error;
        assert_eq!(back.code(), ErrorCode::Internal);
        assert!(back.message().starts_with("あ"));
    }

    /// テスト用 sink（件数上限なし。`fail` なら記録に失敗する）。
    struct RecordingSink {
        records: std::sync::Mutex<Vec<AuditRecord>>,
        fail: bool,
    }

    impl RecordingSink {
        fn new(fail: bool) -> Self {
            Self {
                records: std::sync::Mutex::new(Vec::new()),
                fail,
            }
        }

        fn snapshot(&self) -> Vec<AuditRecord> {
            self.records.lock().map(|r| r.clone()).unwrap_or_default()
        }
    }

    impl AuditSink for RecordingSink {
        fn record(&self, record: &AuditRecord) -> Result<(), TraitError> {
            if self.fail {
                return Err(TraitError::new(ErrorCode::Internal, "sink failed"));
            }
            self.records
                .lock()
                .map_err(|_| TraitError::new(ErrorCode::Internal, "poisoned"))?
                .push(record.clone());
            Ok(())
        }
    }

    /// `from_exec_error` が違反へ付ける末尾と同じ形を手で組んだエラー（段・本文は実物と異なる。実経路の
    /// exec の対象の拒否は結合試験 `exec_audit` が通す）。
    fn exec_target_failure(reason: ViolationReason) -> TraitError {
        TraitError::new(
            ErrorCode::FailedPrecondition,
            format!(
                "exec stage set_ns: rejected (violation: {}/{}, {})",
                reason.kind().as_str(),
                reason.as_str(),
                reason.behavior_id()
            ),
        )
    }

    /// worker の経路の実際の拒否（core の `ExecError::from_violation` を `from_exec_error` で写したもの）。
    /// subject にホスト側パスを持たせ、結果行・メッセージ・記録のどこにも載らないことを確かめるために使う。
    fn worker_violation_failure(reason: ViolationReason) -> WorkerError {
        from_exec_error_staged(fandhe_container_core::exec::path_violation_error_for_test(
            reason,
            std::path::Path::new(HOST_SUBJECT),
        ))
    }

    /// 違反の subject に持たせるホスト側パス（結果行・記録に現れてはならない）。
    const HOST_SUBJECT: &str = "/srv/fandhe/bundles/c1/rootfs";

    /// SEC-4・SUP-6・SEC-1・TASK-163 追補（#1465）・#1614 の事後監査: worker の経路の 18 理由すべてが結果行へ
    /// `<種別>/<理由>` として載り、往復で同じ理由に戻る。期待 cgroup パス・rootfs のパスはメッセージにも結果行にも載らない。
    #[test]
    fn sec4_sup6_task163_worker_line_carries_worker_violation_reason() {
        assert_eq!(ViolationReason::EXEC_WORKER_REASONS.len(), 18);
        for reason in ViolationReason::EXEC_WORKER_REASONS {
            // 手組みの `TraitError` だけ（段なし）と、実経路の写像（段つき。18 理由すべてで `ExecError::stage` を運ぶ）。
            for (staged, has_stage) in [
                (WorkerError::from(exec_target_failure(reason)), false),
                (worker_violation_failure(reason), true),
            ] {
                let err = staged.error.clone();
                let stage = staged.stage;
                assert_eq!(stage.is_some(), has_stage, "{reason:?}");
                assert_eq!(exec_worker_reason_of(&err), Some(reason), "{err:?}");
                let line = encode_worker_result(&Err(staged));
                let text = String::from_utf8(line.clone()).unwrap();
                assert!(
                    text.starts_with(&format!(
                        "err {} {} {}/{} ",
                        err.code().as_str(),
                        stage.map_or("-", IsolationStage::as_str),
                        reason.kind().as_str(),
                        reason.as_str()
                    )),
                    "{text}"
                );
                assert!(!text.contains(HOST_SUBJECT), "{text}");
                let back = decode_worker_result(&line).unwrap_err();
                assert_eq!(back.violation, Some(reason));
                assert_eq!(back.stage, stage);
                assert_eq!(back.error, err);
            }
        }
        // 実際の拒否の形: `reject_own_root` の `rootfs_is_host_root` は `InvalidArgument`・種別 `rootfs_pivot`。
        let err = worker_violation_failure(ViolationReason::RootfsIsHostRoot);
        assert_eq!(err.error.code(), ErrorCode::InvalidArgument);
        assert_eq!(err.stage, Some(IsolationStage::PrepareRootfs));
        // ERR-4・#3294: 段の欄を足しても、メッセージ部分（ERR-1 の利用者向けの綴り）は従来のバイト列のまま。
        assert_eq!(
            String::from_utf8(encode_worker_result(&Err(err))).unwrap(),
            "err INVALID_ARGUMENT prepare_rootfs rootfs_pivot/rootfs_is_host_root exec stage prepare_rootfs: \
             rootfs must not be the host root '/' (violation: rootfs_pivot/rootfs_is_host_root, CORE-1)\n"
        );
        // worker の経路で生じない違反（exec の子の entrypoint・launch だけの rootfs_pivot / mount_target）・
        // 種別の食い違い・未知の理由・違反なしは理由を持たない（結果行は `-` で、記録しない）。
        for message in [
            "exec stage spawn: x (violation: entrypoint/entrypoint_is_runtime_binary, SEC-1)",
            "exec stage prepare_rootfs: x (violation: rootfs_pivot/rootfs_moved, SEC-1)",
            "exec stage mount_proc: x (violation: mount_target/target_moved, SEC-1)",
            "exec stage validate: x (violation: exec_target/rootfs_is_host_root, SEC-1)",
            "exec stage set_ns: x (violation: rootfs_pivot/exec_target_not_nested_pid1, SUP-6)",
            "x (violation: exec_target/bogus, SUP-6)",
            "x (violation: exec_target_not_nested_pid1, SUP-6)",
            "exec stage set_ns: no violation here",
        ] {
            let err = TraitError::new(ErrorCode::FailedPrecondition, message);
            assert_eq!(exec_worker_reason_of(&err), None, "{message}");
            // 違反を運ばない失敗は、段を持っていても段の欄は `-`（段は違反に付随する）。
            let line = encode_worker_result(&Err(WorkerError {
                error: err,
                stage: Some(IsolationStage::SetNs),
            }));
            let text = String::from_utf8(line.clone()).unwrap();
            assert!(text.starts_with("err FAILED_PRECONDITION - - "), "{text}");
            assert_eq!(decode_worker_result(&line).unwrap_err().violation, None);
        }
        assert_eq!(
            worker_violation_failure(ViolationReason::ExecTargetCgroupMismatch)
                .error
                .message(),
            "exec stage set_ns: the exec target does not belong to the recorded container cgroup \
             (violation: exec_target/exec_target_cgroup_mismatch, SEC-1)"
        );
    }

    /// SEC-4・SUP-6・SEC-1・TASK-163 追補（#1465）・#1614 の事後監査: 親側の記録は worker の経路の 18 理由それぞれ
    /// 1 件・パスなし・自 PID。種別 `exec_target` は層 `exec_target` と理由コード、`rootfs_is_host_root` は層 `mount`
    /// （理由コード `rootfs_is_host_root` つき）。違反なしの失敗は 0 件で `NotApplicable`、失敗する sink でも拒否は元のまま。
    #[test]
    fn sec4_sup6_task163_parent_records_one_audit_per_worker_rejection() {
        for reason in ViolationReason::EXEC_WORKER_REASONS {
            let staged = worker_violation_failure(reason);
            let err = staged.error.clone();
            let expected_stage = staged.stage;
            assert!(expected_stage.is_some(), "{reason:?}");
            let sink = RecordingSink::new(false);
            let failure = decode_worker_result(&encode_worker_result(&Err(staged))).unwrap_err();
            assert_eq!(failure.violation, Some(reason));
            assert_eq!(failure.stage, expected_stage);
            let rejected = audit_worker_result(Err(failure), Some(&cid()), &sink).unwrap_err();
            assert_eq!(rejected.error, err);
            assert_eq!(rejected.delivery, AuditDelivery::Recorded);
            let recs = sink.snapshot();
            assert_eq!(recs.len(), 1, "{reason:?}");
            let layer = if reason.kind().as_str() == "exec_target" {
                AuditLayer::ExecTarget
            } else {
                AuditLayer::Mount
            };
            assert_eq!(recs[0].layer(), layer, "{reason:?}");
            assert_eq!(
                recs[0].reason().map(|r| r.as_str()),
                Some(reason.as_str()),
                "{reason:?}"
            );
            assert_eq!(recs[0].path(), None);
            assert_eq!(recs[0].syscall(), None);
            assert_eq!(recs[0].pid().get(), std::process::id());
            assert_eq!(recs[0].container_id().map(|c| c.as_str()), Some("c1"));
            // #3294: worker の `err` 行の段が記録の `stage` に載る（`ExecError::stage` 由来）。
            assert_eq!(
                recs[0].stage().map(|s| s.as_str()),
                expected_stage.map(IsolationStage::as_str),
                "{reason:?}"
            );

            let failing = RecordingSink::new(true);
            let failure = WorkerFailure {
                error: err.clone(),
                violation: Some(reason),
                stage: expected_stage,
            };
            let rejected = audit_worker_result(Err(failure), Some(&cid()), &failing).unwrap_err();
            assert_eq!(rejected.error, err);
            assert_eq!(
                rejected.delivery,
                AuditDelivery::SinkFailed(TraitError::new(ErrorCode::Internal, "sink failed"))
            );
        }
        let sink = RecordingSink::new(false);
        let timeout = TraitError::new(ErrorCode::Timeout, "exec timed out");
        let rejected =
            audit_worker_result(Err(timeout.clone().into()), Some(&cid()), &sink).unwrap_err();
        assert_eq!(rejected.error, timeout);
        assert_eq!(rejected.delivery, AuditDelivery::NotApplicable);
        assert_eq!(sink.snapshot().len(), 0);
    }

    /// `SetupFailed` の結果（違反の理由は `violation`）。
    fn setup_failed(violation: Option<ViolationReason>) -> ExecOutcome {
        setup_failed_at(violation, None)
    }

    fn setup_failed_at(
        violation: Option<ViolationReason>,
        step: Option<ExecChildStep>,
    ) -> ExecOutcome {
        ExecOutcome {
            exit: ExecExit::SetupFailed {
                exit: ChildExit::Exited(126),
                violation,
                code: ErrorCode::PermissionDenied,
                step,
            },
            command_pid: None,
            rlimits_applied: 15,
            rlimits_deferred: 1,
            capability_bounding_dropped: 23,
            landlock_rules: 3,
            seccomp_instructions: 120,
            supplementary_groups: SupplementaryGroups::Cleared { cleared: 0 },
            entrypoint_mode: EntrypointExecMode::SealedCopy,
            stale_exec_cgroups: ExecCgroupSweep::default(),
            seccomp_listener: ExecListenerHandover::NotApplicable,
            seccomp_audit: ExecSeccompAudit::NOT_APPLICABLE,
        }
    }

    /// SEC-4・SUP-6・TASK-163 追補（#1595）: `SetupFailed` の違反 8 理由はそれぞれ 1 件・層 `entrypoint`・理由コード一致・
    /// パスなし・自 PID で記録され、結果は `Ok` のまま不変。違反なしの `SetupFailed` とコマンドの終了は 0 件。
    /// 失敗する sink でも結果は不変で `SinkFailed` を返す。
    #[test]
    fn sec4_sup6_task163_parent_records_one_audit_per_setup_violation() {
        // #3209: 段が届いていれば launch と同じ語彙（entrypoint の違反は exec）で載り、無ければ載せない。
        for reason in exec_child_violation_reasons() {
            for (step, want) in [
                (Some(ExecChildStep::OpenEntrypoint), Some("exec")),
                (Some(ExecChildStep::CgroupJoin), Some("cgroup_join")),
                (None, None),
            ] {
                let sink = RecordingSink::new(false);
                let outcome = setup_failed_at(Some(*reason), step);
                audit_worker_result(Ok(outcome), Some(&cid()), &sink).unwrap();
                let recs = sink.snapshot();
                assert_eq!(recs.len(), 1, "{reason:?}");
                assert_eq!(recs[0].stage().map(|s| s.as_str()), want, "{reason:?}");
            }
        }
        for reason in exec_child_violation_reasons() {
            let outcome = setup_failed(Some(*reason));
            let sink = RecordingSink::new(false);
            let got = audit_worker_result(Ok(outcome), Some(&cid()), &sink).unwrap();
            assert_eq!(got.outcome, outcome);
            assert_eq!(got.audit, AuditDelivery::Recorded);
            let recs = sink.snapshot();
            assert_eq!(recs.len(), 1, "{reason:?}");
            assert_eq!(recs[0].layer(), AuditLayer::Entrypoint);
            assert_eq!(recs[0].reason().map(|r| r.as_str()), Some(reason.as_str()));
            assert_eq!(recs[0].path(), None);
            assert_eq!(recs[0].pid().get(), std::process::id());
            assert_eq!(recs[0].container_id().map(|c| c.as_str()), Some("c1"));

            let failing = RecordingSink::new(true);
            let got = audit_worker_result(Ok(outcome), Some(&cid()), &failing).unwrap();
            assert_eq!(got.outcome, outcome);
            assert_eq!(
                got.audit,
                AuditDelivery::SinkFailed(TraitError::new(ErrorCode::Internal, "sink failed"))
            );
        }
        for outcome in [
            setup_failed(None),
            ExecOutcome {
                exit: ExecExit::Command(ChildExit::Exited(0)),
                ..setup_failed(None)
            },
        ] {
            let sink = RecordingSink::new(false);
            let got = audit_worker_result(Ok(outcome), Some(&cid()), &sink).unwrap();
            assert_eq!(got.outcome, outcome);
            assert_eq!(got.audit, AuditDelivery::NotApplicable);
            assert_eq!(sink.snapshot().len(), 0);
        }
    }

    /// SEC-4・ESC-06・#2236: コマンドが SIGSYS で終了したら、補助の `exit_signal` を 1 件（signal 31・target_pid・
    /// コンテナ ID・syscall と arch なし・記録は自 PID）記録し、結果は不変。`audit` の欄は `NotApplicable` のまま。
    /// SIGSYS 以外（SIGKILL・通常終了・`SetupFailed`）は 0 件。sink の失敗でも結果は変わらず `SinkFailed`。
    #[test]
    fn sec4_2236_parent_records_exit_signal_only_for_sigsys() {
        let sigsys = ExecOutcome {
            exit: ExecExit::Command(ChildExit::Signaled(31)),
            command_pid: NonZeroU32::new(4321),
            ..setup_failed(None)
        };
        let sink = RecordingSink::new(false);
        let got = audit_worker_result(Ok(sigsys), Some(&cid()), &sink).unwrap();
        assert_eq!(got.outcome, sigsys);
        assert_eq!(got.audit, AuditDelivery::NotApplicable);
        assert_eq!(got.exit_audit, AuditDelivery::Recorded);
        let recs = sink.snapshot();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].layer(), AuditLayer::ExitSignal);
        assert_eq!(recs[0].exit_signal().map(|s| s.get()), Some(31));
        assert_eq!(recs[0].target_pid().map(|p| p.get()), Some(4321));
        assert_eq!(recs[0].syscall(), None);
        assert_eq!(recs[0].seccomp_arch(), None);
        assert_eq!(recs[0].pid().get(), std::process::id());
        assert_eq!(recs[0].container_id().map(|c| c.as_str()), Some("c1"));

        let failing = RecordingSink::new(true);
        let got = audit_worker_result(Ok(sigsys), Some(&cid()), &failing).unwrap();
        assert_eq!(got.outcome, sigsys);
        assert_eq!(
            got.exit_audit,
            AuditDelivery::SinkFailed(TraitError::new(ErrorCode::Internal, "sink failed"))
        );

        for exit in [
            ExecExit::Command(ChildExit::Signaled(9)),
            ExecExit::Command(ChildExit::Exited(0)),
            ExecExit::Command(ChildExit::Exited(31)),
            ExecExit::SetupFailed {
                exit: ChildExit::Signaled(31),
                violation: None,
                code: ErrorCode::Internal,
                step: None,
            },
        ] {
            let outcome = ExecOutcome { exit, ..sigsys };
            let sink = RecordingSink::new(false);
            let got = audit_worker_result(Ok(outcome), Some(&cid()), &sink).unwrap();
            assert_eq!(got.exit_audit, AuditDelivery::NotApplicable, "{exit:?}");
            assert_eq!(sink.snapshot().len(), 0, "{exit:?}");
        }
        // PID が無いと対象を示せないため記録しない（捏造しない）。
        let no_pid = ExecOutcome {
            command_pid: None,
            ..sigsys
        };
        let sink = RecordingSink::new(false);
        let got = audit_worker_result(Ok(no_pid), Some(&cid()), &sink).unwrap();
        assert_eq!(got.exit_audit, AuditDelivery::NotApplicable);
        assert_eq!(sink.snapshot().len(), 0);
    }

    /// 祖先に symlink を含まない使い捨ての bundle ディレクトリ（rootfs の固定は symlink を辿らない）。
    fn bundle_dir(name: &str) -> std::path::PathBuf {
        let base = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let dir = base.join(format!(
            "fandhe-sup-exec-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const MINIMAL_CONFIG: &[u8] = br#"{"ociVersion":"1.2.0","root":{"path":"rootfs"}}"#;

    /// SUP-6・TASK-163.3: `config.json` が無い bundle は `NotFound` で拒否し、メッセージに bundle のパスを出さない。
    #[test]
    fn sup6_task163_3_missing_config_is_not_found_without_path() {
        let dir = bundle_dir("missing");
        let err = load_exec_bundle(&dir).unwrap_err().error;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert_eq!(
            err.message(),
            "exec stage landlock: failed to read config.json"
        );
    }

    /// SUP-6・TASK-163.3: 不正な JSON の `config.json` は `InvalidArgument`。
    #[test]
    fn sup6_task163_3_invalid_config_is_invalid_argument() {
        let dir = bundle_dir("invalid");
        std::fs::write(dir.join("config.json"), b"{not json").unwrap();
        let err = load_exec_bundle(&dir).unwrap_err().error;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(
            err.message().starts_with("exec stage landlock: "),
            "{}",
            err.message()
        );
    }

    /// SUP-6・SEC-1・TASK-163.3: 正しい `config.json` と rootfs ディレクトリがあれば、設定を読み rootfs を
    /// 固定できる。固定した fd は bundle 配下の `rootfs` ディレクトリそのもの（`st_dev`・`st_ino` が一致）。
    #[test]
    fn sup6_task163_3_loads_config_and_pins_bundle_rootfs() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = bundle_dir("ok");
        std::fs::write(dir.join("config.json"), MINIMAL_CONFIG).unwrap();
        std::fs::create_dir(dir.join("rootfs")).unwrap();
        let want = std::fs::metadata(dir.join("rootfs")).unwrap();
        let (config, rootfs) = load_exec_bundle(&dir).unwrap();
        let pinned = std::fs::File::from(rootfs.as_fd().try_clone_to_owned().unwrap())
            .metadata()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(config.root().path(), std::path::Path::new("rootfs"));
        assert_eq!((pinned.dev(), pinned.ino()), (want.dev(), want.ino()));
    }

    /// SUP-6・SEC-1・TASK-163.3: rootfs を固定できない bundle（不在・symlink・bundle の外を指す `root.path`）は
    /// 拒否する（照合の基準を作れないまま再適用へ進まない。fail-closed）。メッセージにパスを出さない。
    #[test]
    fn sup6_task163_3_unpinnable_rootfs_is_rejected() {
        let dir = bundle_dir("norootfs");
        std::fs::write(dir.join("config.json"), MINIMAL_CONFIG).unwrap();
        let err = load_exec_bundle(&dir).unwrap_err().error;
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert_eq!(
            err.message(),
            "exec stage validate: rootfs directory not found"
        );

        std::fs::create_dir(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("rootfs")).unwrap();
        let err = load_exec_bundle(&dir).unwrap_err().error;
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "exec stage validate: rootfs must not contain a symlink"
        );

        std::fs::write(
            dir.join("config.json"),
            br#"{"ociVersion":"1.2.0","root":{"path":"/"}}"#,
        )
        .unwrap();
        let err = load_exec_bundle(&dir).unwrap_err().error;
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "exec stage validate: rootfs must not be the filesystem root"
        );
    }

    /// 検証後の差し替えを模した pin の失敗を、本番と同じ連鎖（`from_pin_error_staged` → 結果行の符号化・復号 →
    /// `audit_worker_result`）で親側の記録まで通す。
    fn pin_rejection_recorded(
        name: &str,
        swap: impl FnOnce(&std::path::Path),
    ) -> (
        TraitError,
        Vec<fandhe_container_core::audit_log::AuditRecord>,
    ) {
        let dir = bundle_dir(name);
        std::fs::write(dir.join("config.json"), MINIMAL_CONFIG).unwrap();
        std::fs::create_dir(dir.join("rootfs")).unwrap();
        let config = load_config(&dir.join("config.json")).unwrap();
        let staged = fandhe_container_core::oci_runtime::pin_bundle_rootfs_with_swap_for_test(
            &dir,
            &config,
            || swap(&dir),
        )
        .map(|_| ())
        .map_err(from_pin_error_staged)
        .unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        // 検証後の差し替えは呼び出し点の段 `Validate` を運び、記録の `stage` に載る（#3294）。
        assert_eq!(staged.stage, Some(IsolationStage::Validate));
        let err = staged.error.clone();
        let failure = decode_worker_result(&encode_worker_result(&Err(staged))).unwrap_err();
        assert_eq!(failure.stage, Some(IsolationStage::Validate));
        let sink = RecordingSink::new(false);
        let rejected = audit_worker_result(Err(failure), Some(&cid()), &sink).unwrap_err();
        assert_eq!(rejected.error, err);
        (err, sink.snapshot())
    }

    /// SEC-4・SEC-1・SUP-6・#1702: 検証後に rootfs が symlink / 不在へ差し替えられた拒否は、層 `mount` の
    /// レコード 1 件（理由コードつき・パスなし）になる。`code` と利用者向けの文言は変わらない。
    #[test]
    fn sec4_task163_pin_swap_after_validation_is_recorded_once_as_mount() {
        for (name, reason, id) in [
            ("swaplink", "path_symlink_or_not_directory", "CORE-1"),
            ("swapgone", "path_missing", "CORE-1"),
        ] {
            let (err, recs) = pin_rejection_recorded(name, |dir| {
                std::fs::remove_dir(dir.join("rootfs")).unwrap();
                if reason == "path_symlink_or_not_directory" {
                    std::os::unix::fs::symlink("/tmp", dir.join("rootfs")).unwrap();
                }
            });
            assert_eq!(err.code(), ErrorCode::PermissionDenied, "{name}");
            let want = format!(
                "exec stage validate: rootfs changed after validation \
                 (violation: mount_target/{reason}, {id})"
            );
            assert_eq!(err.message(), want, "{name}");
            assert_eq!(recs.len(), 1, "{name}");
            assert_eq!(recs[0].layer(), AuditLayer::Mount);
            assert_eq!(recs[0].reason().map(|r| r.as_str()), Some(reason));
            assert_eq!(recs[0].path(), None);
            assert_eq!(recs[0].pid().get(), std::process::id());
            assert_eq!(recs[0].container_id().map(|c| c.as_str()), Some("c1"));
            assert_eq!(
                recs[0].stage().map(|s| s.as_str()),
                Some("validate"),
                "{name}"
            );
        }
    }

    /// SEC-4・#1702: 違反を伴わない pin の失敗（検証前の失敗・bundle 自体が symlink）は目印を付けず記録しない。
    #[test]
    fn sec4_task163_pin_failures_without_violation_are_not_recorded() {
        // 検証前の失敗（rootfs 不在）。
        let dir = bundle_dir("novio");
        std::fs::write(dir.join("config.json"), MINIMAL_CONFIG).unwrap();
        let err = load_exec_bundle(&dir).unwrap_err().error;
        assert_eq!(
            err.message(),
            "exec stage validate: rootfs directory not found"
        );
        assert_eq!(exec_worker_reason_of(&err), None);

        // bundle 自体が symlink: 理由コード `rootfs_*` は bundle を rootfs と誤読させるため運ばない。
        let link = bundle_dir("novio-link");
        std::fs::remove_dir(&link).unwrap();
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        std::fs::create_dir(dir.join("rootfs")).unwrap();
        let staged = load_exec_bundle(&link).unwrap_err();
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&dir);
        // 違反を伴わない失敗は段も運ばない（記録しないため）。
        assert_eq!(staged.stage, None);
        let err = staged.error.clone();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert_eq!(
            err.message(),
            "exec stage validate: bundle path must be a directory reachable without symlinks"
        );
        assert_eq!(exec_worker_reason_of(&err), None);
        let sink = RecordingSink::new(false);
        let failure = decode_worker_result(&encode_worker_result(&Err(staged))).unwrap_err();
        let rejected = audit_worker_result(Err(failure), Some(&cid()), &sink).unwrap_err();
        assert_eq!(rejected.delivery, AuditDelivery::NotApplicable);
        assert_eq!(sink.snapshot().len(), 0);
    }

    /// ERR-4・SEC-4・#3294: 欄の無い旧形式の `err` 行は壊れた行として拒否し（`Internal`・違反も段も運ばない）、記録しない
    /// （fail-closed）。段を違反の欄の前に置くため、旧形式の違反の欄・メッセージ先頭の語は段として受理されない。
    #[test]
    fn sec4_err4_3294_err_line_without_stage_field_is_malformed() {
        for line in [
            // 旧形式・違反あり（違反の欄が段の欄に入り、未知のトークンになる）。
            &b"err FAILED_PRECONDITION exec_target/exec_target_not_nested_pid1 exec stage set_ns: x (violation: exec_target/exec_target_not_nested_pid1, SUP-6)\n"[..],
            // 旧形式・違反なし（違反の欄が欠け、メッセージ先頭の `exec` は有効な段トークンだが違反の欄が壊れている）。
            b"err INTERNAL - exec stage spawn: x\n",
            b"err INTERNAL -\n",
            // 不正な段の欄: Debug 綴り・未知・違反なしで段あり・違反の欄の欠け。
            b"err INTERNAL SetNs exec_target/exec_target_not_nested_pid1 m\n",
            b"err INTERNAL bogus exec_target/exec_target_not_nested_pid1 m\n",
            b"err INTERNAL set_ns - m\n",
            b"err INTERNAL set_ns\n",
        ] {
            let failure = decode_worker_result(line).unwrap_err();
            assert_eq!(failure.error.code(), ErrorCode::Internal, "{line:?}");
            assert_eq!(
                failure.error.message(),
                "exec stage spawn: the exec worker returned a malformed result",
                "{line:?}"
            );
            assert_eq!(failure.violation, None, "{line:?}");
            assert_eq!(failure.stage, None, "{line:?}");
        }
    }

    /// ERR-4・SEC-4・#3294: core の全段が `err` 行の段の欄を往復し、親の記録の `stage` に載る（語彙は監査と同一）。
    /// 段が無い違反は段なしで記録される（推測で捏造しない）。
    #[test]
    fn sec4_err4_3294_every_stage_round_trips_into_the_audit_record() {
        let reason = ViolationReason::ExecTargetNotNestedPid1;
        for stage in IsolationStage::ALL {
            let staged = WorkerError {
                error: exec_target_failure(reason),
                stage: Some(stage),
            };
            let line = encode_worker_result(&Err(staged));
            let text = String::from_utf8(line.clone()).unwrap();
            assert!(
                text.starts_with(&format!(
                    "err FAILED_PRECONDITION {} exec_target/exec_target_not_nested_pid1 ",
                    stage.as_str()
                )),
                "{text}"
            );
            let failure = decode_worker_result(&line).unwrap_err();
            assert_eq!(failure.stage, Some(stage));
            let sink = RecordingSink::new(false);
            audit_worker_result(Err(failure), Some(&cid()), &sink).unwrap_err();
            let recs = sink.snapshot();
            assert_eq!(recs.len(), 1);
            assert_eq!(recs[0].stage().map(|s| s.as_str()), Some(stage.as_str()));
        }
        let sink = RecordingSink::new(false);
        let failure = WorkerFailure {
            error: exec_target_failure(reason),
            violation: Some(reason),
            stage: None,
        };
        audit_worker_result(Err(failure), Some(&cid()), &sink).unwrap_err();
        let recs = sink.snapshot();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].stage(), None);
    }
}

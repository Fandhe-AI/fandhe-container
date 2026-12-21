# ReopenContainerLog の設計判断と残る制約

CRI の `ReopenContainerLog`（supervisor の制御チャネル kind 10・`CriFileSink::reopen`）を実装する PR [#4908](https://github.com/Fandhe-AI/fandhe-container/pull/4908)（#4652）のレビューで、「逆向き」（従うと別の欠陥を作る）・「設計の分かれ道」・「当たらない」と判断した点と、その理由を記録する（CRI-2・SUP-7・REPAIR-3・REPAIR-4・REPAIR-5・SEC-1・TASK-59・TASK-164・MS-4・MS-9）。経緯は [#4913](https://github.com/Fandhe-AI/fandhe-container/issues/4913) にある。

- 本書の時点で #4908 は未マージ。関数名・試験名は #4908 の head（e4e64514）のもの。D1 は #5693 で今の main の挙動に合わせた。ただし D2〜D7 は、#4908 から分けた [#4945](https://github.com/Fandhe-AI/fandhe-container/pull/4945)（1/3）の head に合わせる
- D1〜D6 は新しい判断を足さない。#4908 の各スレッドの返信と、利用者の判断（2026-11-21・2026-11-22・2026-11-24）を写したもの。D7 は #4945 のレビューで決めた

## cri-api の契約

`crates/cri/proto/api.proto` の `ReopenContainerLog` は、running でないコンテナに対し「新しいログを作って成功を返す」か「エラーを返す」かをランタイムに選ばせている。MUST NOT（新しいログファイルを作らない）が掛かるのは、エラーを返した場合だけである。

## 判断

### D1. 終了の観測と開き直しの確定の競合

- 現行（#4945 から）: `mark_exited` は進行中の開き直しを待たずにスロットを `Exited` にする。確定の関門（`ReopenPermit::commit`・`commit_unless`）はスロットのロックの下で、枠を取った世代がまだ `Active` かを確かめる。終了が確定より先なら確定を拒否し（確定の関数を呼ばない）、作ったファイルを D2 の後始末で元の名前から外して `FAILED_PRECONDITION`（`container is not running`）を返す。確定が終了より先なら成功し、終了は確定を取り消さない。どちらが先かはスロットのロックを取った順で決まる。終了の後の新しい開き直しは `begin_reopen` が `ContainerExited` で断る
- 理由: 終了の後に確定して成功を返すことは上の cri-api の契約が許すが、拒否も許す。拒否するときは新しいファイルを残さない（D2）
- 経緯: #4908 の head では、`mark_exited` が進行中の開き直しを最大 500 ms（`REOPEN_EXIT_WAIT`）待ってから `Exited` にし、待ちの間に走っている開き直しの確定を通していた（`commit_unless`）。待ちは進行中の開き直しを完了させるためで、確定時に断ると待ちの意味が無くなり、作ったファイルの後始末（D2・下の窓）を通る回数が増える、という理由だった。この形への指摘は逆向き（[r4650242887](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650242887)・[r4650651609](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650651609)・[r4651469598](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4651469598)）、当たらない（[r4652660133](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4652660133)・[r4653133984](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4653133984)）と返した。r4653133984 は利用者の判断（2026-11-22）で直さずに resolve した。11-22 の最終巡にも同じ指摘が出ている
- 挙動の変更: #4908 は 3 本に分けて出し直した。1/3 の [#4945](https://github.com/Fandhe-AI/fandhe-container/pull/4945)（2026-12-05 にマージ）で待ちを外し、`REOPEN_EXIT_WAIT` は main に一度も入っていない。#4908 は本体を入れずに閉じた（2026-12-05）。終了と確定の競合の結合試験は 2/3 の [#5222](https://github.com/Fandhe-AI/fandhe-container/pull/5222)（2026-12-07 にマージ）で足した。本項は #5693 で今の挙動に合わせた
- 固定する試験: `cri2_4652_late_permit_is_refused_at_commit_after_exit`（枠を持ったまま終了遷移すると commit が false で、確定の関数を呼ばない）・`cri2_4652_reopen_permit_is_single_and_requires_active`（終了の後の `begin_reopen` が `ContainerExited`）。どちらも `crates/supervisor/src/control/target.rs`。`crates/supervisor/tests/control_reopen_log.rs` の `cri2_sup7_4652_exit_racing_reopen_commit`（終了が先なら拒否と後始末、確定が先なら成功）。#4908 の head の `cri2_4652_reopen_permit_serializes_exit_transition`（待ちの間の commit が true）は #4945 で置き換えた

### D2. 失敗時の後始末は、照合してから退避名へ移し、退避名で照合し直す

- 現行: `discard_created` はまず元の名前を開いて inode を照合し、今回作ったものでなければ（別の inode・元の名前が無い）何もしない。一致したときだけ、元の名前を `renameat2(RENAME_NOREPLACE)` で退避名 `.fandhe-reopen-discard-<pid>-<最初に作った時刻 ns>-<連番>`（pid と連番は 10 進、時刻は UNIX エポックからの ns の 16 進。`discard_stash_name`）へ移し、退避名の inode を照合し直す。自分が作ったものなら消し、違えば元の名前へ戻す。最初の照合のための open・退避・削除・復元のどれかが失敗したとき、または inode を照合できないまま残した・戻したときに、構造化ログ `cri_reopen_discard` を 1 行出す（`inode_match` は照合の可否を一致・不一致と区別して返す）。`result` は失敗した操作か照合できなかったことだけを示し、残ったファイルが誰のものかは inode を照合できた場合に限って確定する
  - `left_in_place`: 最初の照合のための元の名前の open が `ENOENT` 以外で失敗した、または一致した後の退避（`renameat2`）が `ENOENT` 以外で失敗した（I/O エラーなど。`RENAME_NOREPLACE` を持たない FS は D6 で公開の前に拒否するため、ここには来ない）。元の名前のファイルはそのまま残る。open の失敗では照合できていないため、今回作ったものとは限らない
  - `left_unverified`: 最初の照合で元の名前は開けたが、どちらかの fd の `metadata` が失敗して inode を照合できなかった。他者のログかもしれないため退避も削除もせず、元の名前のファイルはそのまま残る（今回作ったものなら新しいログが残る）
  - `stash_not_removed`: 退避名の inode が今回作ったものと一致し、その削除（`unlinkat`）に失敗した
  - `stash_not_restored`: 退避名の inode が一致しない、または照合できない（退避名を開けない・どちらかの fd の `metadata` が失敗した）ため元の名前へ戻そうとし、その `renameat2` に失敗した。照合できなかった場合、退避したものが今回作ったものかは判別できない
  - `restored_unverified`: 退避名で inode を照合できず（退避名を開けない・`metadata` の失敗）、元の名前へ戻せた。戻したものが今回作ったファイルなら、RPC はエラーを返すのに新しいログが元の名前に残る（下の「現行の方式で残る制約」）
  - `stash_not_removed`・`stash_not_restored` が示すのは操作の失敗だけで、失敗の後に退避名を確かめ直さない。別の処理が先に退避名を消した（`ENOENT`）場合も同じ値が出るため、退避名にファイルが残っているかは現地で確かめる
  - ログを出さない: 元の名前が今回作ったものでない（別の inode・`ENOENT`）場合、退避時に元の名前が無い（`ENOENT`）場合、退避名で一致しない（照合できたうえで別の inode）ものを元の名前へ戻せた場合
- 理由: 名前で照合してから `unlinkat` すると、照合と削除の間に kubelet が戻した回転済みのログを消しうる。Linux の `unlinkat(2)` には inode 条件が無い（下の「Linux の API で閉じる手段が無いもの」）。退避なら、戻されたログを消さずに残せる
- 固定する試験: `cri2_4652_discard_keeps_log_restored_by_kubelet_before_cleanup`
- 判断: 逆向き（[r4652591003](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4652591003)、11-22 の最終巡の `cri.rs:495` の P1）

### D3. 両方の出力先が受理しなかった行は未受理として返し、捕捉は続ける

- 現行: `TeeLogSink` の主は `fandhe logs` が読む `@container-logs`、副は CRI ログ（`CriFileSink`）。副が失敗状態を自分で持つ sink（`owns_failure_state` が真。`CriFileSink`）のときは、副を呼び続け、主と副のどちらも受理しなかった行を `SinkOutcome::Unaccepted`（副が記録した最初の失敗のコード）で返す。`LineSplitter` はその行を `discarded_lines` に 1 回だけ数え、コードを `error_code` に載せ、捕捉を止めない。開き直しの後に CRI ログへの追記が再開する。どちらかが受理すれば `Accepted`。副が通常の sink（`owns_failure_state` が偽）なら、両方が失敗したときは従来どおり `Err` を返す
- 理由: `Err` を返すと `LineSplitter` が捕捉を恒久的に止め、開き直しの後も再開しない。一方 `Ok` を返すと、どこにも保存されなかった行が `discarded_lines` に現れない。未受理の結果型（[log-sink-unaccepted.md](log-sink-unaccepted.md)）で両立させる。復旧までの出力は失われうる
- 固定する試験: `cri2_4652_tee_returns_unaccepted_when_no_destination_accepts`・`cri2_4652_capture_resumes_after_both_outputs_failed_and_reopen`（`crates/supervisor/src/logs/cri.rs`）、`cri2_4652_unaccepted_lines_are_counted_and_capture_resumes_after_reopen`（`crates/supervisor/tests/control_reopen_log.rs`）
- 判断: 逆向き（[r4650772648](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650772648)）。未受理として返す形は 2026-12-05 のオーナー判断（log-sink-unaccepted.md）

### D4. 新しいログの公開の時点

- 2026-11-21 の判断（利用者: 現状維持）: 新しいログを `O_EXCL` で元の名前に作り、確定の前から公開していた。一時名と rename は名前の引き直しと残骸を生み、`O_TMPFILE` と `linkat` は確定点の関門の中で I/O をすることになる。`O_TMPFILE` で確定の前に公開しても、公開の後に関門（期限・世代）で拒否される窓は残り、得るものが小さいとした（逆向き・分かれ道: [r4650242880](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650242880)・[r4650651605](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650651605)・[r4652591000](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4652591000)・[r4652660128](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4652660128)）。あわせて「次の巡でも同じ論点が P0・P1 で出たら `O_TMPFILE` と `linkat` を検討する」とした
- 2026-11-22 の判断（利用者）: 同じ論点が P1 で出た（[r4653133995](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4653133995)）ため、上の条件どおり方式を変えた
- 現行: 新しいログは `O_TMPFILE` で名前の無いまま作り、ロックと旧 writer の flush を済ませてから、確定の直前に公開する（`publish_tmpfile`）。公開は、一意の退避名（D2 と同じ形）へ `linkat`（`/proc/self/fd/N` を `AT_SYMLINK_FOLLOW` で辿る。`AT_EMPTY_PATH` は `CAP_DAC_READ_SEARCH` が要るため使わない）し、`linkat` の待ちの間に期限（確定点と同じ余裕 `COMMIT_MARGIN`）か世代が尽きていれば元の名前へ移さず退避名だけを消して拒否し、そうでなければ `renameat2(RENAME_NOREPLACE)` で元の名前へ移す。元の名前が既にあれば（`EEXIST`）退避名を消して既存として開き直す。公開の前の失敗では、`O_TMPFILE` の無名ファイルは作られているが、ログのパスには新しいエントリを作らず、無名ファイルは fd を閉じると破棄される。公開の後は、親と名前の照合（`verify_target`）、内部ロックの取得（期限つき）、旧 writer の flush（ロックを外していた間の追記）、確定点の関門（期限・世代）の順に進み、このどれかの失敗が D2 の後始末に入る。`O_TMPFILE` に対応しないとき（FS が非対応なら `EOPNOTSUPP`、Linux 3.11 より前のカーネルなら `EISDIR`。`tmpfile_unsupported`）は何も作らずに `FailedPrecondition`（`cri log reopen requires O_TMPFILE and RENAME_NOREPLACE support on the log filesystem`）で拒否する。`RENAME_NOREPLACE` に対応しないとき（`EINVAL`）も、退避名を消して元の名前に何も出さずに同じ文言で拒否する（D6）
- 固定する試験: `cri2_4652_tmpfile_is_not_visible_until_publish`・`cri2_4652_published_file_is_the_verified_inode`・`repair5_4652_deadline_expiring_after_stage_publishes_nothing`（退避名を作った後に期限が尽きたら何も公開しない）
- 残る点: 公開の後の後始末は、公開に使った `RENAME_NOREPLACE` と同じ操作で行うが、I/O エラーなどで失敗すれば作ったファイルが元の名前に残りうる（`left_in_place`。下の「現行の方式で残る制約」）

### D5. symlink を含む祖先を拒否し、最初の open にも同じ検査をかける

- 現行（Linux のみ。Linux 以外の Unix では最初の open（`open_log_file`）は従来のパスでの open のまま、Windows など Unix でない OS では最初の open も `Unimplemented`。開き直しはどちらも `Unimplemented`）: `open_verified_dir` は `/` から `O_PATH | O_DIRECTORY | O_NOFOLLOW` で辿る。祖先は `ancestor_ok`（所有者は root か自分。other 書き込み可なら sticky が要る。group 書き込み可は root 所有か sticky のときだけ）、最後のディレクトリは所有者が root か自分で g/o 書き込み不可を要求する。開き直しと最初の open（`CriFileSink::open`）で同じ検査を使う。パスの検査（`check_dir`。絶対パス・`..` なし・親が group / other 書き込み不可）の失敗は、最初の open では従来のエラーコード（`InvalidArgument`・`PermissionDenied`）のまま返し、開き直しでは `FailedPrecondition` に揃える。別 inode の既存ファイルへの切り替えでは、リンクが 1 本であることをロックの前と確定前の照合（`verify_target`）の両方で確かめる
- 理由: 開き直しだけで検査すると、起動時に開けた log_directory が回転のときだけ失敗する。揃えるため、祖先に root 所有の symlink を含む log_directory は最初の open でも拒否する
- 破壊的変更（Linux のみ）: 本 PR のベース（main）では `ReopenContainerLog` は一律 `Unimplemented` で、最初の open は root 所有の symlink を含む祖先を許していた。#4908 の後は、その配置が起動時に拒否される。#4908 の中でも、`2a0db044` より前は開き直しにだけこの検査があり、その配置では回転だけが失敗していた。移行策は symlink の代わりに bind mount を使うこと。移行の例と祖先の権限の要件は、e4e64514 の [cri-config-acceptance.md の「移行策」](https://github.com/Fandhe-AI/fandhe-container/blob/e4e6451475cc8e94b9fd35cd291f7762fb6b83ae/docs/design/cri-config-acceptance.md?plain=1#L322) にある（本 PR のベースの同じ文書は従来の検査の説明のまま。#4908 のコミットは `fix(supervisor)!`）
- 固定する試験: `cri2_4652_verified_dir_does_not_follow_root_owned_symlink_ancestor`（root 所有の symlink の祖先）・`sec1_4652_open_rejects_writable_non_sticky_ancestor`（書き込み可で sticky なしの祖先）・`cri2_file_sink_rejects_unsafe_parent`（従来から拒否していた配置のコード）・`sec1_4652_reopen_rejects_link_added_before_commit`（ロックの前の検査の後に足されたリンク）
- 判断: 設計の分かれ道（利用者の判断 2026-11-21。[r4652591005](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4652591005)・[r4652660147](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4652660147)・[r4652660142](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4652660142) の前半）

### D6. `O_TMPFILE` か `RENAME_NOREPLACE` に対応しない FS では公開の前に拒否する

- 現行: `O_TMPFILE` の作成が `tmpfile_unsupported`（`EOPNOTSUPP`・`EISDIR`）で失敗したとき、または公開の `renameat2(RENAME_NOREPLACE)` が `EINVAL`（FS が非対応）で失敗したとき（退避名は消す）は、ログのパスに何も作らずに `FailedPrecondition`（`cri log reopen requires O_TMPFILE and RENAME_NOREPLACE support on the log filesystem`）を返す。制御チャネルは専用の理由コード `LogReopenUnsupported`（21）で返す（一時的な拒否 `LogReopenRefused` の `the cri log file cannot be reopened` と区別する。REPAIR-4）。`O_EXCL` で作ってから外す経路は持たない。#4945（1/3）の時点で専用の文言を受け取れるのは制御チャネルのクライアントまでで、CRI の `ReopenContainerLog` は一律 `Unimplemented` を返す。plugin-cri の応答へ同じ文言を届けるのは #4908 の 2/3（cri・plugin-cri の結線）で、#5222 で結線した（今は CRI の RPC も同じ文言の `FAILED_PRECONDITION` を返す）
- 理由: `O_EXCL` の経路は、`RENAME_NOREPLACE` も持たない FS（NFS など）で失敗時に作ったファイルを元の名前に残す（`left_in_place`）。cri-api の「エラーを返したら新しいログファイルを作ってはならない」に最も忠実な選択肢 C（#4924）をとった。`O_TMPFILE` を持ち `RENAME_NOREPLACE` を持たない FS でも、`linkat` で直接公開すると公開の後の失敗で退避できずに残るため、公開そのものを `RENAME_NOREPLACE` で行い、使えなければ公開しない（#4945 の codex の P1 の 2 巡目。窓口の判断 2026-11-25）
- 代償: その FS では回転が常に失敗し、総量の上限（50 MiB）で記録が止まる。公開の途中（退避名へ `linkat` した後、改名の前）で supervisor が落ちると、退避名のファイルが残る（kubelet の glob に当たらない）
- 固定する試験: `cri2_4924_tmpfile_unsupported_maps_to_dedicated_reason`（理由コードと応答の文言）、`cri2_4924_reopen_without_tmpfile_creates_nothing`（拒否のコードと文言・元の名前にも退避名にも何も無い・旧 writer が生きている）、`cri2_4924_reopen_without_rename_noreplace_publishes_nothing`（`RENAME_NOREPLACE` 非対応で同じ文言・元の名前にも退避名にも何も無い・旧 writer が生きている）
- 判断: 利用者の判断（2026-11-24。[#4924](https://github.com/Fandhe-AI/fandhe-container/issues/4924)、11-22 の最終巡の `cri.rs:1148` の P1）

### D7. 照合の後のロックの待ちと flush が長ければ、照合からやり直す

- 現行: 3 経路（`publish_tmpfile`・`switch_existing`・`switch_to_other`）は `verify_and_lock` で、照合（`verify_target`。内部ロックの外）→ 内部ロックの取得 → 期限と世代の確認 → 旧 writer の flush の順に進み、内部ロックを持ったまま確定点（`commit_switch`）へ進む。確定点の関門の中で照合からの経過（照合を始める前の時刻から測り、照合の中の open・fstat の待ちも含める）を見て、`VERIFY_FRESH`（20 ms）以下なら確定し、超えていれば（ロックの待ち・flush・関門の待ちを含む）確定せずにロックを外して照合からやり直す（`until_settled`）。`VERIFY_ATTEMPTS`（3 回）とも超えたら確定せず `FailedPrecondition` で拒否し、構造化 1 行 `{"operation":"cri_reopen","result":"verify_unsettled"}` を出す。公開した新しいファイルは D2 の手順で外す
- 理由: 照合をロックの中へ移すと、FS が止まったときに捕捉の書き込みも止まる（REPAIR-5）。照合はロックの外のまま、照合から確定までに入る待ちうる処理の長さに上限を置く。やり直しの flush は前回の flush の後の追記だけで短く、通常のログの量では 2 回目で収まる
- 残る制約: 照合から確定までの窓は、最後の回の経過（20 ms 以下。確定点の関門の中で確かめる）だけ残る（Linux の API で閉じる手段が無いもの）。FS が 20 ms を超えて止まり続けると、回転は拒否されて旧 writer に書き続ける（総量の上限で止まりうる）。20 ms・3 回は実測で決めた値ではない
- 期限: 世代の確認（関門）はスロットのロックを待ちうるため、関門から戻った後にも期限を確かめ、切れていれば flush を始めない。照合を始める前（各回の `verify_and_lock` の先頭）にも期限と世代を確かめ、前の手順（公開・ファイルのロック・前の回）の待ちで尽きていれば照合の I/O を始めない（a314ff6f への codex の P1。2026-11-25）。親の検査の後と公開の競合でやり直す前にも確かめ、既存ファイルの `openat` を始めない（fb4f3eb9 への codex の P1。2026-11-25）。新しいファイルのロックの再試行（`LOCK_GRACE` 250 ms）も期限で打ち切り、尽きたら「別の書き手」ではなく `Timeout` と答える（b0a8d6dc への codex の P1。2026-11-25）
- 固定する試験: `repair5_4652_slow_flush_after_verify_reverifies_moved_name`（遅れた間に名前を移されたら確定しない）、`repair5_4652_slow_once_after_verify_commits_on_retry`（1 回の遅れはやり直しで確定する）、`repair5_4652_unsettled_verify_is_refused`（3 回とも遅れたら拒否し、何も残さない）、`repair5_4652_slow_commit_gate_is_refused`（確定点の関門の待ちで古くなった照合では確定せず、毎回遅れれば拒否して何も残さない）
- 判断: 窓口の判断（2026-11-24。#4945 の codex の P1 に対し、flush の後に照合し直し、上限を超えたら確定を拒む案 a）。確定点の関門での鮮度の確認と関門の後の期限の確認は、cf3b3dcb への codex の P1（2026-11-25）で足した。照合の開始から測ることは、89715981 への codex の P1（2026-11-25）で足した

## 当たらないと判断した指摘

head では成り立たない、または閉じられない窓を指す指摘。

| 指摘 | 理由 |
| ---- | ---- |
| [r4650651608](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650651608)（成功時に元のパスが新しい writer を指すことを保証する） | 返信の理由: 3 経路とも確定の前に `verify_target`（`name_still_points_to`）で親と名前を照合する。最後の照合の後に残る競合は下の「閉じられない窓と残る制約」、照合の後のロック取得と flush の区間は下の D7 |
| [r4650772630](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650772630)（最後のディレクトリの所有者） | 所有者（root か自分）・g/o 書き込み不可・ディレクトリであることを要求する |
| [r4650819779](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650819779)（起動時に開けたパスを開き直しで拒否する） | 例示の `/var/log`（`root:syslog 0775`）は `ancestor_ok` が通す。symlink の祖先は D5 で最初の open と揃えた |

注: 照合の後のロックの取得と旧 writer の flush（11-22 の最終巡の `cri.rs:898` の P1）は、#4908 では判断が出ず、#4945 で D7 として決めた

## 閉じられない窓と残る制約

緩和策の判断状況は「未決」に書く。

### Linux の API で閉じる手段が無いもの

- 最後の照合の後と確定の後に名前を移される窓: ディレクトリのエントリを固定する手段が無く、照合をどこに置いても残る（[r4650643953](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650643953)・`name_still_points_to` の doc）
- `unlinkat(2)` に inode 条件が無い（FreeBSD の `funlinkat` 相当が無く、`renameat2(2)` のフラグにも無い）。照合と削除の間に別の inode へ入れ替わると消しうるため、D2 の退避に置き換えた（[r4650242863](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650242863)・[r4650643948](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650643948)）
- `openat`・`unlinkat` などの syscall 自体には期限を付けられない。FS が止まった間は空の新ファイルが見え続けうる

### 現行の方式で残る制約

- 確定点の後の取り消し: 確定の後に要求元が切断しても、切り替えは戻さない（[r4650643952](https://github.com/Fandhe-AI/fandhe-container/pull/4908#discussion_r4650643952)）
- 公開の後の後始末の退避が I/O エラーなどで失敗すると、元の名前のファイルが残る（`left_in_place`）。今回作ったファイルなら cri-api の「エラー後に新しいログを作らない」からの縮退。`O_TMPFILE`・`RENAME_NOREPLACE` を持たない FS は D6 で公開の前に拒否する（`RENAME_NOREPLACE` の対応は実在するファイルを移さないと確かめられないため、公開そのものを退避名からの `RENAME_NOREPLACE` で行って確かめる）
- 退避名の open か `metadata` が失敗して照合できないと、退避したものを元の名前へ戻す。それが今回作ったファイルなら、`RENAME_NOREPLACE` が使える FS でも、エラーを返した後に新しいログが元の名前に残る（cri-api の「エラー後に新しいログを作らない」からの縮退）。最初の照合で照合できなかったときも同じく残る。どちらも `cri_reopen_discard`（`restored_unverified`・`left_unverified`）で通知する（a314ff6f への codex の P1。2026-11-25）
- supervisor が退避と戻しの間で落ちると、kubelet が戻したログが退避名のまま残りうる（データは消えないが kubelet から見えない）
- 退避するのは元の名前が今回作ったものと一致したときだけで、照合から退避までに別の inode へ入れ替わった場合に限り、退避してから元の名前へ戻すまで（退避名を開いて inode を照合し、別の `renameat2` で戻す間）、元の名前が無い。スケジューリングや FS の待ちで延び、上限は無い。戻せなければ退避名のまま残りうる（`stash_not_restored`。残存は現地で確かめる）
- 旧 writer の flush は内部ロックの下で行う（D7）。旧ログの FS が止まると、その間は捕捉（Tee の主出力 `@container-logs` を含む）も止まり、開き直しの枠も埋まったまま（呼び出し元が期限で戻った後の次の開き直しは `Busy`）。flush をロックの外（差し替えの後）へ出すと、flush の失敗を切り替えの前に拒否できない（旧 writer と未書き込みの行を残して再試行できる約束。`cri2_4652_old_writer_flush_failure_does_not_switch_and_keeps_bytes`）。失敗した分を失うか、新しいファイルへ切り替えたのにエラーを返すことになり、cri-api の「エラー後に新しいログを作らない」に反する。応答の後に flush を回すと、kubelet が応答を受けて回転済みのファイルを圧縮・削除する前に書き終わる保証も無くなる。通常の append・flush も同じロックの下で同じ writer に書くため、旧 FS が止まれば開き直しが無くても捕捉は止まる（main からある問題。[#4946](https://github.com/Fandhe-AI/fandhe-container/issues/4946) で追う。fb4f3eb9 への codex の P1・窓口の判断 2026-11-25）

## 未決

- [#4924](https://github.com/Fandhe-AI/fandhe-container/issues/4924): 決定済み（2026-11-24。D6）
- 照合から確定までに入る内部ロックの取得と旧 writer の flush: 決定済み（2026-11-24。D7）

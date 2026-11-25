# 出力先ごとの書き手スレッド（CRI ログ・`@container-logs`）

コンテナ出力の捕捉（`LineSplitter`）は、出力先への書き込みを自分のスレッドで行っていた。CRI ログ（`CriFileSink`）の FS が止まると捕捉が止まり、`TeeLogSink` は出力先を順に呼ぶため主出力 `@container-logs` も止まり、パイプが満杯になるとコンテナ側の `write` も止まる。[#4946](https://github.com/Fandhe-AI/fandhe-container/issues/4946) はこれを、出力先ごとに 1 本の書き手スレッドと上限つきの列へ分けて直す。本書はその判断と残る制約を記録する（SUP-7・CRI-2・SUP-4・SUP-3・SUP-2・CORE-1・CORE-9・REPAIR-3・REPAIR-4・REPAIR-5）。

- 実装: `crates/supervisor/src/logs/writer.rs`（`QueuedLogSink`）。配線は `start_entry` の `open_log_sink`・`CaptureHub::finish` / `quiesce_writers`・`LauncherRelauncher::relaunch`。再 launch の区間のスレッドの一覧は `restart-relaunch-single-thread.md`
- 範囲外: 開き直しの受け手（[#4945](https://github.com/Fandhe-AI/fandhe-container/issues/4945)）と、書き手へ開き直しを頼む命令。命令の型を先に足す場合は、期限と取り消しを必ず持たせる

## 方式

- `open_log_sink` が `RotatingFileSink` と `CriFileSink` をそれぞれ `QueuedLogSink` で包み、`TeeLogSink` へ渡す。`TeeLogSink` は変えない。捕捉側は列へ渡すだけになり、片方の出力先が止まっても、もう片方と捕捉は進む
- 記録先（`RotatingFileSink`・`CriFileSink`）を呼ぶのは書き手スレッドだけ。断片の `index`・`head` は書き手が組み直す。捨てた断片を飛ばしても、記録先へは整った列が届く。組み直しの状態は停止と再開をまたいで残す（`sup3_4946_resume_keeps_line_reassembly`）

## 判断

### D1. 列の上限はバイト数

- 現行: 断片の長さ + 1 件 64 バイト（`ITEM_OVERHEAD_BYTES`）の和で、出力先ごとに 256 KiB（`QUEUE_LIMIT_BYTES` = `MAX_LINE_BYTES` × 4）
- 理由: 件数で切ると、空行が多いときに早く満杯になる。長い行が多いときは、メモリの上限を守れない
- 固定する試験: `sup7_4946_queue_limit_is_bytes_not_items`（空行 1000 件は全部入る、最大長の断片は 3 件で満杯）

### D2. 満杯なら、追記ごとの期限まで待つ

- 現行: 満杯のときは書き手が空けるのを待つ。期限は追記ごとに 1 回だけ決める（満杯で整理券を取った時点 + 2 秒〔`STALL_TIMEOUT`〕）。書き手が進んでも測り直さない。期限までに入らなければ、その断片を捨てる。捨てた時点から書き手が 1 件も進まないまま続く追記と、一時停止中の満杯の追記は、待たずに捨てる。理由（期限・一時停止・停止の検知）によらず、出力先で最初に捨てたときに `writer_stalled` の行を 1 行出す
- 満杯で待つ追記は整理券で FIFO に並べる。先に待つ追記が居る間は、入る大きさの断片も後ろに並ぶ。期限は受理の直前にも確かめる（起きた時点で期限を過ぎていれば、入る大きさでも捨てる）。先頭でない待ちも同じ期限で打ち切る。期限を過ぎた整理券は順番に関係なく取り消し、先頭が進んだときに飛ばす
- 理由: すぐ捨てると、遅いだけの FS で行を失う。待ち続けると、捕捉が止まる元の問題に戻る。進みで期限を測り直すと、断続的に進む出力先で 1 回の追記の待ちが列の長さまで延び、`TeeLogSink` の他方の出力先と捕捉を長く止める（#4951 の 5 巡目のレビュー）。1 回の追記の待ちは約 2 秒で有界になる
- 理由（FIFO）: 整理券が無いと、他のストリームの小さい断片が空きを取り続け、大きい断片が入れない
- `Ok` の意味: 規則の正は `AGENTS.md` の「列つきの `LogSink` の `Ok`」の行（オーナー判断 2026-11-25。SUP-7・TASK-164.3・MS-9）。doc コメントはその行を参照する。理由: `TeeLogSink` は `Err` の出力先を以後呼ばない（失敗の固定）ため、一時的な破棄を `Err` にすると、止まった FS が戻った後もその出力先が失われる。捨てた行は `dropped_lines`（終了前の `log_writer_finish`）と `writer_stalled` の行で報告する。受理と破棄を区別して返す結果型は [#4957](https://github.com/Fandhe-AI/fandhe-container/issues/4957)
- 残る制約: 遅いが進む出力先が持続すると、満杯の列への追記はそのたびに最大 2 秒待ち、捕捉と他方の出力先も律速される。断つ方式は [#4958](https://github.com/Fandhe-AI/fandhe-container/issues/4958)
- LF を含む入力（`append` は切り詰め後の範囲、`append_part` は断片全体）は、列へ積まずに `InvalidArgument` で拒否する。記録先と同じ拒否で、書き手で拒否されると出力先ごと失敗状態になるため（D6）
- 固定する試験: `sup7_4946_lf_input_is_rejected_before_queue`・`sup7_4946_paused_full_queue_drop_reports_stall`・`sup7_4946_expired_non_head_waiter_is_cancelled_out_of_order`・`sup7_4946_waits_while_writer_makes_progress`（1 回の追記は期限内に入る）・`sup7_4946_wait_deadline_is_fixed_per_append_despite_progress`（進んでも測り直さず期限で捨てる）・`sup7_4946_stuck_destination_does_not_block_capture_or_other_destination`・`sup7_4946_full_queue_waiters_are_fifo`

### D3. 行の途中で捨てたら、終端の F を書く

- 現行: 行の途中で捨てたら、内容なしの終端（`PartEnd::Dropped`。時刻は捨てた断片の捕捉時刻）を上限を無視して列へ積む。CRI ログでは空の `F` になる。既定の `append_part`（`@container-logs` の `RotatingFileSink`）は何も書かない。行の残りの断片と終端は捨てる。行の頭から捨てた行は何も書かない。捨てた行数は `WriterReport::dropped_lines` で数え、終了前の報告に載せる
- 理由: `P` だけで終わる行を残すと、読み手（kubelet の CRI ログの読み手）は、次の行の `P` / `F` を前の行の続きとして連結する。終端を `PartEnd::Lf` にすると、既定の `append_part` が切り詰めた先頭を完結行として `@container-logs` に書く（読み取りエラーで捕捉側が捨てた行も、締め切りの終端で復活する）。そこで出力先ごとの扱いを `PartEnd` の変種で分ける
- 固定する試験: `cri2_4946_dropped_mid_line_gets_terminator`・`cri2_4946_terminator_is_empty_f_record_in_cri_log`・`sup7_4946_dropped_terminator_writes_nothing_to_line_sink`。本番の `open_log_sink` が CRI ログを副の出力先へつなぐことは、実機前提の `supervisor_bin_real` のシナリオ A が `--cri-log-path` のファイルのレコード（`F`・`F`・`P`）で照合する

### D4. 時刻は捕捉側で取る

- 現行: `LinePart` に `at`（捕捉リーダーが読み終えた時刻）を足し、`CriFileSink` はその時刻を CRI ログの時刻にする。1 回の read で読んだチャンクの断片は、すべて同じ時刻（読み終えた時刻）にする。列の満杯の待ちで、後ろの行の時刻がずれない。LF のない末尾を EOF で渡す断片も、末尾のバイトを受け取った最後の read の時刻にする（先行する行の満杯の待ちと、EOF までの待ちを足さない）
- 理由: 書き手の遅れを時刻に載せない
- 固定する試験: `cri2_4946_timestamp_is_taken_at_capture`・`cri2_4946_eof_tail_keeps_its_read_time`

### D5. 書き手は start の後に作り、restart の停止の順で止める

- 現行:
  - 書き手のスレッドは、最初の追記（start の後の捕捉）で作る。start の単一スレッドの区間には書き手が居ない（CORE-1）
  - 再 launch の区間は次の順で止める。書き手への一時停止の要求（`pause_writers`。待たない）→ 捕捉の `quiesce_within` → seccomp の停止 → 書き手の `quiesce_writers`（列を書き切ってスレッドを止める）→ stderr → スレッド数の確認
  - 捕捉の drain（最大 500 ms）より先に一時停止を求めるのは、満杯の列で待つ追記（最大 2 秒）を待たずに捨てさせ、捕捉が drain の期限内に EOF まで読むため。待ちが drain の期限を越えると、取り消された捕捉はパイプの残りを読まず、健全な出力先にも後続行が届かない。書き手は列を書き切る。全体の期限は延ばさない。単一スレッドを要求しない launcher では drain の後すぐ再開する
  - 書き切りの待ちは、再 launch の期限の残りの半分まで（既定の 10 秒なら 5 秒。`writer_settle_budget`）。固定の `SETTLE_LIMIT`（1 秒）で打ち切ると、進んでいる書き手でも列が残れば launch を拒否するため。残りの半分は、続く stderr の停止と単一スレッドの確認（それぞれ `SETTLE_LIMIT` まで）と launch 自身に残す
  - `CaptureHub::quiesce_writers` は出力先ごとの結果（`WriterReport`）を返し、launch してよいかは `LauncherRelauncher::relaunch` が決める（REPAIR-2）。止まらなかった出力先があれば、`FailedPrecondition`（`log writer threads did not settle before relaunch: <出力先>`）で launch しない。launch の成否によらず、attach の前にガード（`WritersResume`）で書き手を再開する
  - `TeeLogSink` は両方の書き手へ先に停止を求めてから待つ。片方が止まって期限を使い切っても、他方は同じ期限の中で止まる
  - 書き手が止まらず relaunch が失敗した後も、ガードが書き手を再開する。報告の `dropped_lines` は書き手ごとの累積で、relaunch のたびに同じ値が出うる
  - 停止は 2 種類（`WriterStop`）。一時停止（`Pause`）は restart の再 launch で使い、列を書き切って止め、後で再開する。最終停止（`Close`）は終了前に使い、新しい受理を締め切る。締め切り前に受理した断片は書き切る。再開しない
  - 締め切りと同じロックの中で、行の途中のストリームに終端を積み、その行を捨てた行として 1 行数える（記録先が失敗済みなら積まない。開いた行は失敗が数え、列も捨てたため）。締め切り後の追記は `FailedPrecondition` の `Err` を返す。締め切りで閉じた行の残りは黙って捨て、次の行は捨てた行に数える。書き手が抜けた後に終端を積む場合は、書き手を作り直して書く（`P` だけで終わる行を残さない）
  - 終了時は、`CaptureHub::finish` が捕捉を畳んだ後に最終停止で書き手を止める。期限は「呼ばれた時点 + drain の上限」と「drain の後 500 ms」の遅い方。問題があれば `log_writer_finish` の行（書き切れなかった断片・捨てた行数・失敗のコード）で報告する
  - 正常経路以外の戻り（`run_supervised_with_health` の attach の失敗・seccomp の attach の失敗）も `finish` を通す。どの経路でも最後の参照が捨てられると、`Drop` が `close` と同じ最終停止を求める（待たない。一時停止中でも書き手を作る）。書き手は受理済みの列を書き切って抜ける
  - 終端の来なかった行（読み取りエラー・再 launch の前の捕捉）の後に次の行の頭が来たら、先に前の行へ内容なしの終端（`PartEnd::Dropped`。CRI ログでは空の `F`）を積み、捨てた行として 1 行数える。前の起動の `P` に次の起動のレコードが連結されない（CRI-2）
  - 書き手のスレッド名は `supervisor-logw`。Linux の comm（15 文字）で捕捉のスレッド（`supervisor-log-stdout` 等の comm は `supervisor-log-`）と区別できる
- 理由: core の fork 経路は `Threads: 1` を要求する。書き手の停止の報告は stderr へ出るため、stderr の専用スレッドより先に止める。終了前に一時停止で止めると、止めた後の追記が列に残り、書かれず数えられずに消える
- 固定する試験: `sup3_4946_quiesce_stops_thread_and_resume_restarts`・`sup7_4946_tee_pauses_both_before_waiting`・`sup7_4946_finish_and_quiesce_drive_queued_writers`（止まらなかった書き手の再開を含む）・`sup7_4946_close_rejects_after_cutoff_and_drains_accepted`・`cri2_4946_close_terminates_open_line_once`・`sup4_4946_close_after_failure_does_not_terminate_open_line`・`sup3_4946_writer_settle_budget_is_half_of_remaining`・`sup7_4946_drop_lets_writer_drain_and_exit`・`sup7_4946_drop_drains_paused_queue`・`cri2_4946_stale_open_line_is_terminated_before_next_line`。`LauncherRelauncher::relaunch` の単一スレッドの経路は既定の集合に単体試験が無く（従来から）、実機前提の `supervisor_bin_real` が通す。シナリオ A は稼働中の書き手スレッドと、LF なしの末尾が書き手を経て `@container-logs` のファイルへ 1 行届くことを、シナリオ C は再 launch の前後で各起動の末尾が 1 行ずつ届くことを照合する

### D6. 記録先の失敗は固定する

- 現行: 記録先の最初の失敗で失敗状態に固定し、列を捨てる。以後の追記と `flush` は、同じコードの `Err` を返す。`TeeLogSink` は従来どおり、出力先の失敗として扱う
- 失った行は重複なく数える。失敗した呼び出しの行（終端の断片なら 1 行）、列に残った行、書き手側で書きかけのまま終わる行を数える。満杯で捨てて数え済みの行は、列に積んだ合成の終端（印つき）で閉じたものとして扱い、二重に数えない
- 列が空になった後の自動 flush の失敗は、書き終えた行を喪失と数えない（列内の flush の印の失敗と同じ扱い）
- 固定する試験: `sup4_4946_inner_failure_is_sticky_and_reported`・`sup4_4946_synthetic_terminator_is_not_counted_twice_on_failure`・`sup4_4946_auto_flush_failure_does_not_count_written_line`

### D7. `flush_bounded` は残す

- 現行: 捕捉の `flush_bounded`（`logs.rs`）は消さない。列を挟んだ出力先の `flush` は、列へ flush の印を積み（直前が印なら積まない。列にも書いている最中にも断片が無ければ積まない）、書き手を待たずに失敗状態だけを返すため、すぐ戻る。書き手は印の位置で記録先を flush する。列が空になる前でも、印より前に受理した完結行は記録先から出る。列が空になったときと、停止で抜ける前にも、未 flush の書き込みがあれば flush する
- 理由: 列を挟まない sink（試験の sink・将来の sink）では、まだ期限が要る。消すのは、全経路が列を挟むと確かめてからにする。印を使うのは、出力が途切れず列が空にならない間も、受理済みの行を記録先のバッファに留めないため
- 固定する試験: `sup7_4946_flush_marker_flushes_before_queue_drains`・`sup7_4946_inflight_part_counts_for_flush_and_pending`

## cri-api の契約の読み

`crates/cri/proto/api.proto:101-105` の `ReopenContainerLog` の原文:

> If the container is not running, container runtime can choose to either create a new log file and return nil, or return an error. Once it returns error, new container log file MUST NOT be created.

MUST NOT（新しいログファイルを作らない）が掛かるのは、「running でない」場合にエラーを返したときだけである。running のコンテナに対してエラーを返した後のことは、この文は定めていない。書き手を通して開き直すと、期限切れのエラーを返した後に書き手が開き直しを終える窓ができる。この窓が契約に食い違うのは、running でない場合に限られ、最初に考えたより狭い。それでも開き直しの命令（範囲外）には、期限と取り消しを持たせる。

## 残る制約

- FS の中で止まった書き手は止められない。restart は書き手の停止待ちで `FailedPrecondition` になる。従来のスレッド数の確認で失敗するのと同じ帰結である。戻らない syscall の扱いは [#4947](https://github.com/Fandhe-AI/fandhe-container/issues/4947) で、本変更の後も要る
- 遅いが進む出力先では、D2 のとおり満杯の列への追記ごとに最大 2 秒待つため、捕捉ともう一方の出力先とコンテナの `write` もその速さに律速される。断つ方式は [#4958](https://github.com/Fandhe-AI/fandhe-container/issues/4958)
- 常駐メモリは、最大で列の上限（256 KiB）× 出力先の数（最大 2）× コンテナ数だけ増える（SUP-2・CORE-9）。詰まっていない出力先では、列はほぼ空のまま。書き手が列の外に持つ断片（書いている最中の 1 件と行の先頭断片）はこの値に含まない（[#4954](https://github.com/Fandhe-AI/fandhe-container/issues/4954)）
- 終了時に列に残った断片は、停止の期限で書かれずに失われうる。数は `log_writer_finish` の `pending_parts`（書いている最中の 1 件を含む）で報告する
- 記録先の flush の失敗で、前回の flush の成功から書いた行が失われたかは記録先のバッファ次第で、数えない。失敗のコードは `failed` と `TeeLogSink` の出力先の失敗の行で報告する（[#4953](https://github.com/Fandhe-AI/fandhe-container/issues/4953)）
- 最終停止の後の追記は拒否する。`finish` は捕捉を畳んだ後に呼ぶため、正常経路では締め切りの後に届く追記は無い。drain の期限切れで取り消された捕捉の、取り消し後の追記だけがこれに当たり、捨てた行に数える
